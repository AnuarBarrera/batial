"""Ejecuta las pruebas de un proyecto en un contenedor Docker sin red ni acceso al host."""
import os
import shlex
import subprocess
import threading
import uuid
from pathlib import Path

from cybersec.application.patch_validation import CheckOutcome

OUTPUT_BYTES = 16_000
_COPY_FAILED = 97
# El proyecto se monta de solo lectura y las pruebas trabajan en una copia en memoria.
_START = f'cp -R /src/. /work/ && cd /work || exit {_COPY_FAILED}; exec "$@"'


class SandboxUnavailable(RuntimeError):
    """Docker o la imagen no están disponibles."""


class ContainerRunner:
    """Callback `run_tests` de validate_patch."""

    def __init__(self, image: str, test_cmd: str, timeout: int = 600):
        self._image, self._cmd, self._timeout = image, shlex.split(test_cmd), timeout
        if not self._cmd or not image or image.startswith("-"):
            raise SandboxUnavailable("Indica una imagen y un comando de pruebas válidos.")

    def check(self) -> None:
        """Falla antes de gastar llamadas al modelo si no se podrá validar."""
        try:
            done = subprocess.run(["docker", "image", "inspect", "--format", "ok", self._image],
                                  check=False, capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SandboxUnavailable(f"Docker no está disponible: {type(exc).__name__}") from exc
        if done.returncode != 0:
            raise SandboxUnavailable(f"No se pudo usar la imagen {self._image}: {done.stderr.strip()[:300]}")

    def command(self, project: Path, name: str) -> list[str]:
        return [
            "docker", "run", "--rm", "--init", "--name", name, "--pull", "never",
            "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--log-driver", "none",
            "--user", f"{os.getuid()}:{os.getgid()}",
            "--memory", "2g", "--memory-swap", "2g", "--cpus", "2", "--pids-limit", "256",
            "--mount", f"type=bind,src={project},dst=/src,readonly",
            "--tmpfs", "/work:rw,exec,nosuid,nodev,size=1g,mode=1777",
            "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=512m,mode=1777",
            "--env", "HOME=/tmp", "--env", "PYTHONDONTWRITEBYTECODE=1",
            "--workdir", "/work", "--entrypoint", "sh", self._image, "-c", _START, "sh", *self._cmd,
        ]

    def __call__(self, project: Path) -> CheckOutcome:
        name = f"batial-pruebas-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        expired = threading.Event()
        with subprocess.Popen(self.command(Path(project).resolve(), name), stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
            def stop() -> None:
                expired.set()
                self._remove(name)
                process.kill()

            timer = threading.Timer(self._timeout, stop)
            timer.start()
            try:
                tail = b""
                while chunk := process.stdout.read1(65_536):
                    tail = (tail + chunk)[-OUTPUT_BYTES:]
                code = process.wait()
            except BaseException:  # también Ctrl+C: el contenedor no debe quedar vivo
                self._remove(name)
                process.kill()
                raise
            finally:
                timer.cancel()
        output = tail.decode("utf-8", "replace")
        if expired.is_set():
            raise TimeoutError(f"las pruebas superaron {self._timeout} s")
        if code in (_COPY_FAILED, 125, 126, 127):
            raise RuntimeError(f"no se pudieron ejecutar las pruebas (código {code}): {output[-500:]}")
        return CheckOutcome(code == 0, output)

    @staticmethod
    def _remove(name: str) -> None:
        subprocess.run(["docker", "rm", "-f", name], check=False, capture_output=True, timeout=30)
