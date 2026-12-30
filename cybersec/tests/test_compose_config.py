"""Pruebas de configuración del proyecto Docker Compose (Batial + LFM3)."""

import subprocess
import yaml
from pathlib import Path

COMPOSE_DIR = Path(__file__).resolve().parent.parent


def _run_compose_config(*extra_files, profile=None):
    """Ejecuta `docker compose config` y devuelve el dict parseado."""
    cmd = [
        "docker", "compose",
        "--env-file", str(COMPOSE_DIR / ".env.example"),
        "-f", str(COMPOSE_DIR / "compose.yaml"),
    ]
    for f in extra_files:
        cmd += ["-f", str(COMPOSE_DIR / f)]
    if profile:
        cmd += ["--profile", profile]
    cmd += ["config"]
    result = subprocess.run(cmd, capture_output=True, text=True)
    assert result.returncode == 0, (
        f"docker compose config falló:\n{result.stderr}"
    )
    return yaml.safe_load(result.stdout)


def _volumes(service):
    """Devuelve lista de volúmenes de un servicio (dicts con target/read_only)."""
    return service.get("volumes", []) or []


def _has_volume(service, target_substr, read_only=None):
    for vol in _volumes(service):
        if isinstance(vol, dict):
            target = vol.get("target", "")
            ro = vol.get("read_only", False)
        else:
            # Formato corto string: "source:target:mode"
            parts = vol.split(":")
            target = parts[1] if len(parts) > 1 else ""
            ro = "ro" in parts[-1] if parts else False
        if target_substr in target:
            if read_only is None or ro == read_only:
                return True
    return False


def test_compose_config_base_valid():
    """compose.yaml base debe ser válido sin overrides."""
    cfg = _run_compose_config()
    assert "services" in cfg
    assert "batial" in cfg["services"]
    assert "lfm3" in cfg["services"]
    networks = cfg.get("networks", {})
    assert "llm_internal" in networks
    assert networks["llm_internal"].get("internal") is True


def test_compose_config_vulkan_valid():
    """compose.yaml + compose.vulkan.yaml debe ser válido."""
    cfg = _run_compose_config("compose.vulkan.yaml")
    lfm3 = cfg["services"]["lfm3"]
    # Vulkan: /dev/dri montado
    assert _has_volume(lfm3, "/dev/dri"), "falta /dev/dri mount en Vulkan"
    groups = lfm3.get("group_add", [])
    assert "render" in groups, "falta grupo render"
    assert "video" in groups, "falta grupo video"


def test_compose_config_cpu_valid():
    """compose.yaml + compose.cpu.yaml debe ser válido."""
    cfg = _run_compose_config("compose.cpu.yaml")
    lfm3 = cfg["services"]["lfm3"]
    cmd = lfm3.get("command", [])
    assert "--device" in cmd, "falta --device none en CPU override"
    assert "none" in cmd, "falta --device none"


def test_lfm3_no_host_ports():
    """lfm3 no debe publicar puertos al host por defecto."""
    cfg = _run_compose_config()
    lfm3 = cfg["services"]["lfm3"]
    assert "ports" not in lfm3 or not lfm3["ports"], \
        "lfm3 no debe publicar puertos al host"


def test_batial_depends_on_lfm3_healthy():
    """batial-lfm3 debe depender de lfm3 con condition service_healthy."""
    cfg = _run_compose_config(profile="lfm3")
    batial_lfm3 = cfg["services"]["batial-lfm3"]
    depends = batial_lfm3.get("depends_on", {})
    lfm3_dep = depends.get("lfm3", {})
    assert lfm3_dep.get("condition") == "service_healthy", \
        "batial-lfm3 debe esperar a lfm3: service_healthy"


def test_model_mounted_read_only():
    """El modelo debe montarse read-only en lfm3."""
    cfg = _run_compose_config()
    lfm3 = cfg["services"]["lfm3"]
    assert _has_volume(lfm3, "lfm3.gguf", read_only=True), \
        "modelo lfm3.gguf debe montarse read-only"


def test_artifacts_dir_writable():
    """CYBERSEC_ARTIFACTS_DIR debe montarse rw en batial y batial-lfm3."""
    cfg_base = _run_compose_config()
    for svc in ("batial",):
        service = cfg_base["services"][svc]
        assert _has_volume(service, "/workspace/artifacts", read_only=False), \
            f"{svc} debe montar artifacts rw"

    cfg_profile = _run_compose_config(profile="lfm3")
    service = cfg_profile["services"]["batial-lfm3"]
    assert _has_volume(service, "/workspace/artifacts", read_only=False), \
        "batial-lfm3 debe montar artifacts rw"


def test_target_read_only():
    """El target debe montarse read-only en batial y batial-lfm3."""
    cfg_base = _run_compose_config()
    service = cfg_base["services"]["batial"]
    assert _has_volume(service, "/workspace/target", read_only=True), \
        "batial debe montar target ro"

    cfg_profile = _run_compose_config(profile="lfm3")
    service = cfg_profile["services"]["batial-lfm3"]
    assert _has_volume(service, "/workspace/target", read_only=True), \
        "batial-lfm3 debe montar target ro"


def test_cpu_and_vulkan_pass_model_path_and_runtime():
    """CPU y Vulkan cargan el GGUF y declaran el runtime del worker."""
    for override, runtime, device in (
        ("compose.cpu.yaml", "cpu", "none"),
        ("compose.vulkan.yaml", "vulkan", "Vulkan0"),
    ):
        cfg = _run_compose_config(override, profile="lfm3")
        command = cfg["services"]["lfm3"].get("command", [])
        assert command[command.index("--model") + 1] == "/models/lfm3.gguf"
        assert command[command.index("--device") + 1] == device
        env = cfg["services"]["batial-lfm3"].get("environment") or {}
        assert env.get("LFM3_RUNTIME") == runtime
        assert env.get("LFM3_BASE_URL") == "http://lfm3:8080/v1"


def test_lfm3_profile_opt_in():
    """batial-lfm3 debe tener profile lfm3 (opt-in)."""
    cfg = _run_compose_config(profile="lfm3")
    assert "batial-lfm3" in cfg["services"], \
        "batial-lfm3 debe aparecer al usar profile lfm3"
    profiles = cfg["services"]["batial-lfm3"].get("profiles", [])
    assert "lfm3" in profiles, "batial-lfm3 debe estar bajo profile lfm3"
