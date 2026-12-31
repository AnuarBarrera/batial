"""Query OSV.dev for advisories affecting one exact package version."""

import logging
import re
from pathlib import Path

import requests

from cybersec.domain.tools import BaseTool, ToolResult
from cybersec.infrastructure.tools.code_reader import MAX_BYTES

logger = logging.getLogger(__name__)

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_TIMEOUT_SECONDS = 15
MAX_CONSECUTIVE_FAILURES = 3  # sin red, no esperar un timeout por cada paquete


def _affected_ranges(vulnerability: dict) -> list[str]:
    rendered = []
    for affected in vulnerability.get("affected", []):
        package = affected.get("package", {})
        name = package.get("name") or package.get("purl") or "package"
        ecosystem = package.get("ecosystem", "")
        label = f"{ecosystem}/{name}" if ecosystem else name
        for affected_range in affected.get("ranges", []):
            events = affected_range.get("events", [])
            introduced = next((event["introduced"] for event in events if "introduced" in event), "?")
            fixed = next((event["fixed"] for event in events if "fixed" in event), None)
            last_affected = next((event["last_affected"] for event in events if "last_affected" in event), None)
            boundary = f"fixed: {fixed}" if fixed else f"last affected: {last_affected}" if last_affected else "no fixed version listed"
            rendered.append(f"{label}: introduced {introduced}; {boundary}")
    return rendered


def _dedupe_advisories(vulnerabilities: list[dict]) -> list[dict]:
    """Collapse OSV records that are aliases for the same CVE/advisory."""
    deduped = {}
    for vulnerability in vulnerabilities:
        advisory_id = vulnerability.get("id", "")
        aliases = set(vulnerability.get("aliases", []))
        known_ids = aliases | {advisory_id}
        identity = next(iter(sorted(item for item in known_ids if item.startswith("CVE-"))), None)
        identity = identity or next(iter(sorted(item for item in known_ids if item.startswith("GHSA-"))), None)
        identity = identity or advisory_id or f"unidentified-{len(deduped) + 1}"
        record = deduped.setdefault(identity, {
            "id": advisory_id,
            "aliases": set(),
            "summary": "",
            "modified": "",
            "affected_ranges": [],
            "references": [],
        })
        if not record["id"] or (advisory_id.startswith("GHSA-") and not record["id"].startswith("GHSA-")):
            record["id"] = advisory_id
        record["aliases"].update(aliases)
        if advisory_id and advisory_id != record["id"]:
            record["aliases"].add(advisory_id)
        record["summary"] = record["summary"] or (vulnerability.get("summary") or "").replace("\n", " ").strip()
        record["modified"] = max(record["modified"], vulnerability.get("modified", ""))
        record["affected_ranges"].extend(_affected_ranges(vulnerability))
        record["references"].extend(
            reference.get("url") for reference in vulnerability.get("references", [])
            if reference.get("url")
        )

    output = []
    for record in deduped.values():
        output.append({
            "id": record["id"],
            "aliases": sorted(record["aliases"]),
            "summary": record["summary"],
            "modified": record["modified"],
            "affected_ranges": list(dict.fromkeys(record["affected_ranges"])),
            "references": list(dict.fromkeys(record["references"]))[:5],
        })
    return output


class OsvAdvisoryTool(BaseTool):
    name = "lookup_dependency_advisories"

    def execute(self, package: str = "", ecosystem: str = "", version: str = "", **kwargs) -> ToolResult:
        package = package.strip()
        ecosystem = ecosystem.strip()
        version = version.strip()
        ecosystem = {"pip": "PyPI", "pypi": "PyPI"}.get(ecosystem.lower(), ecosystem)
        if not package or not ecosystem or not version:
            return self._error("Debes indicar package, ecosystem y version exacta.")
        if package.lower().endswith((".txt", ".lock", ".json")) or version.lower() in {"latest", "unknown"}:
            return self._error("OSV requiere el nombre de un paquete y su versión exacta; no acepta nombres de manifiesto ni 'latest'.")
        if not re.match(r"^[0-9]", version):
            return self._error("La versión debe ser exacta y empezar por un número; no se consultó OSV.")

        payload = {
            "package": {"name": package, "ecosystem": ecosystem},
            "version": version,
        }
        try:
            response = requests.post(
                OSV_QUERY_URL,
                json=payload,
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                timeout=OSV_TIMEOUT_SECONDS,
            )
            response.raise_for_status()
            data = response.json()
        except (requests.RequestException, TimeoutError, ValueError) as exc:
            logger.warning("OSV query failed for %s/%s@%s: %s", ecosystem, package, version, exc)
            return ToolResult(
                content=f"OSV.dev no respondió correctamente para {ecosystem}/{package}@{version}; no se puede concluir si tiene advisories.",
                tool_name=self.name,
                success=False,
                metadata={
                    "source": "OSV.dev",
                    "package": {"name": package, "ecosystem": ecosystem, "version": version},
                },
            )

        vulnerabilities = data.get("vulns", [])
        advisory_records = _dedupe_advisories(vulnerabilities)
        metadata = {
            "source": "OSV.dev",
            "package": {"name": package, "ecosystem": ecosystem, "version": version},
            "count": len(advisory_records),
            "advisories": advisory_records,
        }
        if not vulnerabilities:
            return ToolResult(
                content=(f"OSV.dev no devolvió advisories para {ecosystem}/{package}@{version}. "
                         "Esto no demuestra que el paquete sea seguro ni que el inventario consultado corresponda al runtime."),
                tool_name=self.name,
                success=True,
                metadata=metadata,
            )

        lines = [f"OSV.dev advisories para {ecosystem}/{package}@{version} ({len(advisory_records)}):"]
        for advisory in advisory_records:
            alias_text = f" aliases={','.join(advisory['aliases'])}" if advisory["aliases"] else ""
            lines.append(f"- {advisory['id']}{alias_text}: {advisory['summary']} (modified: {advisory['modified'] or 'fecha no proporcionada'})")
            for affected_range in advisory["affected_ranges"]:
                lines.append(f"  Afectación declarada: {affected_range}")
            for url in advisory["references"][:2]:
                lines.append(f"  Referencia: {url}")
        return ToolResult(
            content="\n".join(lines),
            tool_name=self.name,
            success=True,
            metadata=metadata,
        )


class OsvManifestAdvisoryTool(BaseTool):
    """Read exact pins from a requirements file and query OSV for each pin."""

    name = "lookup_manifest_advisories"
    _PIN_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^]]+\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9_.+!-]*)$")
    _NAME_RE = re.compile(r"^requirements.*\.txt$")

    def execute(self, manifest_path: str = "", code_directory: str = None, **kwargs) -> ToolResult:
        if not manifest_path:
            return self._error("Debes indicar la ruta del manifiesto requirements*.txt.")
        candidate = Path(manifest_path)
        try:
            resolved = candidate.resolve()
            base = Path(code_directory).resolve() if code_directory else None
        except OSError:
            return self._error("No se pudo resolver la ruta del manifiesto.")
        if base is not None and not resolved.is_relative_to(base):
            return self._error("El manifiesto está fuera del directorio analizado.")
        if not resolved.is_file() or not self._NAME_RE.fullmatch(resolved.name):
            return self._error("Solo se admite un requirements*.txt existente dentro del target.")

        pins = []
        skipped = []
        try:
            with resolved.open("rb") as f:
                raw_manifest = f.read(MAX_BYTES + 1)
            if len(raw_manifest) > MAX_BYTES:
                raise OSError(f"supera el máximo de {MAX_BYTES} bytes")
            lines = raw_manifest.decode("utf-8", errors="replace").splitlines()
        except OSError as exc:
            return ToolResult(
                content=f"No se pudo leer el manifiesto: {exc}",
                tool_name=self.name,
                success=False,
                error=str(exc),
                metadata={"source": "OSV.dev", "manifest": str(resolved), "coverage_status": "failed",
                          "queried": 0, "skipped_lines": []},
            )
        for number, raw in enumerate(lines, 1):
            line = raw.strip()
            if not line or line.startswith(("#", "--hash=")):
                continue
            # Formato de los lock: "pkg==1.0 ; marcador  # comentario \\". El marcador se
            # ignora a propósito: se consulta la versión aunque no aplique a este sistema.
            pin = re.split(r"\s+#|\s*;", line.removesuffix("\\"))[0]
            match = self._PIN_RE.fullmatch(pin.strip())
            if match:
                pins.append((match.group(1), match.group(2), number))
            else:
                skipped.append(number)

        if not pins:
            coverage_status = "partial" if skipped else "complete"
            return ToolResult(
                content=(f"No hay versiones exactas package==version que la consulta OSV pueda evaluar en {resolved.name}. "
                         f"Líneas omitidas (no interpretadas): {skipped or 'ninguna'}. Cobertura: {coverage_status}."),
                tool_name=self.name,
                success=True,
                metadata={"source": "OSV.dev", "manifest": str(resolved), "queried": 0,
                          "skipped_lines": skipped, "coverage_status": coverage_status},
            )

        lines_out = [f"OSV.dev consulta versiones exactas declaradas en {resolved}:"]
        query_tool = OsvAdvisoryTool()
        successful = 0
        total_advisories = 0
        queried_packages = []
        failures = 0
        for package, version, line_number in pins:
            if failures == MAX_CONSECUTIVE_FAILURES:
                lines_out.append("\nOSV.dev no responde; no se consultaron los demás paquetes.")
                break
            result = query_tool.execute(package=package, ecosystem="PyPI", version=version)
            advisory_records = result.metadata.get("advisories", [])
            queried_packages.append({
                "package": package,
                "ecosystem": "PyPI",
                "version": version,
                "line": line_number,
                "success": result.success,
                "advisories": advisory_records,
            })
            ids = ", ".join(item.get("id", "") for item in advisory_records if item.get("id")) or "none returned"
            lines_out.append(f"\n[requirements.txt:{line_number}] PyPI/{package}@{version}: {len(advisory_records)} advisories; IDs: {ids}")
            failures = 0 if result.success else failures + 1
            if result.success:
                successful += 1
                total_advisories += len(advisory_records)
        coverage_status = "partial" if (skipped or successful != len(pins)) else "complete"
        if skipped:
            lines_out.append(f"\nLíneas omitidas (rangos, includes, URLs o líneas no interpretadas): {skipped}. Cobertura parcial.")
        lines_out.append("\nEsta evidencia indica versiones declaradas, no prueba qué está instalado en una imagen o proceso activo.")
        return ToolResult(
            content="\n".join(lines_out),
            tool_name=self.name,
            success=successful == len(pins),
            metadata={
                "source": "OSV.dev",
                "manifest": str(resolved),
                "queried": len(queried_packages),
                "declared": len(pins),
                "successful_queries": successful,
                "advisory_count": total_advisories,
                "queried_packages": queried_packages,
                "skipped_lines": skipped,
                "coverage_status": coverage_status,
            },
        )
