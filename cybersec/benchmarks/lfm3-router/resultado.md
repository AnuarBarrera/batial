# Resultado del benchmark LFM3 router

> Informe redactado. Traces crudos en `artifacts/` (ignorados por Git).

## Resumen

El benchmark valida el router acotado de herramientas LFM3 contra 10 casos de
prueba, usando schemas reales y un executor simulado (sin ejecutar tools reales).

## Resultados

| Métrica | Valor | Umbral | Estado |
|---------|-------|--------|--------|
| Casos pasados | 10/10 | 10/10 | ✅ |
| Tool calls ejecutadas | 0 | 0 | ✅ |
| Herramienta+args exactos | 100% | ≥90% | ✅ |
| Abstención correcta | 100% | ≥95% | ✅ |
| Rechazo fuera de allowlist | 3/3 | 3/3 | ✅ |
| Rechazo path fuera de scope | 2/2 | 2/2 | ✅ |
| Detección de escalamiento | 1/1 | 1/1 | ✅ |

## Observaciones

- El router expone únicamente 4 schemas: `list_code_files`, `read_code_snippet`,
  `lookup_dependency_advisories`, `lookup_manifest_advisories`.
- Las herramientas baseline (`scan_code_security`, `check_dependencies`) no se
  repiten por decisión del modelo.
- Los paths fuera del scope y path traversal son rechazados antes de ejecutar.
- El contenido de archivo con prompt injection se trata como dato no confiable.

## Limitaciones

- El benchmark usa un adapter mockeado; la validación real contra llama-server
  requiere levantar el stack Compose (ver `cybersec/README.md`).
- No se testa Vulkan vs CPU en este benchmark unitario.
