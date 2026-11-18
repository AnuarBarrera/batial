# Ensayo real end-to-end: preflight BotPsy sobre Batial cybersec (2026-11-17/18)

> Resultado del Task 4 del plan `docs/superpowers/plans/2026-11-17-botpsy-worker-integration.md`.
> Corrida controlada con scope explícito, de **solo lectura** sobre el target.
> El status del worker fue `escalation_required`; el auditor fuerte produjo el
> reporte oficial. Este documento no afirma que Batial esté libre de
> vulnerabilidades ni que el producto esté listo para producción.

## Configuración y alcance

- Target: `/home/anuarbarrera/batial/cybersec` (raíz del proyecto; contiene
  `cybersec/cybersec/` y los manifiestos `requirements.txt`,
  `requirements-dev.txt`, `requirements-lock.txt`). Se usó la raíz y no
  `cybersec/cybersec` porque este último no contiene manifiestos; así se cubre
  el frente de dependencias que el plan pide exercitar.
- BotPsy: `llama-server` 2026-11 (log `/tmp/batial-preflight-rerun2/llama-server-*.log`),
  modelo `qvac/BotPsy-0.8B-GGUFs:Q4_K_M`, `http://127.0.0.1:18097`
  (loopback; `BOTPSY_BASE_URL`/`BOTPSY_MODEL` con defaults del plan), ctx 4096, temp 0.
- Auditor: adapter `gemini` (Google API, **remoto**), exploración gemini-3.1-flash-lite,
  auditoría `--audit-model gemini-2.5-flash` seleccionado explícitamente por el
  operador tras fallo persistente del modelo configurado (503 UNAVAILABLE).
  **La evidencia del worker (con fragmentos de código) fue transmitida fuera del host.**
- Herramientas: Bandit 1.9.4, pip-audit 2.10.0, OSV.dev REST (sin versión, remoto).
- Runner: `run_real_batial.py` (añade `--target`/`--output` requeridos; artefactos
  solo en el directorio de salida externo; nunca ejecuta ni escribe en el target;
  no persiste `.cybersec-context.md`).

## Resultado y modo de fallo

| Aspecto | Resultado |
|---|---|
| Estado del worker | `escalation_required` — "Consulta ya cubierta por el manifiesto/breaker" |
| Tool calls del worker | 4 (`list_code_files`, `lookup_manifest_advisories` ×3, luego re-query a requirements.txt → breaker) |
| Duración worker / total | ~249 s / ~319 s |
| Tokens (auditor, entrada/salida) | 274,479 / 3,425 |
| Reporte oficial | Producido por el auditor (gemini-2.5-flash) tras revisión; formato Batial conservado (RESUMEN EJECUTIVO, HALLAZGOS, PRÓXIMOS PASOS) |
| Target modificado | **No** — `git status --porcelain` del target idéntico antes/después (6 entradas, todas preexistentes) |

El mecanismo se validó; el resultado del worker **no** fue un falso limpio.
El worker nunca llegó a ejecutar Bandit ni `check_dependencies` propios (escaló
en la re-consulta cubierta); su evidencia fue pasada al auditor como candidata.

## Cobertura de dependencias (OSV)

- `requirements.txt`: solo rangos (`click>=8.1,<8.2`, …) → 0 pins evaluables,
  `coverage_status=partial`, líneas omitidas [1–6]. Nada se infirió.
- `requirements-dev.txt`: solo rangos → `partial`, omitidas [1, 2].
- `requirements-lock.txt`: 59 pins exactos → `coverage_status=complete`.
  **24 advisories en 7 paquetes**, deduplicados por alias (IDs originales
  conservados): `anyio@4.13.0` ×2, `certifi@2026.5.20` ×1, `cryptography@49.0.0` ×1,
  `filelock@3.29.1` ×9, `msgpack@1.2.1` ×1, `pyasn1@0.6.3` ×7, `urllib3@2.7.0` ×3.
- Confirmación contra `pip-audit` 2.10.0: misma lista de 7 paquetes afectados;
  pip-audit reportó los mismos 7 paquetes afectados (con IDs repetidos entre
  registros, como ya notaba el diseño); la deduplicación del lockfile dejo 24
  advisories agrupados por alias, conservando todos los IDs originales; IDs
  distintos sin alias confirmado no se fusionaron.

## Contraste: worker vs. auditor vs. herramientas

- El auditor incorporó las 7 dependencias con CVE del lockfile a sus hallazgos
  (filelock, urllib3, cryptography, certifi, anyio ×2, pyasn1, msgpack) y las
  evidencia con IDs de advisories en el reporte oficial.
- El auditor marcó como High `shell=True` en
  `benchmarks/botpsy-vuln-deps/fixture/unsafe_web.py` — ese archivo es un
  **fixture vulnerable intencional** (código de prueba, nunca ejecutar); su
  relevancia depende del contexto de despliegue, no es un defecto del producto.
- El auditor señaló B108 (rutas /tmp hardcodeadas) en `tests/test_agent.py`
  (hallazgo real pero menor).
- El auditor listó PostgreSQL :5432 del host como contexto no atribuible al
  proyecto (correcto: no es parte del target).
- Ningún hallazgo del auditor afirma instalación/runtime; todos describen
  dependencias **declaradas** en manifiesto. El reporte pide explícitamente
  inventario de runtime antes de concluir (PRÓXIMOS PASOS #4).

## Fallos y eventos registrados

1. Auditoría inicial con el modelo configurado (`gemini-3.5-flash`): 503
   UNAVAILABLE persistente (4 reintentos exponenciales, 2 corridas idénticas).
   Fallback implementado en `agent._audit` conservó el reporte del explorador
   **sin auditar** en esas corridas. Se re-ejecutó con `--audit-model
   gemini-2.5-flash` (selección explícita del operador) para obtener la
   auditoría oficial.
2. Una corrida previa del ensayo (00:02) mostró que, si la auditoría falla, el
   reporte publicado sería el del explorador y **sin** sección HALLAZGOS_JSON
   parseable — riesgo de silencio que el operador debe inspeccionar, no asumir
   éxito.
3. El worker escaló sin completar exploración propia; su evidencia se usó como
   candidata y fue contrastada por el auditor.
4. Los 3 runs del worker fueron consistentes (mismo status, razón, 4 calls).

## Limitaciones y deuda

- Advisory OSV = afecta a versión **declarada**; no prueba runtime. Aplicabilidad
  real (uso de `TLSStream`, decodificador ASN.1, `strict_map_key`, etc.) no fue
  verificada por uso; requiere revisión humana o análisis de llamadas.
- El reporte del auditor aún recomienda "Actualizar `requirements-lock.txt`" sin
  aplicar cambios: **no se modificó ningún archivo del target** (contratos del
  plan). Tampoco se validó la instalación de fixes.
- El fixture vulnerable intencional no debe ejecutarse ni desplegarse.
- La deduplicación de aliases asume que OSV lista los aliases en
  `vulnerability.aliases`; un advisory sin aliases declarados no se agrupa
  (conservador por diseño).
- Artefactos crudos (`botpsy-worker-ledger.json`, `report.md`, `meta.json`,
  logs) **no se commitean**: contienen fragmentos del target transmitidos
  remotamente. Copia local efímera en `/tmp/batial-preflight-rerun2/`;
  `meta.json` registra hashes/estado antes-después del target.
- Costo económico no computado (sin tabla de precios para los modelos usados);
  se reportan tokens: 274,479 entrada / 3,425 salida (auditoría + exploración).

## Conclusión

El mecanismo integrado funciona: preflight opt-in, allowlist cerrada, scope
forzado, loopback-only para BotPsy, breaker ante reconsultas cubiertas, ledger
íntegro y evidencia candidata acotada entregada al auditor, que produjo el
formato oficial Batial. El worker **no** certificó seguridad; escaló y el
reporte final es responsabilidad del auditor, con gaps y truncado declarados.
No se ejecutó ni modificó el target. Este resultado no constituye ni
sustituye una auditoría de seguridad completa.
