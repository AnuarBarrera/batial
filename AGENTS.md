# Batial: estado del proyecto para cualquier agente o persona

Última actualización: 2026-12-31. Léelo antes de tocar el código. Si cambias algo que lo contradiga, actualízalo.
Este repositorio es **público**: aquí no van claves, rutas personales, datos de clientes ni nombres de otros proyectos.

## Qué es

CLI en Python que analiza la seguridad de un servidor Linux y de su código, y propone parches que decide aplicar una
persona. Idea de fondo: que sirva en servidores pequeños, trabaje por partes y envíe al modelo grande solo lo necesario.
El código está en `cybersec/`; el uso general, en `README.md`; Compose, `review` y sandbox, en `cybersec/README.md`.

## Hasta dónde llegamos

| Parte | Estado |
|---|---|
| Fase 1, diagnóstico (`scan`) | Funciona |
| Fase 2a, propuesta de parches (`--propose-patches`) | Funciona; nunca aplica nada |
| Fase 2b, validar parches en un contenedor (`--validate-patches`) | Funciona; probada con parches reales |
| Revisión por fragmentos (`review`) | Funciona; primero todo el repo y después solo los cambios |
| Router local LFM3 (`--lfm3-worker`) | **Experimental**: arranca y está conectado, pero no es fiable (ver deuda) |
| Fase 2c, aplicar parches solo | No empezada |
| Fase 3, monitoreo continuo | No empezada |

### Proveedores probados con `scan`

Una corrida por fila y sobre versiones distintas del código: orienta, no es un benchmark.

| Opción | Modelo | Costo | Resultado |
|---|---|---|---|
| `--adapter vertex` | `gemini-4-neon` | $2.70 a $3.47 | El mejor en errores finos de lógica; aun así, 2 de sus 5 avisos altos eran falsos |
| `--adapter openai` (OpenRouter) | `meta/muse-ember-1.1` | $0.06 a $0.10 | Lee todo el código; bueno en configuración y diseño; no vio 3 fallas de lógica que Neon sí |
| `--adapter openai` (OpenRouter) | `openai/gpt-6-luna` | $0.03 | Correcto en dependencias; nada en código propio |
| `--adapter gemini` (clave gratuita) | `gemini-3.1-flash-lite` | gratis | Funciona con `--max-rpm 15 --max-tpm 250000`; lee poco y da resultados pobres |

Recomendación: Ember para el día a día y Neon antes de publicar. En el plan gratuito, Google puede usar lo enviado para
mejorar sus productos: no mandes código privado por ahí.

## Reglas que no se deben romper

1. **El modelo no decide el alcance.** `--code-dir`, `--log`, `--host` y `--type` los fija quien ejecuta, y se hacen
   cumplir en el código (`SecurityAgent._authorize_call` y cada herramienta), no en el prompt.
2. **Todo lo analizado es dato no confiable**: archivos, logs, nombres y respuestas del modelo.
3. **Nada sale sin pasar por `redaction.py`.** Es un filtro por patrones, no una garantía.
4. **Nada se aplica al proyecto analizado.** Los parches se guardan fuera de él.
5. **Un análisis que falla no es "todo limpio".** Debe constar como hueco de cobertura.
6. **No creas un hallazgo ni un parche sin reproducirlo.** Pasar las pruebas no basta para aceptar un parche.
7. **El modo 100 % local es un caso principal.** Enviar código a la nube es siempre decisión de una persona.

## Cómo trabajar aquí

```bash
cd cybersec
PATH=$PWD/venv/bin:$PATH venv/bin/python -m pytest --rootdir=. -q     # unas 836 pruebas, menos de 1 minuto
docker build -f docker/pruebas.Dockerfile -t batial/pruebas:latest .  # solo para las pruebas con contenedor real
CYBERSEC_SANDBOX_TEST_IMAGE=batial/pruebas:latest venv/bin/python -m pytest --rootdir=. -q
```

- Primero una prueba que falle y después el arreglo. Los secretos de las pruebas son siempre ficticios.
- Los scans con modelos de pago cuestan dinero y envían código fuera: pide permiso antes de lanzarlos.
- La configuración va en `cybersec/.env` (ignorado por git); el ejemplo está en `cybersec/.env.example`.
- El adaptador de Gemini usa `signal.alarm`: solo funciona en el hilo principal. Para paralelizar, usa procesos.

## Deuda técnica

### LFM3 (la más importante)
- `OpenAICompatAdapter` no transmite los mensajes `system`: LFM3 **nunca recibe `ROUTER_SYSTEM_PROMPT`**.
- `evidence_summary` entra en su prompt sin delimitar como dato no confiable (`lfm3_decision_worker.py`).
- Única medición real: 29 de 100 casos en CPU, con 15 cortados por tiempo. El 10/10 de
  `benchmarks/lfm3-router/resultado.md` usa un modelo simulado: no mide a LFM3.
- El bucle es del modelo grande; LFM3 solo elige herramienta cuando aquel pide evidencia, y puede no usarse nunca.
- Corregir cualquiera de los dos primeros puntos obliga a repetir la medición.

### Seguridad, prioridad baja o media
- `compose.yaml`: faltan `cap_drop`, `no-new-privileges`, `read_only` y límites de recursos, que `compose.review.yaml` sí tiene.
- Imágenes base sin digest; el SHA-256 del modelo GGUF no se comprueba al arrancar.
- `compose.vulkan.yaml` da acceso a más dispositivos de vídeo de los necesarios.
- Sandbox: `/tmp` permite ejecutar, y si Batial corre como root el contenedor también.
- Falta aislar las variables `GIT_*` al ejecutar git sobre repos ajenos, y rechazar redirecciones en OSV y Mailgun.
- `requirements.txt` usa rangos; el lock no lleva hashes.

### Calidad
- Re-escaneo automático de parches solo para Python (bandit) y `requirements*.txt` (OSV).
- Falta una suite con vulnerabilidades conocidas para medir precisión y cobertura; sin ella no se debe empezar la Fase 2c.
- Hallazgos sin campo `aplicabilidad` (solo desarrollo, producción o ambos).
- Con `--audit-model` distinto del principal, el costo mostrado usa el precio de un solo modelo.
- Tras fallar un proveedor `openai` (429 o 5xx) no hay reintentos, a diferencia de Gemini y Claude.

## Siguientes pasos sugeridos

1. Entregar a LFM3 su prompt de sistema, delimitar `evidence_summary` y medir otra vez con casos reales. Con ese
   resultado, decidir si se queda, se cambia o se retira.
2. Endurecer `compose.yaml` y fijar imágenes.
3. Agregar reintentos al adaptador `openai`.
4. Crear la suite de validación con vulnerabilidades conocidas y comparar modelos sobre el mismo código, varias veces.
5. Solo después, decidir entre la Fase 2c y la Fase 3.
