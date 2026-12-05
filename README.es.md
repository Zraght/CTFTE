🌐 English version [README.md](README.md)

# CTFTE — Cloud Threat Detection, Forensics & Triage Engine

**Un motor de detección de amenazas cloud, forense digital y triaje explicable, construido con Python, FastAPI, Machine Learning y PostgreSQL.**

CTFTE nació de un problema muy real: los entornos cloud generan una cantidad enorme de actividad de identidad y API, pero cada entrada de log, por sí sola, rara vez cuenta la historia completa. Una autenticación sospechosa, una llamada API inusual o un cambio de permisos inesperado pueden parecer inofensivos en aislamiento. Sin embargo, cuando se conectan los puntos, esas señales pueden revelar un incidente de seguridad mucho mayor.

Construí CTFTE para explorar cómo esas señales dispersas pueden transformarse en detecciones significativas, incidentes correlacionados y evidencia forense verificable.

El proyecto combina reglas de detección deterministas con machine learning conductual, evaluación de riesgo contextual, correlación de incidentes y preservación de evidencia digital. El objetivo no es solo generar alertas, sino hacer que esas alertas sean comprensibles, rastreables y útiles para la investigación.

> **Estado del proyecto: v0.2.0 — Proyecto de portafolio funcional.** El sistema ha sido evaluado con telemetría de seguridad sintética y reproducible. No ha sido validado en un entorno cloud de producción, y su cobertura de detección está limitada a los escenarios y condiciones documentados y probados.

---

## Qué hace CTFTE

CTFTE procesa actividad de identidad y API en la nube a través de un pipeline modular de detección e investigación:

1. Ingiere y valida telemetría de seguridad.
2. Normaliza los eventos a un esquema común inspirado en ECS y OCSF.
3. Detecta actividad sospechosa usando reglas deterministas y ML conductual.
4. Combina las señales de detección en evaluaciones de amenaza contextuales.
5. Correlaciona eventos relacionados en incidentes y reconstruye sus líneas de tiempo.
6. Preserva evidencia forense y verifica su integridad.
7. Genera recomendaciones de respuesta con autorización explícita del analista.

El proyecto está diseñado como un motor especializado de seguridad defensiva, no como un reemplazo de un SIEM comercial ni de una plataforma SOC completa.

## Capacidades clave

| Capacidad | Implementación |
|---|---|
| Ingesta de telemetría | Ingesta REST validada con límites de tamaño e idempotencia |
| Normalización de eventos | Representación común de eventos inspirada en ECS/OCSF |
| Detección basada en reglas | Reglas deterministas mapeadas a MITRE ATT&CK |
| Detección conductual | Isolation Forest con características de rareza, novedad, secuencia y temporales |
| Detección híbrida | Fusión contextual de señales de reglas y ML |
| Análisis de cuentas de servicio | Perfiles conductuales configurables y detección de desviaciones |
| Evaluación de amenazas | Anomaly Score, Threat Confidence y Risk Score separados |
| Gestión de incidentes | Correlación de eventos, líneas de tiempo, revisiones y triaje de analistas |
| Forense digital | Hashes SHA-256 de evidencia, manifiestos firmados y logs de custodia encadenados por hash |
| Recomendaciones de respuesta | Playbooks de asesoría y aprobación humana |
| Evaluación experimental | Escenarios reproducibles, ground truth y métricas de detección |

## Enfoque de detección

CTFTE utiliza tres mecanismos de detección complementarios.

### 1. Detección determinista

La detección basada en reglas identifica patrones específicos asociados a técnicas de ataque documentadas.

Las reglas de detección implementadas cubren:

| MITRE ATT&CK | Técnica | Enfoque de detección |
|---|---|---|
| T1110 | Brute Force | Ráfagas de fallos de autenticación y patrones de password spraying |
| T1078 | Valid Accounts | Autenticación exitosa tras fallos sospechosos y anomalías contextuales |
| T1087 | Account Discovery | Ráfagas inusuales de enumeración de identidades y cuentas |
| T1098 | Account Manipulation | Cambios sensibles en IAM y permisos |
| T1567 | Exfiltration Over Web Service | Heurísticas de volumen de descarga masiva de almacenamiento |

La cobertura de detección está deliberadamente limitada a estas técnicas implementadas. En particular, T1567 se trata como una heurística basada en volumen, ya que el servicio de destino no puede confirmarse de forma independiente con la telemetría disponible.

### 2. Machine learning conductual

El componente de ML usa Isolation Forest para identificar desviaciones respecto a referencias conductuales aprendidas.

En lugar de depender exclusivamente del volumen de eventos, el proceso de ingeniería de características considera:

- Rareza conductual.
- Nuevas acciones y recursos.
- Patrones de secuencia.
- Características temporales.
- Cambios respecto a la línea base de entrenamiento.
- Características conductuales contextuales.

También hay disponible una compuerta de clasificación supervisada, pero solo se activa cuando los datos etiquetados disponibles son suficientes. El pipeline de detección por defecto es no supervisado.

Se soportan explicaciones SHAP para modelos compatibles basados en árboles, con un fallback explícito cuando SHAP no puede usarse.

### 3. Detección híbrida y puntuación contextual

El motor híbrido combina señales deterministas y de ML para mejorar la cobertura de detección y la relevancia contextual.

Mantiene tres puntuaciones separadas:

- **Anomaly Score:** Mide cuán inusual es un comportamiento respecto a su línea base de referencia. No es una probabilidad de ataque.
- **Threat Confidence:** Representa la fuerza de la evidencia disponible que respalda una hipótesis de amenaza. La calibración se evalúa experimentalmente, pero la puntuación operativa no se expone como una probabilidad calibrada.
- **Risk Score:** Estima la prioridad operativa basándose en la severidad de la detección, la criticidad del activo, los privilegios de identidad, la confianza y factores contextuales.

Mantener estas puntuaciones separadas evita tratar el comportamiento inusual, la fuerza de la evidencia y la urgencia operativa como conceptos intercambiables.

## Perfiles conductuales de cuentas de servicio

Las cuentas de servicio legítimas a menudo realizan actividades que se parecen a comportamientos sospechosos. Un proceso ETL programado puede descargar grandes cantidades de datos, mientras que un servicio de inventario puede enumerar cuentas o recursos.

Excluir simplemente estas identidades de la detección crearía puntos ciegos.

CTFTE usa perfiles declarativos de cuentas de servicio para describir el comportamiento esperado, incluyendo:

- Servicios y acciones cloud autorizados.
- Recursos esperados.
- Rangos de IP confiables.
- Horarios de actividad.
- Límites de eventos y volumen de descarga.
- Excepciones operativas con ticket.

El motor evalúa desviaciones respecto a estas expectativas en lugar de aplicar exclusiones generales.

Una actividad conforme puede contextualizarse sin perder su trazabilidad, mientras que orígenes, horarios, recursos o volúmenes inesperados pueden contribuir a una detección.

Ver [`docs/service-profiles.md`](docs/service-profiles.md).

## Correlación de incidentes y forense digital

Las detecciones individuales se vuelven más útiles cuando pueden investigarse como parte de una secuencia mayor.

El Motor de Correlación de Incidentes conecta eventos relacionados usando identidad, IP de origen, contexto de sesión, servicios cloud, recursos y relaciones temporales.

Soporta:

- Creación de incidentes y correlación de eventos.
- Reconstrucción de líneas de tiempo.
- Revisiones de incidentes cuando llegan eventos tardíos.
- Triaje de analistas, veredictos y notas de investigación.
- Trazabilidad de cambios en incidentes previamente identificados.

### Integridad de evidencia y cadena de custodia

La evidencia forense se trata de forma separada de los datos normalizados y derivados.

El proceso de preservación incluye:

- Identificación de evidencia original.
- Hashing SHA-256.
- Manifiestos de evidencia firmados con Ed25519.
- Registros de custodia encadenados por hash.
- Historial de acceso y transformación.
- Verificación de integridad antes de la generación de informes.

Estos controles proporcionan evidencia verificable de integridad y trazabilidad desde la adquisición documentada. No prueban de forma independiente la autenticidad de la fuente original.

## Respuesta y playbooks

CTFTE genera recomendaciones de respuesta basadas en el tipo de incidente y el contexto.

Los modos operativos soportados son:

- **Advisory:** Las recomendaciones se generan para revisión del analista.
- **Human-approved:** Un analista revisa y autoriza explícitamente la acción propuesta.

La implementación actual no ejecuta acciones automatizadas de contención o remediación. Esto es intencional: las recomendaciones de respuesta deben permanecer auditables y sujetas al control humano.

## Arquitectura

CTFTE está implementado como un **monolito modular** con límites claros entre lógica de negocio, componentes de detección, orquestación de aplicación e infraestructura.

```text
                    Cloud Security Telemetry
                              |
                              v
                    Ingestion & Validation
                              |
                              v
                    Event Normalization
                              |
                    +---------+---------+
                    |                   |
                    v                   v
              Detection Rules      Behavioral ML
                    |                   |
                    +---------+---------+
                              |
                              v
                       Hybrid Fusion
                              |
                              v
                    Contextual Scoring
                              |
                              v
                    Incident Correlation
                              |
                    +---------+---------+
                    |                   |
                    v                   v
              Digital Forensics    Analyst Triage
                    |                   |
                    +---------+---------+
                              |
                              v
                  Response Recommendations
```

El código separa las siguientes responsabilidades:

- `domain/`: Entidades core, eventos normalizados, modelos de detección y conceptos de negocio.
- `ingestion/`: Validación de entrada, normalización, idempotencia y manejo de eventos tardíos.
- `detection/`: Reglas, ML, fusión híbrida, puntuación, contextualización y calibración.
- `incidents/`: Correlación, líneas de tiempo, revisiones y triaje.
- `forensics/`: Preservación de evidencia, firma, custodia e informes.
- `response/`: Definiciones de playbooks y flujos de respuesta controlados.
- `synthetic/`: Telemetría de seguridad reproducible y escenarios de ataque.
- `security/`: Autenticación, autorización, auditoría, rate limiting y controles de seguridad.
- `infrastructure/`: Modelos de base de datos, repositorios y migraciones.
- `application/`: Casos de uso, orquestación, experimentos y ciclo de vida de modelos.
- `api/`: Aplicación FastAPI y endpoints REST.

Para decisiones arquitectónicas y responsabilidades de módulos, ver [`docs/architecture.md`](docs/architecture.md) y [`docs/modules.md`](docs/modules.md).

## Stack tecnológico

| Área | Tecnología |
|---|---|
| Lenguaje | Python 3.11+ |
| Framework API | FastAPI |
| Validación de datos | Pydantic v2 |
| Base de datos | PostgreSQL |
| ORM y persistencia | SQLAlchemy 2 |
| Migraciones de BD | Alembic |
| Procesamiento de datos | Pandas, NumPy |
| Machine Learning | Scikit-learn, Isolation Forest |
| Explicabilidad | SHAP |
| Operaciones criptográficas | SHA-256, Ed25519, HMAC |
| Servidor API | Uvicorn |
| Contenedores | Docker y Docker Compose |
| Testing | Pytest, HTTPX |
| Calidad de código | Ruff |

El proyecto comienza deliberadamente con un monolito modular. No se han introducido infraestructura distribuida, brokers de mensajes ni microservicios sin una necesidad demostrada.

## Primeros pasos

### Requisitos

- Ubuntu u otro entorno Linux compatible.
- Python 3.11 o superior.
- pip y soporte de entornos virtuales de Python.
- Docker y Docker Compose (para el despliegue containerizado).

El proyecto ha sido desarrollado y probado en WSL2 con Ubuntu.

### 1. Clonar el repositorio

```bash
git clone https://github.com/YOUR_USERNAME/CTFTE.git
cd CTFTE
```

Reemplaza `YOUR_USERNAME` con tu nombre de usuario de GitHub.

### 2. Crear un entorno virtual

```bash
python -m venv .venv
source .venv/bin/activate
```

### 3. Instalar dependencias

```bash
pip install -e ".[dev]"
```

### 4. Generar secretos locales de desarrollo

```bash
make dev-env
```

Esto crea un archivo `.env` local con secretos generados aleatoriamente. El script se niega a sobrescribir un archivo existente.

No hagas commit de `.env` ni de credenciales reales al control de versiones.

### 5. Iniciar la API

```bash
ctfte serve --reload
```

La documentación de la API está disponible en:

`http://127.0.0.1:8000/docs`

La configuración de desarrollo por defecto usa SQLite. PostgreSQL está disponible para el despliegue containerizado.

## Ejecutar el laboratorio

CTFTE incluye un laboratorio de seguridad sintético y reproducible.

### Demostración end-to-end

```bash
ctfte lab-demo --out out/demo
```

Este comando demuestra el ciclo de procesamiento principal, incluyendo ingesta de telemetría, entrenamiento de modelos, detección, correlación de incidentes, procesamiento de eventos tardíos, preservación de evidencia, generación de manifiestos y reportes.

### Evaluación experimental completa

```bash
ctfte lab-evaluate --out reports
```

El protocolo de evaluación completo incluye comparaciones de ablación, semillas reservadas, escenarios extendidos y experimentos de calibración.

Para una evaluación rápida de una sola semilla:

```bash
ctfte lab-evaluate --quick --out reports
```

### Selección de características ML

```bash
ctfte lab-select-model --out reports
```

### Generar telemetría sintética

```bash
ctfte lab-generate --out out/lab
```

El laboratorio genera datasets sintéticos e información de ground truth correspondiente. No requiere acceso a una cuenta cloud real.

## Migraciones de base de datos

El proyecto usa Alembic para gestionar la evolución del esquema de base de datos.

```bash
ctfte db-upgrade
```

Para una instalación existente creada antes de que se introdujera Alembic, sigue el procedimiento de migración única documentado en las instrucciones del proyecto:

```bash
ctfte db-stamp
ctfte db-upgrade
```

Para inspeccionar la revisión actual:

```bash
ctfte db-current
```

Para despliegues en producción, ejecuta las migraciones con un rol de base de datos privilegiado y mantén el rol de base de datos de la aplicación restringido a los permisos que necesita.

## Despliegue con Docker

Genera secretos locales:

```bash
python scripts/generate_secrets.py
```

Construye e inicia los servicios:

```bash
docker compose up --build -d
```

Verifica la disponibilidad de la aplicación:

```bash
curl http://127.0.0.1:8000/health/ready
```

La configuración de Docker usa secretos montados, un contenedor de aplicación no-root, un sistema de archivos de solo lectura y un servicio PostgreSQL que no se publica directamente al host.

El modo producción aplica requisitos de configuración más estrictos y deshabilita la documentación de desarrollo y los endpoints del laboratorio.

Ver [`docs/deployment-cloud.md`](docs/deployment-cloud.md) para detalles de despliegue.

## Resumen de la API

La API REST está protegida por autenticación con API key y control de acceso basado en roles.

| Método | Endpoint | Propósito |
|---|---|---|
| `GET` | `/health/ready` | Disponibilidad de la aplicación |
| `POST` | `/v1/ingest/events` | Ingestar entradas de eventos de seguridad normalizados |
| `GET` | `/v1/incidents` | Listar y filtrar incidentes |
| `GET` | `/v1/incidents/{id}/timeline` | Obtener la línea de tiempo de un incidente |
| `GET` | `/v1/incidents/{id}/revisions` | Inspeccionar revisiones de incidentes |
| `POST` | `/v1/incidents/{id}/evidence/preserve` | Preservar evidencia forense |
| `POST` | `/v1/incidents/{id}/manifest` | Generar un manifiesto de evidencia firmado |
| `POST` | `/v1/incidents/{id}/evidence/verify` | Verificar la integridad de la evidencia |
| `GET` | `/v1/incidents/{id}/report` | Generar un informe de investigación |
| `POST` | `/v1/incidents/{id}/playbook-runs` | Crear una ejecución de playbook controlada |

Todas las peticiones protegidas requieren el header `X-API-Key`.

La API soporta cuatro roles:

- `viewer`
- `ingestor`
- `analyst`
- `admin`

La interfaz OpenAPI de desarrollo proporciona los esquemas completos de endpoints y ejemplos de peticiones.

## Resultados experimentales

Todos los resultados reportados son generados por el laboratorio sintético reproducible. Las cifras a continuación comparan el benchmark original con las mejoras introducidas en v0.2.0.

### Benchmark original — semilla 42

| Configuración | Precisión | Recall | F1 | FPR |
|---|---:|---:|---:|---:|
| Rules | Ver informe completo | Ver informe completo | Ver informe completo | Ver informe completo |
| ML-only, baseline original | — | 0.0526 | — | — |
| Hybrid, baseline original | 0.6786 | 1.0000 | 0.8085 | 0.1731 |
| Hybrid + service profiles | 0.9268 | 1.0000 | 0.9620 | 0.0288 |
| Hybrid + behavioral ML (v0.2.0) | 0.9500 | 1.0000 | 0.9744 | 0.0192 |

La configuración mejorada también elevó el Recall de ML-only a **0.3158** en el benchmark original.

### Evaluación con semillas reservadas

A través de semillas independientes 301–303:

- El Recall de Hybrid se mantuvo en 1.0.
- El FPR de Hybrid osciló entre 0.030 y 0.037.
- El Recall de ML-only osciló entre 0.55 y 0.84.
- El FPR de ML-only alcanzó hasta 0.061.

### Calibración

Usando la metodología de evaluación corregida sobre todas las unidades de evaluación:

| Métrica | Antes de calibración | Después de calibración Platt |
|---|---:|---:|
| ECE | 0.156 | 0.070 |
| Brier Score | 0.140 | 0.126 |

El Brier Score original de 0.2144 no es directamente comparable porque su cálculo excluía unidades de evaluación sin alertas emitidas.

Estos resultados demuestran mejoras dentro de la población experimental sintética. No deben interpretarse como garantías de detección en producción.

Los informes completos, la metodología y los artefactos generados están disponibles en [`docs/experimental-results.md`](docs/experimental-results.md) y [`docs/results/`](docs/results/).

## Consideraciones de seguridad y limitaciones

La seguridad y la integridad de la evidencia son preocupaciones centrales del diseño, pero el proyecto tiene limitaciones explícitas.

- **Telemetría sintética:** Los resultados experimentales no establecen rendimiento contra cargas de trabajo cloud reales.
- **Cobertura de detección limitada:** Solo se soportan las técnicas MITRE ATT&CK documentadas y las condiciones implementadas.
- **Sin conector cloud de producción:** La versión actual acepta esquemas de eventos documentados y datos del laboratorio sintético; no se integra directamente con AWS o Azure.
- **Líneas base conductuales:** La línea base de ML asume datos de entrenamiento benignos y puede verse afectada por envenenamiento o deriva conductual legítima.
- **Perfiles de servicio:** Su efectividad depende de expectativas precisas definidas por el operador.
- **Técnicas sigilosas:** Algunos comportamientos aislados y evasivos permanecen sin detectar, como se documenta en los resultados experimentales.
- **Transferencia de calibración:** La calidad de la calibración depende de la población y la distribución de clases usadas durante el ajuste.
- **Limitaciones de T1567:** La implementación actual usa heurísticas de volumen de descarga y no puede confirmar de forma independiente el servicio de destino.
- **Timestamps forenses:** El sistema no utiliza una autoridad de timestamp externa de confianza.
- **Escalado operativo:** El rate limiting y el bloqueo de análisis son actualmente locales al proceso.
- **Serialización de modelos:** Los artefactos de modelo firmados y confinados todavía usan serialización basada en pickle, lo que conlleva riesgos de seguridad inherentes.
- **Aseguramiento de seguridad:** El proyecto no ha pasado por una prueba de penetración independiente.

Estas limitaciones están documentadas deliberadamente. Definen el alcance actual en lugar de ocultarse detrás de afirmaciones de seguridad amplias.

## Documentación del proyecto

Hay material técnico adicional disponible en el directorio `docs/`:

| Documento | Descripción |
|---|---|
| [Arquitectura](docs/architecture.md) | Arquitectura y límites de componentes |
| [Modelo de datos](docs/data-model.md) | Estructuras de datos de eventos, incidentes y evidencia |
| [Escenarios](docs/scenarios.md) | Escenarios sintéticos y mapeo MITRE ATT&CK |
| [Puntuación](docs/scoring.md) | Metodología de fusión de detección y puntuaciones |
| [Perfiles de servicio](docs/service-profiles.md) | Políticas conductuales de cuentas de servicio |
| [Metodología ML](docs/ml-methodology.md) | Ingeniería de características y evaluación de modelos |
| [Calibración](docs/calibration.md) | Experimentos de calibración de Threat Confidence |
| [Seguridad](docs/security.md) | Controles de seguridad y limitaciones conocidas |
| [Resultados experimentales](docs/experimental-results.md) | Benchmark completo y análisis de evaluación |
| [Despliegue](docs/deployment-cloud.md) | Consideraciones de despliegue en contenedores y cloud |
| [Decisiones](docs/decisions.md) | Decisiones arquitectónicas y trade-offs |

## Dirección del proyecto

La versión actual se centra en construir un flujo de trabajo de detección e investigación completo y testeable antes de introducir infraestructura adicional.

Las posibles extensiones futuras incluyen adaptadores de telemetría cloud real, infraestructura compartida de rate limiting, serialización de modelos más segura, garantías más sólidas de almacenamiento de evidencia, detección conductual ampliada y observabilidad operativa adicional.

Estas son direcciones futuras, no capacidades reclamadas por la implementación actual.

## Licencia

Este proyecto se distribuye bajo la Licencia MIT. Ver [`LICENSE`](LICENSE).

---

**Construido como una exploración práctica de ingeniería de seguridad cloud, detección conductual de amenazas, arquitectura backend y forense digital.**