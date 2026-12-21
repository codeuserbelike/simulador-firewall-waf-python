# Simulador Mini-WAF & Token-Bucket Rate Limiter (FastAPI)

[![CI](https://github.com/codeuserbelike/simulador-firewall-waf-python/actions/workflows/ci.yml/badge.svg)](https://github.com/codeuserbelike/simulador-firewall-waf-python/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.14-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.165-009688?logo=fastapi&logoColor=white)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)

Proyecto defensivo de **Seguridad de Aplicaciones (AppSec) y Backend Security** que implementa un **Web Application Firewall (WAF) ligero** y un **limitador de tasa por algoritmo Token Bucket** integrados como middleware ASGI puro sobre un *API Gateway* bancario en **FastAPI**.

El objetivo es demostrar cómo proteger APIs críticas frente a vectores **OWASP Top 10 / MITRE ATT&CK** y ráfagas volumétricas sin sacrificar observabilidad, mantenibilidad ni despliegues seguros en producción (modo sombra `MONITOR` vs. bloqueo activo `BLOCK`).

> ¿Quieres estudiar la teoría detrás de cada decisión arquitectónica y preparar entrevistas técnicas de AppSec? Consulta la [Guía de Aprendizaje](GUIA_APRENDIZAJE.md).

---

## Arquitectura de Inspección HTTP

Cada solicitud HTTP entrante atraviesa una tubería defensiva ordenada para minimizar latencia y evitar agotamiento de CPU antes de ejecutar expresiones regulares:

```mermaid
flowchart TD
    A["Cliente HTTP / API Consumer"] --> B{"¿Ruta de control o liveness?<br/>/health, /waf/stats, /waf/mode"}
    B -- "Sí (coincidencia exacta raw_path)" --> G["FastAPI Endpoint"]
    B -- "No" --> C["1. Token Bucket Rate Limiter (O(1) por IP)"]
    C -- "Sin tokens" --> D["HTTP 429 Too Many Requests<br/>Retry-After + X-RateLimit-Remaining: 0"]
    C -- "Token consumido" --> E["2. Normalización URL iterativa<br/>(anti doble-codificación %252e%252e)"]
    E --> F{"3. Motor de Firmas WAF<br/>(5 categorías OWASP / MITRE)"}
    F -- "Sin coincidencias" --> G
    F -- "Coincidencia + Modo BLOCK" --> H["HTTP 403 Forbidden<br/>JSON con incident_id y rule_id"]
    F -- "Coincidencia + Modo MONITOR" --> I["Registra alerta + cabecera<br/>X-WAF-Monitor-Match"] --> G
```

### Decisiones Clave de Diseño Defensivo

- **Rate Limiting antes del WAF:** el algoritmo **Token Bucket** (`src/rate_limiter.py`) es `O(1)` y thread-safe por IP cliente; frena ráfagas abusivas con `429 Too Many Requests` antes de invertir CPU en inspección de cuerpos o regex.
- **Anti-evasión por normalización iterativa:** `normalize_payload()` decodifica hasta 3 rondas de codificación URL para detectar payloads con codificación simple (`%2e%2e%2f`, `%3Cscript%3E`) y doble (`%252e%252e%252f`, `%253Cscript%253E`), además de evaluar `raw_path` para evitar bypasses de allowlist mediante segmentos `..`.
- **Middleware ASGI puro con replay de cuerpo:** `WafSecurityMiddleware` (`src/app.py`) lee el cuerpo JSON para inspeccionarlo y luego lo reproduce fielmente hacia los endpoints Pydantic de FastAPI.
- **Modo `MONITOR` (Shadow Audit) vs. `BLOCK`:** permite validar reglas nuevas contra tráfico real emitiendo la cabecera `X-WAF-Monitor-Match` y registrando telemetría sin interrumpir transacciones legítimas.
- **Inyección de reloj determinista:** `TokenBucketLimiter` acepta un `clock` inyectable, permitiendo pruebas de ráfaga y recarga 100% reproducibles sin `time.sleep`.

---

## Reglas WAF y Mapeo OWASP / MITRE ATT&CK

| ID de Regla | Categoría | Severidad | Campos Inspeccionados | Referencia OWASP | MITRE ATT&CK | Ejemplos Detectados |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| `WAF-SQLI-01` | SQL Injection | **CRITICAL** | Path, Query, Body, Headers | `OWASP A03:2021` | `T1190` | `UNION SELECT`, `' OR 1=1`, `; DROP TABLE`, `SLEEP(` |
| `WAF-XSS-01` | Cross-Site Scripting (XSS) | **HIGH** | Path, Query, Body, Headers | `OWASP A03:2021` | `T1190` | `<script>`, `onerror=`, `javascript:`, `%253Cscript%253E` |
| `WAF-LFI-01` | Path Traversal / LFI | **HIGH** | Path, Query, Body, Headers | `OWASP A01:2021` | `T1190` | `../`, `%2e%2e%2f`, `/etc/passwd`, `win.ini` |
| `WAF-SSRF-01` | SSRF Cloud Metadata / URI | **CRITICAL** | Path, Query, Body, Headers | `OWASP A10:2021` | `T1552` | `169.254.169.254`, `metadata.google.internal`, `file://`, `gopher://` |
| `WAF-BOT-01` | Escáneres Automatizados | **MEDIUM** | `User-Agent` | `OWASP A05:2021` | `T1595` | `sqlmap`, `nikto`, `dirbuster`, `nmap`, `masscan` |
| `RATE-LIMIT-429` | Exceso de Tasa (Token Bucket) | **MEDIUM** | IP cliente | `OWASP API4:2023` | `T1498` | Ráfagas que superan la capacidad del bucket por IP |

> Cabeceras HTTP inspeccionadas por las firmas de contenido: `User-Agent`, `Referer` y `X-Forwarded-For`.

---

## Resultados Reales de la Simulación Offline

Al ejecutar `python main.py`, se envían **42 solicitudes HTTP sintéticas** directamente contra el stack ASGI de FastAPI (sin abrir sockets) y se genera el reporte estructurado en [`reports/resumen_waf.json`](reports/resumen_waf.json):

| Métrica de Simulación | Resultado | Descripción |
| :--- | :---: | :--- |
| Solicitudes HTTP simuladas | **42** | 4 fases (tráfico legítimo, ataques `BLOCK`, modo `MONITOR`, ráfaga `429`) |
| Probes `/health` (bypass) | **2** | 100% `200 OK` sin consumir tokens ni inspección |
| Solicitudes inspeccionadas | **40** | Evaluadas por Token Bucket + Motor WAF |
| Permitidas (`200 OK`) | **23** | 16 legítimas + 2 auditadas en `MONITOR` + 5 dentro de capacidad de ráfaga |
| Bloqueadas por WAF (`403`) | **12** | **100.0%** de tasa de bloqueo sobre los 12 ataques en modo `BLOCK` |
| Bloqueadas por Rate Limit (`429`) | **5** | Excedente de ráfaga de 10 reqs contra bucket de capacidad 5 (`Retry-After: 1`) |
| Alertas en modo `MONITOR` | **2** | `WAF-SQLI-01` y `WAF-BOT-01` auditadas con `X-WAF-Monitor-Match` |
| Falsos positivos en tráfico legítimo | **0** | 16/16 operaciones bancarias con tildes y apóstrofes permitidas |

### Distribución de Detecciones por Regla

| Regla | Detecciones Totales | Bloqueadas (`403`) | Auditadas (`MONITOR`) |
| :--- | :---: | :---: | :---: |
| `WAF-SQLI-01` | **4** | 3 | 1 |
| `WAF-XSS-01` | **2** | 2 | 0 |
| `WAF-LFI-01` | **2** | 2 | 0 |
| `WAF-SSRF-01` | **3** | 3 | 0 |
| `WAF-BOT-01` | **3** | 2 | 1 |

---

## Endpoints del API Gateway Bancario

| Método | Ruta | Protección | Descripción |
| :--- | :--- | :---: | :--- |
| `GET` | `/health` | Bypass | Liveness probe para balanceadores y orquestadores |
| `GET` | `/api/v1/accounts/{account_id}` | Rate Limit + WAF | Consulta cuentas bancarias demo (`ACC-1001`, `ACC-1002`, `ACC-1003`) |
| `POST` | `/api/v1/transfers` | Rate Limit + WAF | Registra transferencias demo validadas con Pydantic |
| `GET` | `/api/v1/search?q=...` | Rate Limit + WAF | Búsqueda segura en memoria sobre movimientos demo |
| `GET` | `/waf/stats` | Control Plane | Telemetría viva de contadores, hits por regla y eventos recientes |
| `POST` | `/waf/mode` | Control Plane | Cambia dinámicamente entre `{"mode": "BLOCK"}` y `{"mode": "MONITOR"}` |

---

## Instalación y Uso Local

### 1. Instalar dependencias

```bash
python -m venv .venv
# Windows (PowerShell):
.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Ejecutar la simulación offline y generar el reporte JSON

```bash
python main.py
```

### 3. Ejecutar la suite de pruebas unitarias e integración ASGI

```bash
python -m pytest -v
```

### 4. Levantar el servidor FastAPI en vivo con Uvicorn

```bash
uvicorn src.app:app --reload --host 127.0.0.1 --port 8000
```

Ejemplos rápidos de prueba local con `curl`:

```bash
# Liveness check (bypass)
curl http://127.0.0.1:8000/health

# Solicitud legítima (200 OK)
curl http://127.0.0.1:8000/api/v1/accounts/ACC-1001

# Intento SQLi simulado (403 Forbidden con incident_id y rule_id)
curl -i "http://127.0.0.1:8000/api/v1/search?q=%27%20OR%201%3D1%20--"

# Cambiar a modo sombra MONITOR y consultar telemetría
curl -X POST http://127.0.0.1:8000/waf/mode -H "Content-Type: application/json" -d '{"mode":"MONITOR"}'
curl http://127.0.0.1:8000/waf/stats
```

---

## Estructura del Proyecto

```text
simulador-firewall-waf-python/
├── .github/
│   ├── workflows/ci.yml        # CI en Python 3.14: pytest, main.py y Bandit SAST
│   └── dependabot.yml          # Actualizaciones semanales de pip y GitHub Actions
├── reports/
│   └── resumen_waf.json        # Telemetría generada por la simulación determinista
├── src/
│   ├── __init__.py
│   ├── rate_limiter.py         # Algoritmo Token Bucket thread-safe con reloj inyectable
│   ├── waf_engine.py           # Motor de firmas OWASP/MITRE, normalización URL y métricas
│   └── app.py                  # FastAPI Banking Gateway + middleware ASGI defensivo
├── tests/
│   ├── __init__.py
│   └── test_waf.py             # 7 pruebas unitarias y de integración ASGI
├── main.py                     # Simulación offline de 42 solicitudes HTTP y reporte JSON
├── requirements.txt            # Dependencias fijadas
├── GUIA_APRENDIZAJE.md         # Guía técnica de estudio y 9 preguntas de entrevista AppSec
├── LICENSE                     # Licencia MIT (2026 Orlando Mo Chen)
└── README.md
```

---

## Aviso Defensivo y Alcance Educativo

Este proyecto es un **simulador 100% defensivo y educativo** orientado a arquitectura de seguridad en backend (AppSec). Todos los datos bancarios y payloads de prueba son sintéticos y se ejecutan localmente en memoria. Un WAF perimetral forma parte de una estrategia de **defensa en profundidad** y nunca sustituye controles primarios en el código fuente (consultas parametrizadas, codificación contextual, validación estricta de esquemas y políticas cloud como AWS IMDSv2).
