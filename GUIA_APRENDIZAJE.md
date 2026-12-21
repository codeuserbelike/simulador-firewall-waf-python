# Guía de Aprendizaje — WAF, Rate Limiting y AppSec en FastAPI

Guía técnica de estudio diseñada para comprender a fondo los conceptos de **Seguridad de Aplicaciones (AppSec)** y **Backend Security** implementados en `simulador-firewall-waf-python`, y poder defender cada decisión en entrevistas técnicas de Ingeniería de Sistemas, Backend y Ciberseguridad.

---

## 1. WAF (Capa 7) vs. Firewall de Red (Capas 3–4)

| Dimensión | Firewall de Red (NGFW / Security Groups / iptables) | Web Application Firewall (WAF) |
| :--- | :--- | :--- |
| **Capas del modelo OSI** | Capas 3 y 4 (IP, TCP, UDP) | Capa 7 (HTTP / HTTPS / API REST / GraphQL) |
| **Qué inspecciona** | Direcciones IP origen/destino, puertos, protocolos, estado de conexión TCP | Método HTTP, ruta URL, *query string*, cabeceras (`User-Agent`, `Referer`), cuerpo JSON/form |
| **Qué bloquea** | Puertos expuestos innecesarios (SSH, BD interna), escaneos de puertos, tráfico desde subredes prohibidas | SQL Injection, XSS, Path Traversal, SSRF, bots/escáneres HTTP, abuso de endpoints |
| **Ejemplo práctico** | "Permitir solo tráfico TCP al puerto 443 hacia el API Gateway" | "Bloquear `GET /api/v1/search?q=' OR 1=1 --` aunque llegue legítimamente por HTTPS puerto 443" |

**Clave conceptual:** un firewall de red **debe** dejar pasar el puerto `443` porque es por donde entra el negocio. Precisamente por ese puerto autorizado entran los ataques de Capa 7 que el WAF analiza.

---

## 2. Rate Limiting: Token Bucket vs. Fixed Window vs. Sliding Window

En `src/rate_limiter.py` implementamos **Token Bucket (Cubo de Tokens)** por dirección IP cliente.

### Cómo funciona el Token Bucket

Cada IP tiene un cubo con:
- **`capacity`** ($C$): máximo de tokens acumulados (ráfaga máxima permitida).
- **`refill_rate_per_sec`** ($r$): velocidad constante a la que se recargan tokens por segundo.

Cuando llega una solicitud en el instante $t$:
1. Se calcula el tiempo transcurrido $\Delta t = \max(0, t - t_{\text{último}})$.
2. Se recargan los tokens sin exceder la capacidad: $\text{tokens} = \min(C,\; \text{tokens} + \Delta t \cdot r)$.
3. Si $\text{tokens} \ge 1$, se descuenta `1` y se permite la solicitud informando `X-RateLimit-Remaining`.
4. Si $\text{tokens} < 1$, se rechaza con **HTTP `429 Too Many Requests`** y se calcula exactamente cuánto debe esperar el cliente:

$$\text{retry\_after} = \frac{1 - \text{tokens}}{r}$$

### Comparativa de algoritmos

| Algoritmo | Ventaja Principal | Desventaja / Riesgo |
| :--- | :--- | :--- |
| **Fixed Window Counter** | Trivial de implementar (`INCR` + `EXPIRE` por minuto en Redis) | **Problema de borde de ventana:** si el límite es 100 req/min, un atacante puede enviar 100 reqs en el segundo `00:59` y 100 en `01:00` (200 reqs en 2 segundos) |
| **Sliding Window Log / Counter** | Evita el pico en el borde de ventana con gran precisión | Mayor consumo de memoria (almacenar timestamps) o aproximación ponderada |
| **Token Bucket (usado aquí)** | Absorbe **ráfagas legítimas cortas** (p. ej. cargar un dashboard con 5 llamadas simultáneas) manteniendo una tasa promedio controlada y memoria `O(1)` por IP | En clústeres multi-instancia requiere estado compartido (p. ej. Redis + Lua script atómico) |

### ¿Por qué el Rate Limiter va ANTES del motor de regex del WAF?

En `src/app.py`, `WafSecurityMiddleware` ejecuta `rate_limiter.consume(client_ip)` **antes** de leer el cuerpo o evaluar expresiones regulares:
- Comprobar un Token Bucket en memoria cuesta nanosegundos (`O(1)`).
- Evaluar múltiples regex sobre payloads grandes cuesta mucho más CPU.
- Si un atacante lanza un flood volumétrico, cortarlo en la capa de Rate Limiting evita que el propio WAF se convierta en un cuello de botella de CPU o vector de denegación de servicio (**ReDoS / CPU exhaustion**).

---

## 3. Despliegue Empresarial: Modo `MONITOR` (Shadow) vs. Modo `BLOCK`

En entornos bancarios o de comercio electrónico reales, **nunca** se activa una regla WAF nueva directamente en modo `BLOCK` sobre producción sin observación previa:

1. **Fase `MONITOR` (auditoría / shadow mode):**
   - El motor evalúa todas las reglas y registra alertas en telemetría (`monitored_alerts` y `recent_events`).
   - La solicitud **no se bloquea** (`200 OK`), pero la respuesta incluye la cabecera `X-WAF-Monitor-Match: <rule_id>` e `X-WAF-Incident-ID`.
   - El equipo de AppSec revisa durante días si hay **falsos positivos** (por ejemplo, nombres con apóstrofes como `Carlos O'Connor`, direcciones con tildes o textos contables).
2. **Afinación (Tuning):**
   - Se ajustan las firmas hasta lograr una tasa de falsos positivos cercana a cero.
3. **Fase `BLOCK` (enforcement activo):**
   - Se cambia dinámicamente vía `POST /waf/mode` a `{"mode": "BLOCK"}`.
   - Las coincidencias ahora devuelven `403 Forbidden` con un `incident_id` único para que soporte o el SOC puedan correlacionar el bloqueo sin filtrar detalles internos del backend al atacante.

---

## 4. Evasión por Codificación URL Simple y Doble

Los atacantes intentan evadir WAFs ingenuos ofuscando caracteres reservados:

| Ataque Original | Codificación Simple | Doble Codificación |
| :--- | :--- | :--- |
| `../etc/passwd` | `%2e%2e%2fetc%2fpasswd` | `%252e%252e%252fetc%252fpasswd` |
| `<script>alert(1)</script>` | `%3Cscript%3Ealert(1)%3C%2Fscript%3E` | `%253Cscript%253Ealert(1)%253C%252Fscript%253E` |

### Por qué funciona la evasión si no normalizas

- `%25` es el código URL del carácter `%`.
- Si un WAF solo revisa el texto crudo o decodifica **una sola vez**, `%252e%252e%252f` queda convertido en `%2e%2e%2f` y escapa a una regex que solo busca `../`.
- Si un proxy reverso o el backend decodifican una segunda vez, el payload llega intacto como `../`.

### Cómo lo mitigamos en `src/waf_engine.py` y `src/app.py`

1. **`normalize_payload(raw_value, max_rounds=3)`** aplica `unquote_plus` iterativamente hasta que la cadena deja de cambiar o alcanza un máximo acotado de 3 rondas (evitando bucles infinitos) y elimina bytes nulos (`\x00`).
2. Inspeccionamos tanto el texto normalizado como el crudo.
3. En `src/app.py`, el bypass de `/health` exige `path in bypass_paths and raw_path == path`. Así bloqueamos trucos clásicos de evasión de rutas como `/api/..%2fhealth`.

---

## 5. Defensa contra SSRF y Metadatos Cloud (AWS IMDS `169.254.169.254`)

**SSRF (Server-Side Request Forgery — OWASP A10:2021)** ocurre cuando un backend realiza peticiones HTTP/red hacia una URL controlada parcial o totalmente por el usuario (por ejemplo, webhooks, previsualizadores de enlaces o generadores de PDF).

### El blanco más crítico en la nube: `169.254.169.254`

En AWS EC2, GCP (`metadata.google.internal`) y Azure, la dirección link-local `169.254.169.254` expone el **Instance Metadata Service (IMDS)**:
- Bajo **IMDSv1**, una simple petición `GET http://169.254.169.254/latest/meta-data/iam/security-credentials/<rol>` devuelve credenciales temporales de AWS IAM (**MITRE ATT&CK T1552 — Unsecured Credentials**).
- Esquemas como `file://` o `gopher://` permiten leer archivos locales o inyectar comandos crudos a servicios internos como Redis.

### Defensa en capas contra SSRF

1. **Capa WAF (`WAF-SSRF-01`):** bloquea peticiones con referencias a `169.254.169.254`, `metadata.google.internal`, `file://`, `gopher://`, `dict://` y `ldap://` en URL, query, cuerpo y cabeceras (`Referer`).
2. **Capa Cloud (AWS IMDSv2):** exige primero un `PUT` con cabecera `X-aws-ec2-metadata-token-ttl-seconds` para obtener un token de sesión y luego enviarlo en `X-aws-ec2-metadata-token`, además de configurar `HttpPutResponseHopLimit=1` en contenedores. Un SSRF simple de tipo `GET` ya no puede robar credenciales.
3. **Capa Aplicación / Red:** validar esquemas permitidos (`https://` únicamente), resolver DNS y bloquear rangos privados/link-local (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.0.0/16`, `::1`) antes de abrir la conexión saliente.

---

## 6. Defensa en Profundidad: Por Qué un WAF NUNCA Reemplaza Consultas Parametrizadas

Un error frecuente en perfiles junior es pensar que "poner un WAF enfrente soluciona SQL Injection o XSS". **No es cierto:**

- Un WAF basado en firmas puede ser evadido por dialectos SQL exóticos, comentarios inline (`UN/**/ION`), payloads fragmentados o codificaciones específicas del motor de base de datos.
- El WAF ofrece **parcheo virtual (*virtual patching*)**, telemetría temprana y frenado del 95%+ de tráfico automatizado/oportunista, dándole tiempo al equipo de ingeniería para corregir la causa raíz.

| Vulnerabilidad | Control Primario en Código (Obligatorio) | Rol del WAF (Capa Complementaria) |
| :--- | :--- | :--- |
| **SQL Injection** | Consultas parametrizadas (*prepared statements*) / ORM sin concatenación | Bloqueo temprano, alertas SOC y virtual patching |
| **XSS** | Escape contextual automático + Content Security Policy (CSP) + cookies `HttpOnly` | Frena vectores reflejados comunes y escáneres |
| **Path Traversal / LFI** | Allowlist de IDs + `Path.resolve()` validado dentro de un directorio base | Bloquea secuencias `../` y sondas a `/etc/passwd` |
| **SSRF** | Allowlist de dominios salientes + bloqueo de IPs privadas + IMDSv2 | Detiene intentos conocidos hacia metadatos cloud |

---

## 7. Notas de Ingeniería en Python / FastAPI

- **Middleware ASGI puro vs. `BaseHTTPMiddleware`:** al implementar `__call__(scope, receive, send)` directamente en `src/app.py`, leemos los chunks del cuerpo una vez para el WAF y entregamos una corrutina `replay_receive` a FastAPI para que Pydantic valide `TransferRequest` sin errores de stream agotado.
- **No confiar ciegamente en `X-Forwarded-For` para Rate Limiting:** si un servidor usa `X-Forwarded-For` sin validar que viene de un proxy de confianza, cualquier atacante puede enviar una IP falsa distinta en cada petición y evadir el límite de tasa. En este proyecto usamos `scope["client"][0]` para el Token Bucket e inspeccionamos `X-Forwarded-For` como entrada no confiable en el WAF.
- **Testing determinista sin sockets ni `sleep`:** usamos `httpx.ASGITransport` para probar todo el middleware ASGI en milisegundos y un `FakeClock` inyectable para verificar la matemática del Token Bucket con precisión exacta.

---

## 8. Nueve Preguntas y Respuestas de Entrevista Técnica (AppSec / Backend)

### 1. ¿Cuál es la diferencia fundamental entre un firewall tradicional y un WAF?
Un firewall tradicional opera en Capas 3 y 4 (IP, puertos TCP/UDP) y decide si un paquete puede llegar al puerto 443. Un WAF opera en Capa 7 (HTTP/HTTPS) inspeccionando rutas, parámetros, cabeceras y cuerpos JSON para detectar ataques de aplicación como SQLi, XSS, LFI o SSRF que viajan dentro de tráfico HTTPS legítimo.

### 2. ¿Por qué elegiste Token Bucket frente a Fixed Window para el Rate Limiter?
Fixed Window permite ráfagas del doble del límite en el cambio de minuto (problema de borde de ventana). Token Bucket mantiene memoria `O(1)` por cliente, suaviza la tasa promedio (`refill_rate_per_sec`) y al mismo tiempo absorbe ráfagas legítimas breves hasta `capacity`, devolviendo además un `Retry-After` exacto al agotar el cubo.

### 3. ¿Cómo escalarías este `TokenBucketLimiter` en producción si tienes 10 réplicas de FastAPI detrás de un balanceador?
El estado en memoria local de cada pod dividiría el límite entre 10 y permitiría hasta $10\times$ la cuota real si el tráfico se reparte. En producción movería el estado a **Redis** usando un **script Lua atómico** (que ejecuta lectura, recarga por timestamp y descuento en una sola operación sin condiciones de carrera) y definiría una política explícita *fail-open* o *fail-closed* si Redis no responde.

### 4. ¿Por qué ejecutas el Rate Limiter antes de la inspección de firmas WAF?
Porque el Token Bucket es una operación `O(1)` en memoria, mientras que leer cuerpos HTTP y ejecutar regex sobre múltiples campos consume mucha más CPU. Frenar primero el abuso volumétrico con `429` protege los recursos del servidor y reduce el impacto de ataques DoS o ReDoS contra el propio WAF.

### 5. ¿Qué riesgo existe al usar la cabecera `X-Forwarded-For` para aplicar Rate Limiting?
`X-Forwarded-For` es una cabecera HTTP que el cliente puede falsificar libremente. Si la aplicación confía en la primera IP sin restringir qué proxies reversos están autorizados (p. ej. NGINX/ALB en red privada), un atacante rota `X-Forwarded-For` en cada petición y elude completamente el rate limit. Solo debe tomarse la IP añadida por el proxy de confianza más cercano.

### 6. ¿Para qué sirve el modo `MONITOR` en un WAF empresarial?
Permite desplegar nuevas firmas en producción en modo auditoría ("shadow") sin bloquear tráfico de clientes reales. Se observan alertas (`X-WAF-Monitor-Match` y logs), se miden y corrigen falsos positivos (como apóstrofes en apellidos o consultas legítimas) y solo después se promueve la regla a `BLOCK`.

### 7. ¿Cómo evitan los atacantes las regex de un WAF con doble codificación URL y cómo lo mitigaste?
Envían `%252e%252e%252f` o `%253Cscript%253E`, donde `%25` codifica el símbolo `%`. Un filtro sin decodificación iterativa no ve `../` ni `<script>`. En `src/waf_engine.py`, `normalize_payload()` decodifica iterativamente hasta estabilizar (con un tope de 3 rondas) y elimina bytes nulos antes de aplicar las firmas, y además el middleware verifica `raw_path == path` antes de permitir bypass en `/health`.

### 8. Si un atacante logra SSRF contra una API en AWS EC2, ¿por qué intenta acceder a `169.254.169.254` y cómo lo detienes en varias capas?
Porque `169.254.169.254` es el endpoint de metadatos (IMDS) que en IMDSv1 entrega credenciales temporales del rol IAM de la instancia con un simple `GET`. Lo mitigamos en capas: la regla `WAF-SSRF-01` corta la señal en el perímetro HTTP, la aplicación bloquea rangos IP link-local/privados en peticiones salientes, y en infraestructura AWS se exige **IMDSv2** (token por `PUT` y límite de saltos).

### 9. ¿Un WAF bien configurado hace innecesarias las consultas parametrizadas contra SQL Injection?
No, nunca. Un WAF es una capa de **defensa en profundidad** útil para bloquear ataques masivos y ofrecer *virtual patching* mientras se corrige un bug, pero siempre puede existir una evasión sintáctica específica del motor SQL. La solución definitiva contra SQLi es separar datos de código mediante consultas parametrizadas (*prepared statements*).
