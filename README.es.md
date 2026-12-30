# SAURON ASM

<p align="center">
  <img src="https://repository-images.githubusercontent.com/1379076895/c73de05c-e09a-44c6-af00-c0d63f7acafc" alt="Sauron ASM — gestión de superficie de ataque de código abierto. Conoce tu superficie antes que ellos." width="100%">
</p>

**Plataforma de gestión de superficie de ataque externa (ASM)** — descubre, monitorea y evalúa todo lo que tu organización expone a internet, desde un solo dashboard.

Sauron mapea la huella externa de tu empresa (dominios, subdominios, IPs, puertos abiertos, endpoints, tecnologías, apps móviles, archivos expuestos, paneles de administración), la escanea en busca de vulnerabilidades y malas configuraciones, registra cómo cambia la superficie en el tiempo, y usa una capa de IA para separar la señal del ruido.

> 🇬🇧 [English version](README.md)

---

## Lo que hace

- **Inventario centrado en la empresa** — todo cuelga de una empresa: dominios raíz, subdominios, IPs, hosts vecinos (dominios co-alojados vía reverse IP), endpoints, tecnologías y apps móviles. Registro de primera/última vez visto con deltas reales entre escaneos.
- **Descubrimiento multi-fuente** — crt.sh (incluye coincidencia por organización O=), Certificate Spotter, Wayback Machine, permutaciones, grep.app, GitHub, reverse IP, y llaves opcionales de SecurityTrails / OTX / Hunter / HIBP.
- **Descubrimiento asistido por IA** — un LLM propone dominios probables de la empresa y los verifica (DNS/HTTP) antes de que entren al inventario; las apps móviles encontradas en App Store / Google Play son clasificadas por el LLM como oficiales / sospechosas / no relacionadas.
- **Flujo de revisión** — los activos sospechosos (p. ej. apps de terceros con marcas que colisionan) se pueden aprobar (pasan a monitoreo oficial) o rechazar, individualmente o en lote.
- **Herramientas reales de escaneo** — nuclei, subfinder, httpx, katana, naabu y trufflehog vienen dentro de la imagen del backend, junto a ~34 módulos propios: TLS, headers, cookies, seguridad de correo (SPF/DMARC), archivos expuestos, paneles admin, minería de secretos en JS, buckets cloud, exposición de APIs/docs (incl. Postman y GitHub), filtrado de credenciales, fuzzing inteligente con wordlists curadas + rutas dirigidas por LLM (se detiene ante muros de WAF y cuando un host deja de responder), y más. Un **detector** con navegador headless (Chromium + Wappalyzer) lee las tecnologías que una página solo muestra al ejecutar su JavaScript.
- **Versiones aunque la página las oculte** — cuando el fingerprint encuentra un producto pero no su versión, se toma de las versiones de librerías detectadas en los JS (Next.js…), y la de WordPress de su feed RSS o de su export OPML. Después nuclei ejecuta solo sus propias plantillas de detección para las tecnologías que siguen sin versión (el endpoint de versión o la página de login de un producto, el readme.txt de un plugin de WordPress): plantillas de solo lectura GET/HEAD, sin servidor externo (`-ni`), unas pocas peticiones por host.
- **Versiones de servicios desde los puertos abiertos** — de los puertos que encuentra naabu se lee lo que cada servicio dice de sí mismo: OpenSSH y Dropbear, vsftpd / ProFTPD / FileZilla, Exim / Postfix / Sendmail, Dovecot, el handshake de MySQL / MariaDB y la cabecera Server de los puertos web alternativos. Entran al inventario de tecnologías, y al cruce de CVE, con la versión que declara el banner; nada se deduce del número de puerto.
- **Versiones de dependencias desde manifiestos expuestos** — un `composer.lock`, `composer.json`, `package-lock.json`, `package.json` o `yarn.lock` que el sitio sirve se reporta como exposición y además se lee: cada dependencia con versión exacta pasa a ser una tecnología (`laravel/framework (composer)`, `lodash (npm)`) cruzada con los avisos de su registro. Los rangos de versión no son versiones y se dejan fuera.
- **Huellas que se pueden explicar** — cada tecnología guarda quién la detectó (una cabecera, una cookie, el HTML de la página, el meta generator, httpx o el detector con navegador, una plantilla de nuclei, el banner de un puerto, un manifiesto) y se muestra junto a ella en la ficha del escaneo. Un host que responde con una página de desafío de WAF o anti-bots (Cloudflare, Radware, DataDome, PerimeterX, Imperva, Akamai, AWS WAF…) no se analiza: esa página es del proveedor, no del sitio, y leerla inventaría tecnologías.
- **Descubrimiento y escaneo de vulnerabilidades son pipelines separados** — cada uno con su interruptor y su recurrencia (diaria / semanal / mensual) por dominio, por empresa y global. Los escaneos de vulnerabilidades pueden saltarse el descubrimiento y evaluar solo los activos inventariados.
- **Agent Scan** — un agente de IA autónomo que razona sobre los resultados deterministas, decide los siguientes pasos y narra lo que hace en tiempo real.
- **Rating de seguridad** — letra estilo Xpanse por dominio y por empresa, con scoring consciente de saturación, gráficos de tendencia histórica y coherencia entre badge y letra.
- **Flujo de remediación** — hallazgos persistentes con fingerprint (abierto / aceptado / corregido / falso positivo), detección de auto-corregidos en escaneos completos posteriores, y mapeo de cumplimiento a NIST CSF, ISO 27001, PCI DSS y CIS Controls.
- **Escaneo automático de cobertura** — opcional (apagado por defecto), solo corre dentro de una ventana horaria (por defecto 22:00–06:00 en la zona horaria configurada) y rellena los workers libres: sondea los hosts sin sondear, escanea los vivos que nunca se escanearon y luego los más antiguos, se turna entre empresas, revisa los hosts caídos cada semana y nunca los escanea. El tope diario, el lote y la antigüedad son ajustes; el dashboard muestra las barras de cobertura con un enlace a cada hueco.
- **Los hosts que se caen quedan en espera, no se resuelven** — cuando un host está caído de forma confirmada (dos comprobaciones fallidas seguidas, o caído 24 h), sus hallazgos abiertos y aceptados pasan a **fuera de línea**: guardan su estado anterior y la fecha en que se cayó, salen del puntaje y de los conteos, y se muestran en gris en la vista CVE, remediación, los CSV y los PDF. Vuelven solos cuando el host responde de nuevo. Tras 30 días caído, o cuando su nombre ya no resuelve, se sugiere **dar de baja** el host: hacerlo cierra sus hallazgos, que se reabren si vuelve a verse. Un hallazgo fuera de línea aún puede descartarse como falso positivo.
- **Analítica** — las barras de cobertura tienen tres partes que no se solapan: escaneado estando en línea, fuera de línea (caído confirmado) y pendiente, con el total. Una línea de tiempo muestra cuántos hallazgos siguen vivos cada día por categoría (vulnerabilidad, mala configuración, exposición de datos/activos, info), con una casilla para mostrar u ocultar cada una.
- **Escaneos por empresa** — Analítica muestra cuántos escaneos ha tenido cada empresa: en total y en los últimos 30 días, por tipo (completo, por host, por módulo, descubrimiento, agente), cuántos fallaron o se interrumpieron, cuáles están en curso y cuándo empezó el último.
- **Hecho para inventarios grandes** — el dashboard carga todas las empresas (sin tope) y pagina las tablas de empresas y de hosts; la búsqueda de hosts toma un nombre exacto como solo ese host, `*.acme.com` como sus subdominios y cualquier otro texto como "contiene" (las mismas reglas en remediación). Las respuestas van comprimidas con gzip, el dashboard consulta solo los escaneos en curso y recarga solo las empresas que se están escaneando, y un escaneo recién terminado sale como completado en el historial al instante.
- **Remediación global** — una vista de todas las empresas (`/remediations`) junto a la de cada empresa. Sus filtros se encadenan como un embudo: eliges una empresa y las casillas de estado, tipo y veredicto de IA cuentan solo los hallazgos de esa empresa, y así en todas las direcciones; cada filtro tiene marcar todo / desmarcar todo.
- **Triage con IA que solo sugiere** — el LLM juzga lo que las reglas no pueden: rutas filtradas, menciones de la marca en GitHub/Postman, CVE de librerías del navegador, CVE del feed cuya versión no se pudo comparar (a partir de la descripción y condiciones del propio CVE) y páginas de administración (a partir de un resumen de título, campo de contraseña y formularios). Responde confirmado, público por diseño o ruido, nunca cambia un estado ni la calificación, y ante la duda responde «confirmado». Los frameworks full-stack (Next.js…) conservan sus CVE del lado servidor. Si cambia un prompt, se vuelven a pedir los veredictos dados con el anterior.
- **Menos falsos positivos en paneles de administración** — los hosts que responden 401 por igual son una regla del host, no muchos paneles; una página grande con palabras sueltas («login», «dashboard») es una plantilla de aplicación salvo que muestre un campo de contraseña o un producto conocido; un actuator de Spring es crítico solo cuando su índice lista endpoints sensibles.
- **Secretos según lo que valen** — una coincidencia de patrón prueba que una cadena tiene la forma de una llave, no que abra algo. Las formas que se publican en el navegador por diseño (llaves de Google API, llaves publicables de Stripe, candidatas genéricas cerca de la palabra «key») quedan limitadas a medio o bajo hasta que algo las verifique; las formas que solo pueden ser privadas (llaves privadas, tokens de GitHub / Stripe live / Slack, credenciales en una URL) conservan su severidad. Una llave que la pasarela acepta es crítica por sí sola. Cada línea lleva su propia severidad, así que una llave real ya no hace que la lista de endpoints parezca crítica.
- **Descubrimiento de WAF/CDN más allá de las cabeceras** — además de cabeceras, cookies y página de bloqueo (más fabricantes: Azure, Google Cloud Armor, Akamai, Citrix, Barracuda, FortiWeb, DataDome, Radware) y, si no hay ninguna marca, cómo responde el host a peticiones inertes con aspecto de ataque (SQLi, XSS, traversal, un user-agent de escáner: rechazadas mientras una petición normal pasa indica un WAF), el veredicto integra la huella de tecnologías, los destinos CNAME y las IP (rangos publicados por Cloudflare / CloudFront / Fastly, renovados cada día) y el frontal que comparten los hosts hermanos de la misma empresa (una inferencia, confianza 50, que nunca se transmite). Un host que no responde no recibe veredicto. WAF y CDN son dos veredictos separados: un CDN no sustituye a un WAF (sin ninguno el hallazgo es medio, solo detrás de un CDN es bajo, con un WAF no hay hallazgo). Una marca que solo dice dónde está alojado el sitio (el front end de Google, un API Gateway de AWS, un Application Gateway de Azure) se muestra como hosting, no como protección: Cloud Armor y el WAF de Application Gateway solo se nombran cuando se ve al host rechazar ataques, y el texto de una página de bloqueo solo cuenta en una página de bloqueo o desafío. La detección es pasiva: «sin huella» no es «sin WAF», y una marca manual siempre manda.
- **Menú de reportes** — en la cabecera de la lista de hosts: CSV de la lista que estás viendo, CSV de cada otro tipo de activo y el PDF de la empresa.
- **Alertas de vulnerabilidades** — los feeds públicos (CISA KEV, NVD, CVE.org y FIRST EPSS) se cruzan con las tecnologías detectadas en tus hosts: cada alerta lista los hosts afectados (con su WAF) y se exporta a CSV (con el estado de remediación, el estado del host, el estado previo a caerse y la fecha de fuera de línea). Un clic re-escanea los hosts de todas las alertas, de una alerta o de un solo host: un escaneo ligero que vuelve a leer si el host está encendido, la versión de la tecnología y el WAF, con barra de progreso en vivo, y el cruce se recalcula al terminar cada uno. La exposición se puede confirmar con **nuclei** usando plantillas de solo lectura —oficiales o escritas por IA— que una persona revisa y aprueba; un modo automático opcional las escribe, aprueba y ejecuta tras cada actualización del feed.
- **Filtraciones y leaks** — informe de filtraciones por dominio con varias fuentes, cada una con su interruptor en Configuración (HIBP, Hunter, LeakCheck, ProxyNova, crt.sh, grep.app), más IntelX: los correos del dominio, cuáles aparecen en filtraciones o pastes y los hosts que esas filtraciones nombran (entran al inventario). Las credenciales se muestran solo bajo demanda, con coincidencia exacta del correo, y nunca se guardan. Una llave de LeakCheck añade la consulta por correo bajo demanda.
- **MITRE ATT&CK y cadenas de ataque** — los hallazgos abiertos se asocian a técnicas ATT&CK (v20.1) y se combinan en hipótesis de rutas de ataque (credenciales filtradas + acceso alcanzable, aplicación pública explotable —incluidas las alertas de vulnerabilidades monitoreadas, marcadas como sin verificar hasta que nuclei las confirma—, secretos expuestos, correo suplantable…), por empresa o por host, cada una con el paso más barato de corregir para romperla. Una **revisión de viabilidad con IA** opcional (un clic, solo sugerencia) califica cada cadena como plausible / débil / improbable, indica qué falta para estar seguros y propone un siguiente paso de solo lectura; nunca cambia la puntuación. Exporta una capa de ATT&CK Navigator y una sección del PDF; para construirlas no se prueba ni se explota nada.
- **Exportes e informes** — exportes CSV/JSON, globales o por empresa: el inventario de activos, un inventario **host × IP** (una fila por pareja host e IP: empresa, dominio, subdominio, host, IP, puertos, tecnologías, WAF, hallazgos, CVE) y cada **path** encontrado en cada host. Informes PDF por empresa y por activo.
- **SauronBot** — un asistente de IA alegre dentro de la app (chat flotante o página completa) que responde preguntas sobre empresas, activos, escaneos, fechas y hallazgos, con guardarraíles contra prompt injection y redacción de secretos.
- **Dashboards consistentes** — el dashboard global y el de cada empresa son el mismo componente; uno solo viene pre-filtrado. Ambos permiten comparar rangos de fechas (deltas entre dos escaneos cualesquiera).
- **Escaneos adhoc por host o IP** — un escaneo puntual acepta un nombre de host o una IP; una IP que aún no está en el inventario se añade primero a la empresa que elijas. Al agregar o importar activos no se escanea nada.
- **RBAC + gate de red** — usuarios con roles viewer / operator / admin (cualquier usuario puede cambiar su propia contraseña; al hacerlo se cierran sus otras sesiones), más un gate opcional de HTTP Basic con whitelist de IPs delante del login de la app.
- **Notificaciones** — webhook (Slack/Discord/genérico) ante nuevos activos, hallazgos críticos y cambios de letra.
- **Pool de proxies** — rotación opcional de IP de salida vía archivo de proxies o gateway rotatorio.
- **i18n** — interfaz completa en español e inglés, conmutable en caliente.

## Stack

| Capa     | Tecnología                                                            |
|----------|-----------------------------------------------------------------------|
| Backend  | FastAPI · Tortoise ORM · PostgreSQL 16 · httpx · cola asyncio         |
| Frontend | React 18 · TypeScript · Vite · Tailwind CSS · react-router · recharts |
| Tools    | nuclei · subfinder · httpx · katana · naabu · trufflehog (en imagen)  |
| Detector | Node · Chromium headless · Wappalyzer (tecnologías que pinta el JS)    |
| IA       | Cualquier endpoint compatible con OpenAI (Azure AI Foundry, Azure OpenAI, …) |
| Deploy   | Docker Compose (db + backend + detector + frontend nginx)             |

## Inicio rápido

```bash
# 1. Configura (un solo archivo de entorno, en la raíz — lo usan compose y el backend)
cp .env.example .env
#    OBLIGATORIO: define POSTGRES_PASSWORD,
#    mantén AUTH_ENABLED=true — luego AI_API_KEY / AI_BASE_URL / AI_MODEL, gate de red, …

# 2. Levanta el stack
docker compose up -d --build

# 3. Abre la app
open http://localhost:5173
```

Con `AUTH_ENABLED=true` y cero usuarios, la primera visita ofrece el **bootstrap**: creas el primer admin y entras. Los roles se gestionan luego desde **Users**.

> **¿Actualizas desde ≤1.1?** el antiguo `backend/.env` ya no se lee: muévelo a la raíz como `.env` (`mv backend/.env .env`).

### Variables de entorno clave (`.env`)

| Variable | Propósito |
|---|---|
| `DATABASE_URL` | DSN de Postgres (dentro de compose apunta al servicio `db`) |
| `AI_API_KEY` / `AI_BASE_URL` / `AI_MODEL` | Endpoint LLM (Azure AI Foundry / Azure OpenAI / cualquier API compatible con OpenAI) |
| `AUTH_ENABLED` | `true` exige Bearer token con RBAC (**obligatorio** en cualquier despliegue expuesto; `false` es solo para dev) |
| `SCAN_WORKERS` | Workers paralelos de escaneo en la cola asyncio |
| `EDGE_AUTH_ENABLED` / `EDGE_AUTH_USER` / `EDGE_AUTH_PASSWORD` / `EDGE_ALLOWED_IPS` | Gate HTTP Basic + whitelist de IPs (local/LAN siempre pasa) |
| `PROXY_ENABLED` / `PROXY_FILE` / `PROXY_GATEWAY` | Rotación de IP de salida |
| `NOTIFY_WEBHOOK_URL` / `NOTIFY_ON` / `DASHBOARD_URL` | Notificaciones de deltas |
| `SECURITYTRAILS_API_KEY` / `OTX_API_KEY` / `HIBP_API_KEY` / `HUNTER_API_KEY` / `GITHUB_TOKEN` | Fuentes opcionales de descubrimiento |
| `LEAKCHECK_API_KEY` | Opcional, de pago. Habilita la consulta por correo de LeakCheck bajo demanda en los hallazgos de filtraciones; nunca se usa durante los escaneos |
| `INTELX_API_KEY` / `INTELX_API_URL` | Opcional. IntelX: correos del dominio y cuáles aparecen en filtraciones o pastes (informe de filtraciones). El interruptor y el tope de correos están en Configuración; las llaves gratuitas necesitan `INTELX_API_URL=https://free.intelx.io` |

La lista completa y anotada está en [`.env.example`](.env.example).

## Cómo funciona

1. **Agrega una empresa** — solo el nombre; Sauron propone dominios candidatos (coincidencia por organización en crt.sh + brainstorm LLM) y tú confirmas cuáles son tuyos.
2. **Descubre** — subdominios, DNS, vecinos por reverse IP, apps móviles, endpoints y tecnologías se inventarian como activos con marcas de primera/última vez visto.
3. **Escanea** — los módulos deterministas y las herramientas reales evalúan cada activo inventariado; los hallazgos se categorizan (vulnerabilidad / mala configuración / exposición / info) y se fingerprintean para seguimiento de remediación.
4. **Monitorea** — los escaneos programados de descubrimiento y vulnerabilidades corren cada uno en su propia cadencia; los dashboards muestran deltas, tendencias de rating, postura de cumplimiento y avance de remediación. SauronBot responde preguntas sobre todo ello.

## Categorías de hallazgos

Cada hallazgo tiene una **categoría** (qué tipo de problema es) y una **severidad** (qué tan grave es). La categoría decide cómo lo pondera la calificación.

| Categoría | Qué es | Ejemplos | Peso en la calificación |
|---|---|---|---|
| **Vulnerabilidad** | Un fallo conocido del software, identificado por un CVE, una entrada KEV o una plantilla conocida | una librería del navegador desactualizada con CVE, una alerta del feed sobre un producto detectado, coincidencias de nuclei y KEV | 100 % |
| **Misconfiguration** | Una brecha de endurecimiento: algo mal configurado o un control que falta | cabeceras de seguridad ausentes, TLS débil, sin SPF/DMARC, fallos de CORS y cookies, un servicio riesgoso abierto, sin huella de WAF/CDN (medio) | 60 % |
| **Exposición de datos/activos** | Datos o superficie alcanzables que no deberían serlo, sin ser un fallo del software | `.env` / `.git`, secretos y brechas filtrados, buckets públicos, paneles de administración, source maps, documentación de API | según severidad: 25 % baja o media, 60 % alta, 100 % crítica |
| **Info** | Inventario o contexto neutro | subdominios, tecnologías, la lista de puertos abiertos, un WAF detectado, listas de endpoints halladas en JS | nunca cuenta |

Una credencial filtrada no es una «vulnerabilidad» (nada del software está roto), pero una exposición *crítica* pesa igual que una y también limita la letra. Las reglas completas, por módulo, están en [SCORING.md](SCORING.md).

## Licencia

**Apache License 2.0** — ver [LICENSE](LICENSE). Copyright 2026 Carlos Ganoza.

Las herramientas de escaneo incluidas en la imagen del backend conservan sus propias licencias: nuclei, subfinder, httpx, katana y naabu son MIT (ProjectDiscovery); trufflehog es AGPL-3.0 — se ejecuta como binario CLI externo (agregación pura), por lo que su copyleft no se extiende a Sauron.

## Roadmap

Ver [ROADMAP.md](ROADMAP.md) para las funciones planificadas y pendientes conocidos.

## Créditos

Construido por **Carlos Ganoza**.
