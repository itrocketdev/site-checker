import os
import sys
import json
import time
from datetime import datetime, timedelta
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse
import requests

# Cargar variables de entorno desde .env si existe (útil en desarrollo local)
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    if os.path.exists(".env"):
        print("[AVISO] Se detectó un archivo .env pero 'python-dotenv' no está instalado.")
        print("Instálalo ejecutando: pip install -r requirements.txt\n")

# Parámetros por defecto configurables vía variables de entorno
DEFAULT_TIMEOUT = int(os.environ.get("CHECK_TIMEOUT", "30"))
DEFAULT_RETRIES = int(os.environ.get("CHECK_RETRIES", "2"))
DEFAULT_RETRY_DELAY = int(os.environ.get("CHECK_RETRY_DELAY", "5"))

# Confirmación entre ejecuciones: un sitio debe fallar en N ejecuciones programadas
# consecutivas (no solo en los reintentos de una misma corrida) antes de avisar a Make.
# Esto evita falsos positivos causados por lentitud puntual de WAFs (Cloudflare/LiteSpeed)
# contra la IP efímera del runner de GitHub Actions, que normalmente se resuelve sola
# en la siguiente corrida (10 min después, con un runner distinto).
STATE_FILE = os.environ.get("STATE_FILE", "state.json")
CHECK_CONFIRM_FAILURES = max(1, int(os.environ.get("CHECK_CONFIRM_FAILURES", "2")))

# Una vez avisada una caída, no se vuelve a avisar en cada corrida: solo se manda un
# recordatorio cada N horas mientras siga caída (0 = nunca recordar).
CHECK_REMIND_HOURS = float(os.environ.get("CHECK_REMIND_HOURS", "12"))

# Segunda opinión externa (check-host.net, nodos en varios países) antes de avisar.
# Si el sitio responde bien desde fuera, el fallo era un bloqueo/WAF contra la IP del
# runner de GitHub y no se alerta. Si check-host no está disponible, se alerta igual.
CHECK_SECOND_OPINION = os.environ.get("CHECK_SECOND_OPINION", "1") != "0"

# Revisión de recursos (CSS/JS) rotos: archivos propios del sitio que dan 404/5xx o que
# se cargan por http:// en una página https (el navegador los bloquea -> estilos rotos).
CHECK_ASSETS = os.environ.get("CHECK_ASSETS", "1") != "0"
# Enviar también los recursos rotos al webhook de Make (status "DEGRADED"). Desactivado
# por defecto: requiere una ruta en Make que filtre por status para no publicarlo como caída.
CHECK_ASSETS_ALERT = os.environ.get("CHECK_ASSETS_ALERT", "0") == "1"
MAX_ASSETS = 40

# Modo prueba: revisa todo pero no manda nada a Make ni guarda el estado.
DRY_RUN = os.environ.get("DRY_RUN", "").lower() in ("1", "true", "yes")

# Fallos deterministas que no dependen de la IP del runner: no necesitan segunda opinión.
HARD_FAILURE_PREFIXES = ("Error de Certificado SSL", "Error DNS", "WordPress Error Detectado")

# Cabeceras estándar de navegador moderno para evitar bloqueos/retardos de WAF (Cloudflare/LiteSpeed)
BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "es-ES,es;q=0.9,en;q=0.8",
    "Connection": "keep-alive",
    "Upgrade-Insecure-Requests": "1",
}

# Firmas de páginas de reto/bloqueo de WAF (p. ej. LiteShield/LiteSpeed reCAPTCHA de Hostinger).
# Si un 403 contiene alguna, el sitio responde pero bloqueó al monitor: no es una caída real.
WAF_CHALLENGE_PATTERNS = [
    "recaptcha",
    "lsrecaptcha",
    "captcha",
]

WP_ERROR_PATTERNS = [
    "critical error on this website",
    "Error establishing a database connection",
    "Fatal error:",
    "Briefly unavailable for scheduled maintenance",
]

def load_sites_config():
    """
    Carga la configuración de sitios desde la variable de entorno SITES_CONFIG
    o desde un archivo sites.json local como fallback.
    """
    sites_raw = os.environ.get("SITES_CONFIG")
    
    if sites_raw:
        try:
            sites = json.loads(sites_raw)
            if isinstance(sites, list):
                return sites
            print("Error: SITES_CONFIG debe ser un array JSON de sitios.")
            sys.exit(1)
        except json.JSONDecodeError as e:
            print(f"Error parseando el JSON de SITES_CONFIG: {e}")
            sys.exit(1)

    # Fallback para entorno local: buscar archivo sites.json
    if os.path.exists("sites.json"):
        try:
            with open("sites.json", "r", encoding="utf-8") as f:
                sites = json.load(f)
                if isinstance(sites, list):
                    return sites
                print("Error: sites.json debe contener un array JSON.")
                sys.exit(1)
        except Exception as e:
            print(f"Error leyendo sites.json: {e}")
            sys.exit(1)

    print("Error: No se encontró la configuración de sitios.")
    print("Asegúrate de definir la variable de entorno SITES_CONFIG o crear un archivo sites.json.")
    sys.exit(1)

def load_state():
    """Carga el conteo de fallos consecutivos por sitio (persistido entre ejecuciones)."""
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}
    return {}

def get_site_state(state, key):
    """Estado de un sitio. Compatible con el formato anterior (solo un entero de fallos)."""
    entry = state.get(key, {})
    if isinstance(entry, int):
        entry = {"fails": entry}
    state[key] = entry
    return entry

def save_state(state):
    try:
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(state, f)
    except Exception as e:
        print(f"[AVISO] No se pudo guardar el estado de monitoreo en {STATE_FILE}: {e}")

def check_site(site):
    url = site.get("url")
    client = site.get("client", url)
    site_type = site.get("type", "wordpress").lower()
    timeout = int(site.get("timeout", DEFAULT_TIMEOUT))
    # Cabeceras extra por sitio (p. ej. un token secreto para que el .htaccess
    # excluya al monitor del reCAPTCHA de LiteShield). Se suman a las de navegador.
    headers = {**BROWSER_HEADERS, **(site.get("headers") or {})}

    if not url:
        return False, "Configuración inválida: falta el campo 'url'", 0, ""

    start = time.time()
    try:
        # Timeout granular: (connect_timeout=10, read_timeout=timeout)
        # stream=True para evitar descargar archivos gigantes si la web es pesada
        with requests.get(url, timeout=(10, timeout), headers=headers, stream=True) as response:
            latency_ms = int((time.time() - start) * 1000)
            
            # 1. Validar Código de Estado (Permitir códigos 2xx exitosos: 200, 202, etc.)
            if not (200 <= response.status_code < 300):
                if response.status_code in (403, 429):
                    snippet = next(response.iter_content(chunk_size=32768, decode_unicode=True), "") or ""
                    if isinstance(snippet, bytes):
                        snippet = snippet.decode("utf-8", errors="ignore")
                    if any(p in snippet.lower() for p in WAF_CHALLENGE_PATTERNS):
                        return False, (f"Status Code: {response.status_code} - Bloqueado por reCAPTCHA/WAF "
                                       f"(el sitio responde, pero bloquea al monitor)"), latency_ms
                return False, f"Status Code: {response.status_code}", latency_ms, ""

            # 2. Leer solo los primeros 512 KB del HTML (errores de WordPress y recursos CSS/JS)
            content_chunks = []
            total_bytes = 0
            for chunk in response.iter_content(chunk_size=32768, decode_unicode=True):
                if chunk:
                    if isinstance(chunk, bytes):
                        chunk = chunk.decode("utf-8", errors="ignore")
                    content_chunks.append(chunk)
                    total_bytes += len(chunk)
                    if total_bytes >= 524288: # 512 KB
                        break
            html = "".join(content_chunks)

            # 3. Validar Errores Silenciosos de WordPress
            if site_type == "wordpress":
                response_text = html.lower()
                for pattern in WP_ERROR_PATTERNS:
                    if pattern.lower() in response_text:
                        return False, f"WordPress Error Detectado: '{pattern}'", latency_ms, html

            status_msg = "OK" if response.status_code == 200 else f"OK ({response.status_code})"
            return True, status_msg, latency_ms, html

    except requests.exceptions.Timeout:
        return False, f"Tiempo de espera agotado (>{timeout}s)", timeout * 1000, ""
    except requests.exceptions.SSLError:
        return False, "Error de Certificado SSL / Vencido", 0, ""
    except requests.exceptions.ConnectionError as e:
        err_str = str(e).lower()
        if "reset" in err_str:
            reason = "Conexión reseteada por el servidor/firewall"
        elif "refused" in err_str:
            reason = "Conexión rechazada por el servidor"
        elif "name or service not known" in err_str or "getaddrinfo failed" in err_str:
            reason = "Error DNS / Dominio no encontrado"
        else:
            reason = "Fallo de Conexión de Red / Servidor no respondió"
        return False, reason, 0, ""
    except requests.exceptions.RequestException as e:
        return False, f"Fallo en la petición: {str(e)[:80]}", 0, ""

class _AssetParser(HTMLParser):
    """Extrae hojas de estilo y scripts enlazados en el HTML."""
    def __init__(self):
        super().__init__()
        self.assets = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "link" and "stylesheet" in (a.get("rel") or "").lower() and a.get("href"):
            self.assets.append(("CSS", a["href"]))
        elif tag == "script" and a.get("src"):
            self.assets.append(("JS", a["src"]))

def _base_domain(host):
    host = (host or "").lower()
    return host[4:] if host.startswith("www.") else host

def check_assets(page_url, html, extra_headers=None):
    """
    Revisa los CSS/JS propios del sitio. Devuelve (problemas, recursos_revisados).
    Solo cuenta 404/410/5xx como roto: un 403/429 suele ser el WAF frenando al runner.
    Los recursos de terceros (Google Fonts, analytics...) se ignoran para no generar ruido.
    """
    parser = _AssetParser()
    try:
        parser.feed(html)
    except Exception:
        return [], 0

    page = urlparse(page_url)
    site_domain = _base_domain(page.hostname)
    headers = {**BROWSER_HEADERS, **(extra_headers or {}), "Accept": "*/*", "Referer": page_url}
    problems, seen = [], set()

    for kind, ref in parser.assets:
        asset_url = urljoin(page_url, ref.strip())
        parsed = urlparse(asset_url)
        if parsed.scheme not in ("http", "https") or asset_url in seen:
            continue
        if not _base_domain(parsed.hostname).endswith(site_domain):
            continue
        seen.add(asset_url)
        if len(seen) > MAX_ASSETS:
            seen.discard(asset_url)
            break

        short = parsed.path.rsplit("/", 1)[-1] or parsed.path
        if page.scheme == "https" and parsed.scheme == "http":
            problems.append(f"{kind} {short}: cargado por http:// (contenido mixto, el navegador lo bloquea)")
            continue
        try:
            with requests.get(asset_url, timeout=(10, 20), headers=headers, stream=True) as r:
                if r.status_code in (404, 410) or r.status_code >= 500:
                    problems.append(f"{kind} {short}: HTTP {r.status_code}")
        except requests.exceptions.RequestException:
            pass  # timeouts/conexión: no concluyente, no se reporta
    return problems, len(seen)

def second_opinion(url):
    """
    Pide a check-host.net que pruebe el sitio desde 3 nodos externos.
    Devuelve (nodos_ok, nodos_con_resultado) o None si el servicio no respondió.
    """
    api = "https://check-host.net"
    accept = {"Accept": "application/json"}
    try:
        r = requests.get(f"{api}/check-http", params={"host": url, "max_nodes": 3}, headers=accept, timeout=15)
        request_id = r.json()["request_id"]
        result = {}
        for _ in range(8):
            time.sleep(5)
            result = requests.get(f"{api}/check-result/{request_id}", headers=accept, timeout=15).json()
            if result and all(v is not None for v in result.values()):
                break
        ok = done = 0
        for value in result.values():
            if not value or not value[0]:
                continue
            done += 1
            entry = value[0]
            code = str(entry[3]) if len(entry) > 3 and entry[3] is not None else ""
            if entry[0] == 1 and code[:1] in ("2", "3"):
                ok += 1
        return (ok, done) if done else None
    except Exception as e:
        print(f"  [AVISO] Segunda opinión no disponible (check-host.net): {str(e)[:80]}")
        return None

def send_webhook(webhook_url, payload, client):
    if DRY_RUN:
        print(f"  [DRY RUN] No se envía a Make: {payload['status']} {client} - {payload['reason']}")
        return
    if not webhook_url:
        print(f"  [AVISO] {client}: {payload['status']} pero no se configuró MAKE_ALERT_WEBHOOK.")
        return
    try:
        res = requests.post(webhook_url, json=payload, timeout=10)
        if res.status_code >= 400:
            print(f"  [ALERTA] Webhook respondió con código {res.status_code}")
    except Exception as e:
        print(f"  [ERROR] Error enviando webhook para {client}: {e}")

def should_alert(entry, field):
    """True si nunca se avisó este incidente, o si toca recordatorio."""
    last = entry.get(field)
    if not last:
        return True
    if CHECK_REMIND_HOURS <= 0:
        return False
    try:
        return datetime.now() - datetime.fromisoformat(last) >= timedelta(hours=CHECK_REMIND_HOURS)
    except ValueError:
        return True

def write_summary(rows):
    """Tabla de resultados en el resumen de la corrida de GitHub Actions."""
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    lines = ["| Sitio | Estado | Detalle | Recursos CSS/JS |", "|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['client']} | {r['status']} | {r['detail']} | {r['assets']} |")
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write("## Resultado del monitoreo\n\n" + "\n".join(lines) + "\n")
    except Exception:
        pass

def run_monitor():
    webhook_url = os.environ.get("MAKE_ALERT_WEBHOOK") or os.environ.get("MAKE_WEBHOOK_ALERT_URL")
    sites = load_sites_config()
    state = load_state()
    summary = []

    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Iniciando monitoreo de {len(sites)} sitio(s)..."
          + (" [DRY RUN]" if DRY_RUN else ""))

    for site in sites:
        client = site.get("client", site.get("url", "Desconocido"))
        url = site.get("url", "")
        state_key = url or client
        entry = get_site_state(state, state_key)
        max_retries = int(site.get("retries", DEFAULT_RETRIES))

        is_up = False
        message = ""
        latency = 0
        html = ""

        # Ciclo de intentos: intento inicial + reintentos con backoff progresivo
        for attempt in range(1, max_retries + 2):
            is_up, message, latency, html = check_site(site)
            if is_up:
                if attempt > 1:
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] ✅ {client}: Recuperado exitosamente en el intento {attempt}/{max_retries + 1} ({message})")
                break

            # Si falló y aún quedan reintentos, esperar con backoff progresivo
            if attempt <= max_retries:
                delay = DEFAULT_RETRY_DELAY * attempt
                print(f"[{datetime.now().strftime('%H:%M:%S')}] ⚠️ {client} (Intento {attempt}/{max_retries + 1}): Fallo temporal '{message}'. Reintentando en {delay}s...")
                time.sleep(delay)

        status_label = "UP" if is_up else "DOWN"
        print(f"[{datetime.now().strftime('%H:%M:%S')}] {client} ({url}): {status_label} - {message} ({latency}ms)")
        row = {"client": client, "status": "✅ UP" if is_up else "❌ DOWN", "detail": f"{message} ({latency} ms)", "assets": "-"}
        summary.append(row)

        if is_up:
            if entry.get("down_alerted"):
                print(f"  [INFO] {client} se recuperó tras una caída avisada.")
            entry["fails"] = 0
            entry.pop("down_alerted", None)

            # Revisión de estilos/scripts rotos (solo si la página cargó)
            if CHECK_ASSETS and html:
                problems, checked = check_assets(url, html, site.get("headers"))
                if not problems:
                    row["assets"] = f"OK ({checked} revisados)"
                    entry["asset_fails"] = 0
                    entry.pop("assets_alerted", None)
                else:
                    row["assets"] = "⚠️ " + "<br>".join(problems[:5])
                    entry["asset_fails"] = entry.get("asset_fails", 0) + 1
                    print(f"  [RECURSOS] {client}: {len(problems)} recurso(s) con problemas "
                          f"({entry['asset_fails']} ejecución(es) seguidas):")
                    for p in problems:
                        print(f"     - {p}")
                    if (CHECK_ASSETS_ALERT and entry["asset_fails"] >= CHECK_CONFIRM_FAILURES
                            and should_alert(entry, "assets_alerted")):
                        send_webhook(webhook_url, {
                            "client": client,
                            "url": url,
                            "status": "DEGRADED",
                            "reason": "Recursos CSS/JS rotos: " + "; ".join(problems[:5]),
                            "latency_ms": latency,
                            "consecutive_failures": entry["asset_fails"],
                            "timestamp": datetime.now().isoformat(),
                        }, client)
                        entry["assets_alerted"] = datetime.now().isoformat()
            continue

        # Sitio falló todos los intentos de esta corrida: solo cuenta como una
        # "ejecución fallida", no como caída confirmada todavía.
        entry["fails"] = entry.get("fails", 0) + 1
        consecutive_failures = entry["fails"]

        if consecutive_failures < CHECK_CONFIRM_FAILURES:
            if DRY_RUN and CHECK_SECOND_OPINION and not message.startswith(HARD_FAILURE_PREFIXES):
                opinion = second_opinion(url)
                if opinion:
                    print(f"  [DRY RUN · 2ª OPINIÓN] {client}: responde bien desde {opinion[0]}/{opinion[1]} nodos externos")
            print(f"  [AVISO] {client}: falla sin confirmar ({consecutive_failures}/{CHECK_CONFIRM_FAILURES} ejecuciones). "
                  f"Se confirmará en la próxima corrida antes de alertar.")
            continue

        # Ya se avisó de esta caída: no repetir en cada corrida, solo recordatorio cada N horas.
        if not should_alert(entry, "down_alerted"):
            print(f"  [INFO] {client}: caída ya avisada el {entry['down_alerted'][:16]}. "
                  f"Próximo recordatorio en {CHECK_REMIND_HOURS:g} h si sigue caído.")
            continue

        # Segunda opinión externa antes de molestar en Slack
        if CHECK_SECOND_OPINION and not message.startswith(HARD_FAILURE_PREFIXES):
            opinion = second_opinion(url)
            if opinion:
                ok, done = opinion
                print(f"  [2ª OPINIÓN] {client}: responde bien desde {ok}/{done} nodos externos (check-host.net)")
                if ok * 2 > done:
                    print(f"  [INFO] {client}: el sitio funciona desde fuera; probable bloqueo/WAF contra la IP "
                          f"de GitHub Actions. No se alerta.")
                    row["detail"] += f" · OK desde fuera ({ok}/{done}), sin alerta"
                    continue
                message += f" (confirmado desde fuera: falla en {done - ok}/{done} nodos)"

        reminder = bool(entry.get("down_alerted"))
        send_webhook(webhook_url, {
            "client": client,
            "url": url,
            "status": "DOWN",
            "reason": ("[Recordatorio: sigue caído] " if reminder else "") + message,
            "latency_ms": latency,
            "consecutive_failures": consecutive_failures,
            "timestamp": datetime.now().isoformat()
        }, client)
        entry["down_alerted"] = datetime.now().isoformat()

    write_summary(summary)
    if DRY_RUN:
        print("[DRY RUN] No se guarda el estado.")
    else:
        save_state(state)

if __name__ == "__main__":
    run_monitor()