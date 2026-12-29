"""Canales públicos de Telegram leídos por su página web, sin cuenta."""
import os
import re
from typing import Dict, List
from urllib.parse import quote_plus
from bs4 import BeautifulSoup

from . import estado, pista_contrasena
from .utils import ocultar_secretos, run_parallel
from .tor_utils import clearnet_session as _tu_clearnet_session, request_with_retry
from .ioc_extractor import extract_iocs, ocultar_credenciales
from .menciones import TOPE_LISTA, _buscar_variante, _domain_variants, primero_las_claves, quitar_resalte
from .utils import get_logger
from .vigilancia import _num, sanear

log = get_logger()


# ── Presupuestos de tiempo (segundos) ──────────────────────────────────────────
# Son límites GLOBALES para los barridos en paralelo: al agotarse, se devuelven
# las fuentes que ya respondieron y se abandonan las colgadas (p. ej. un .onion
# caído), de modo que NINGUNA fuente lenta pueda bloquear toda la fase.
# Ajustables sin tocar código mediante variables de entorno.
# Los de cada fuente son menores que el global a propósito: si una fuente llega al
# límite global se pierde ENTERA, también lo que ya había encontrado.
DARKWEB_BUDGET_S    = _num("DARKWEB_BUDGET_S", 240)    # barrido global de fuentes
TOR_ENGINES_BUDGET_S = _num("TOR_ENGINES_BUDGET_S", 120)  # solo motores .onion
LEAKSITES_BUDGET_S  = _num("LEAKSITES_BUDGET_S", 200)  # portadas de leak sites


def _presupuesto(segundos: float) -> float:
    """Tiempo de una fuente, siempre por debajo del límite global del barrido."""
    return max(10.0, min(segundos, DARKWEB_BUDGET_S - 15))

# ── Canales Telegram públicos conocidos por publicar brechas/leaks ────────────
# Acceso vía web: t.me/s/{channel} (solo lectura, sin login)
TELEGRAM_LEAK_CHANNELS = [
    "leakbase",         # Leakbase breach notifications
    "combolistfree",    # Combolists free
    "breachleaks",      # Breach & leaks channel
    "databreachs",      # Data breaches
    "exposeddatabases", # Exposed DB dumps
    "hacknews_en",      # Hack news
    "cybersecurity365", # Cybersecurity alerts
    "DataLeakMonitoring",  # Monitorización de fugas
    "leak_databases",      # Bases de datos filtradas
    "combolist",           # Combolists
    "cloudleak",           # Cloud leaks
    "breached_db",         # DBs de brechas
    "darkfeed_news",       # DarkFeed (ransomware/leaks)
    "ransomwatch",         # Ransomware watch
]

def _telegram_channels() -> List[str]:
    """
    Lista de canales a vigilar: los conocidos + los definidos por el operador en
    la variable de entorno TELEGRAM_CHANNELS (separados por comas/espacios).
    Acepta '@canal', 'canal' o 't.me/canal'.
    """
    extra_raw = os.getenv("TELEGRAM_CHANNELS", "")
    extra = []
    for tok in re.split(r"[,;\s]+", extra_raw):
        tok = tok.strip()
        tok = re.sub(r"^(https?://)?t\.me/(s/)?", "", tok)  # t.me/s/x, https://t.me/x → x
        tok = tok.lstrip("@").strip("/")
        if tok:
            extra.append(tok)
    return list(dict.fromkeys(TELEGRAM_LEAK_CHANNELS + extra))


def _parse_telegram_messages(html: str, channel: str) -> List[Dict]:
    """
    Extrae los mensajes individuales de la vista web de un canal (t.me/s/{channel}).

    Cada mensaje en esa vista es un <div class="tgme_widget_message"> con su texto
    en <div class="tgme_widget_message_text">, su permalink en el enlace de fecha
    y la fecha en <time datetime=...>. Devuelve [{text, link, fecha}].
    """
    soup = BeautifulSoup(html, "html.parser")
    mensajes: List[Dict] = []
    for wrap in soup.select("div.tgme_widget_message"):
        text_el = wrap.select_one("div.tgme_widget_message_text")
        if not text_el:
            continue
        quitar_resalte(text_el)             # un mensaje es texto corrido: sus negritas no separan nada
        text = text_el.get_text(" ", strip=True)
        if not text:
            continue
        date_el = wrap.select_one("a.tgme_widget_message_date")
        link = date_el.get("href", "") if date_el else f"https://t.me/s/{channel}"
        time_el = wrap.select_one("time[datetime]")
        fecha = (time_el.get("datetime", "")[:10] if time_el else "")
        mensajes.append({"text": text, "link": link, "fecha": fecha})
    return mensajes


def search_telegram_leak_channels(domain: str, max_msgs_per_channel: int = TOPE_LISTA,
                                  use_browser: bool = False, info: Dict = None) -> List[Dict]:
    """
    Busca menciones del dominio en canales públicos de Telegram de leaks/brechas
    y extrae los IOCs de CADA mensaje coincidente.

    Para cada canal usa el buscador nativo de la vista web (t.me/s/{channel}?q=)
    con varios términos (dominio y dominio+keyword), parsea los mensajes que
    realmente mencionan el dominio, los deduplica por permalink y les aplica el
    extractor de IOCs. Acceso 100% público, sin autenticación.

    Los canales se toman de TELEGRAM_LEAK_CHANNELS + la variable de entorno
    TELEGRAM_CHANNELS (ver _telegram_channels). En `info["consulta"]` queda en
    cuántos canales se ha podido leer: un canal borrado o sin vista pública
    responde 200 con una ficha vacía, y eso no es «sin menciones».
    """
    hits = []
    leidos: set = set()
    variants = _domain_variants(domain)
    channels = _telegram_channels()

    def _check_channel(channel):
        channel_hits: List[Dict] = []
        seen_links: set = set()
        sess = _tu_clearnet_session()
        # Histórico del canal con el buscador nativo (?q=), no solo lo reciente.
        search_terms = [domain, f"{domain} leak", f"{domain} dump"]
        for term in search_terms:
            url = f"https://t.me/s/{channel}?q={quote_plus(term)}"
            r = request_with_retry(sess, url, timeout=15, retries=1,
                                   rotate_circuit_on_fail=False,
                                   accept_status=(200,))
            html_text = r.text if r is not None else None
            parsed = _parse_telegram_messages(html_text, channel) if html_text else []
            if parsed or "tgme_channel_history" in (html_text or ""):
                leidos.add(channel)
            # Respaldo con Firefox: si requests falló o la vista web no devolvió
            # mensajes (a veces Telegram los carga por JS), renderizamos con el
            # navegador. Solo si --browser está activo (clearnet, sin Tor).
            if use_browser and not parsed:
                from .browser_fetch import get_fetcher
                rendered = get_fetcher(use_tor=False).fetch(url)
                if rendered:
                    parsed = _parse_telegram_messages(rendered, channel)
                    if parsed:
                        leidos.add(channel)
            if channel not in leidos and term == search_terms[0]:
                break                # no hay canal que leer: los otros términos darían igual
            for msg in parsed:
                matched = next((v for v in variants[:3] if _buscar_variante(msg["text"], v) >= 0), None)
                if not matched:
                    continue
                if msg["link"] in seen_links:
                    continue
                seen_links.add(msg["link"])
                # Alrededor de la mención, con las contraseñas tapadas y sin los correos de otros. Las
                # credenciales sueltas no se guardan: el informe se reparte.
                extracto, clave = sanear(msg["text"], [domain], ancho=400, centro=matched)
                iocs = {k: sorted(v) for k, v in extract_iocs(msg["text"], domain).items()
                        if v and k != "credenciales"}
                channel_hits.append(pista_contrasena.anotar({
                    "fuente":   f"telegram/{channel}",
                    "canal":    channel,
                    "variante": matched,
                    "query":    term,
                    "url":      msg["link"],
                    "fecha":    msg["fecha"],
                    "extracto": extracto,
                    "incluye_contrasena": clave,
                    "iocs":     iocs,
                    "via_tor":  False,
                }, msg["text"], domain))
        return primero_las_claves(channel_hits, max_msgs_per_channel)

    for _, result in run_parallel(_check_channel, channels,
                                   max_workers=6, label="telegram", timeout=_presupuesto(DARKWEB_BUDGET_S)):
        if isinstance(result, list):
            hits.extend(result)
    if info is not None:
        info["consulta"] = estado.por_cobertura(
            len(leidos), len(channels), "" if len(leidos) == len(channels) else
            f"{len(channels) - len(leidos)} de {len(channels)} canales sin vista pública o sin respuesta")

    if hits:
        log.info("   [+] Telegram: %d mensajes con menciones en %d canales",
                 len(hits), len(channels))
    return hits


def search_telegram(domain: str, use_browser: bool = False) -> Dict:
    """
    Fachada de Telegram: si la API de cliente (MTProto/Telethon) está configurada
    y con sesión iniciada, la usa (más cobertura: histórico completo + descubrir
    canales nuevos). Si no, cae a la vista web pública (t.me/s/), sin login.

    Devuelve SIEMPRE un dict con la misma forma para que el orquestador lo trate
    igual venga de donde venga:
        {"hits": [...], "channels_discovered": [...], "mode": "mtproto"|"web",
         "consulta": {...}}
    """
    motivo = ""
    try:
        from .telegram_mtproto import is_configured, session_exists, run_telegram_mtproto
        if is_configured() and session_exists():
            res = run_telegram_mtproto(domain)
            # Si la sesión era válida (status 'ok'), nos fiamos de MTProto aunque
            # venga vacío: ya cubre los canales curados + descubrimiento, así que
            # relanzar la vía web sería red redundante. Solo caemos a la vía web si
            # la sesión falló (needs_setup/error/no_config).
            if res.get("status") in (None, "ok"):
                return {
                    "hits": [{**h, "extracto": ocultar_credenciales(h.get("extracto", ""))[0],
                              "incluye_contrasena": bool(h.get("incluye_contrasena")) or ocultar_credenciales(h.get("extracto", ""))[1],
                              "iocs": {k: v for k, v in (h.get("iocs") or {}).items() if k != "credenciales"}}
                             for h in res.get("hits") or []],
                    "channels_discovered": res.get("channels_discovered", []),
                    "mode": "mtproto",
                    "consulta": estado.leer({"status": "ok", **res}),
                }
            motivo = f"la sesión de Telegram falló ({ocultar_secretos(res.get('error') or res.get('status'))[:60]})"
    except Exception as e:  # noqa: BLE001
        motivo = "la sesión de Telegram falló"
        log.debug("   [·] Telegram MTProto no disponible (%s); uso vista web.", ocultar_secretos(e))

    info: Dict = {}
    hits = search_telegram_leak_channels(domain, use_browser=use_browser, info=info)
    cons = info.get("consulta") or estado.consulta(estado.NO_COMPROBADO, "sin datos")
    if motivo:      # se esperaba el historial completo y solo se ha visto la web
        cons = {**cons, "estado": estado.PARCIAL if cons["estado"] == estado.OK else cons["estado"],
                "motivo": "; ".join(x for x in (motivo, cons.get("motivo")) if x)}
    return {"hits": hits, "channels_discovered": [], "mode": "web", "consulta": cons}
