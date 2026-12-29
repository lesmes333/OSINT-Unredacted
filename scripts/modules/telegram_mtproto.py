#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Telegram vía API de cliente (MTProto) con Telethon.

A DIFERENCIA de la vista web pública (t.me/s/{canal}) que usa
`darkweb_sources.search_telegram_leak_channels`, este módulo se autentica como
un USUARIO real (número de teléfono + api_id/api_hash de https://my.telegram.org)
y por tanto puede:

  · Buscar en el histórico COMPLETO de un canal (no solo lo que expone el preview).
  · DESCUBRIR canales de filtraciones nuevos con la búsqueda global de Telegram.
  · Unirse a esos canales y leer su histórico.

Enfoque defensivo/legal del proyecto: solo se leen menciones de NUESTROS propios
dominios vigilados en canales públicos. No se descarga ni
redistribuye contenido filtrado.

⚠️  DOS AVISOS IMPORTANTES
--------------------------
1) El archivo de sesión (`*.session`) equivale a una CREDENCIAL: da acceso total
   a la cuenta. Va en .gitignore, con permisos 600, y NUNCA se sube al repo.
2) Usar una cuenta de usuario para "scrapear" muchos canales puede hacer que
   Telegram limite o banee el número. Por eso este módulo es conservador:
   respeta FloodWait, duerme entre peticiones, recuerda los canales ya abiertos
   para no volver a pedirlos por su nombre y limita cuántos canales nuevos se
   unen por escaneo (TELEGRAM_MAX_JOIN).

El login interactivo (teléfono → código → 2FA) se hace UNA vez con:
    python main.py --telegram-setup
Después queda la sesión guardada y los escaneos se conectan sin interacción.
"""

import asyncio
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from typing import Dict, Iterator, List, Optional

from . import estado, pista_contrasena
from .ioc_extractor import ocultar_credenciales, recortar_tapado
from .utils import escribir_atomico, get_logger, motivo_de_red, ocultar_secretos
from .vigilancia import _num

log = get_logger()

# ── Configuración por entorno ─────────────────────────────────────────────────
# api_id / api_hash se sacan de https://my.telegram.org → "API development tools".
# TELEGRAM_PHONE es el número con prefijo internacional (ej: +34600111222).
def _env(name: str, default: str = "") -> str:
    return (os.getenv(name, default) or "").strip()


def _session_path() -> str:
    """
    Ruta base del archivo de sesión de Telethon (se le añade '.session').
    Por defecto vive dentro de outputs/ (que está en .gitignore), así que NUNCA
    acaba en el repo por accidente.
    """
    ruta = _env("TELEGRAM_SESSION")
    if ruta:
        return ruta
    return os.path.join("outputs", ".telegram", "osint")


# ── Canales curados conocidos por publicar brechas/leaks ──────────────────────
# Se reutiliza la misma lista que la vía web para no duplicar catálogo.
def _curated_channels() -> List[str]:
    try:
        from .darkweb_sources import _telegram_channels
        return _telegram_channels()
    except Exception:  # noqa: BLE001
        return []


# ── Términos de descubrimiento (enfocados a FILTRACIONES, poco ruido) ──────────
# Con estas palabras se hace la búsqueda GLOBAL de Telegram para encontrar
# canales de filtraciones. Deliberadamente específicos: se evitan términos
# genéricos ("combo", "базы"…) que arrastran grupos de cripto/spam. Ajustable
# por entorno con TELEGRAM_DISCOVERY_TERMS.
_DEFAULT_DISCOVERY_TERMS = [
    "data breach", "database leak", "leaked database", "data leak",
    "combolist", "stealer logs", "infostealer", "breachforums",
    "cloud leak", "filtracion de datos",
]


def _discovery_terms() -> List[str]:
    extra = _env("TELEGRAM_DISCOVERY_TERMS")
    if not extra:
        return list(_DEFAULT_DISCOVERY_TERMS)
    toks = [t.strip() for t in re.split(r"[,;]+", extra) if t.strip()]
    return toks or list(_DEFAULT_DISCOVERY_TERMS)


def _domain_variants(domain: str) -> List[str]:
    """Reaprovecha las variantes de darkweb_sources; si falla, un mínimo local."""
    try:
        from .darkweb_sources import _domain_variants as _dv
        return _dv(domain)
    except Exception:  # noqa: BLE001
        base = domain.split(".")[0]
        return list(dict.fromkeys([domain, f"@{domain}", base]))


def _extract_iocs(text: str, domain: str) -> Dict:
    try:
        from .ioc_extractor import extract_iocs
        # Las credenciales no salen de aquí: el extracto ya va con ellas tapadas.
        return {k: sorted(v) for k, v in extract_iocs(text, domain).items() if v and k != "credenciales"}
    except Exception:  # noqa: BLE001
        return {}


# ── Límites y presupuestos (conservadores por defecto) ────────────────────────
def _int_env(name: str, default: int) -> int:
    return int(_num(name, default))


def _float_env(name: str, default: float) -> float:
    return _num(name, default)


# ═══════════════════════════════════════════════════════════════════════════════
# Disponibilidad / estado
# ═══════════════════════════════════════════════════════════════════════════════

def telethon_installed() -> bool:
    """¿Está la librería Telethon disponible? (opcional, no rompe si falta)."""
    try:
        import telethon  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


def is_configured() -> bool:
    """Hay api_id + api_hash + Telethon instalado (mínimo para conectar)."""
    return bool(telethon_installed() and _env("TELEGRAM_API_ID") and _env("TELEGRAM_API_HASH"))


def session_exists() -> bool:
    """¿Existe ya una sesión guardada (login hecho previamente)?"""
    return os.path.exists(_session_path() + ".session")


def status() -> Dict:
    """Resumen legible del estado de la integración (para diagnóstico/UI)."""
    return {
        "telethon": telethon_installed(),
        "api_id": bool(_env("TELEGRAM_API_ID")),
        "api_hash": bool(_env("TELEGRAM_API_HASH")),
        "phone": _env("TELEGRAM_PHONE"),
        "session": _session_path() + ".session",
        "session_exists": session_exists(),
        "ready": is_configured() and session_exists(),
    }


def _ensure_session_dir() -> None:
    """Crea el directorio de la sesión con permisos restrictivos (700)."""
    carpeta = os.path.dirname(_session_path())
    if carpeta and not os.path.isdir(carpeta):
        os.makedirs(carpeta, mode=0o700, exist_ok=True)


def _lock_down_session() -> None:
    """Endurece los permisos del .session a 600 (solo el dueño lee/escribe)."""
    ruta = _session_path() + ".session"
    try:
        if os.path.exists(ruta):
            os.chmod(ruta, 0o600)
    except OSError:
        pass


# ═══════════════════════════════════════════════════════════════════════════════
# Login interactivo (UNA sola vez) — python main.py --telegram-setup
# ═══════════════════════════════════════════════════════════════════════════════

def interactive_login() -> int:
    """
    Crea/renueva la sesión de Telethon de forma interactiva. Requiere terminal:
    pide el código que Telegram envía a la app del teléfono y, si la cuenta tiene
    verificación en dos pasos, la contraseña 2FA. Devuelve un código de salida.
    """
    if not telethon_installed():
        log.error("Telethon no está instalado. Ejecuta: pip install telethon")
        return 1
    api_id = _env("TELEGRAM_API_ID")
    api_hash = _env("TELEGRAM_API_HASH")
    phone = _env("TELEGRAM_PHONE")
    if not (api_id and api_hash):
        log.error("Faltan TELEGRAM_API_ID / TELEGRAM_API_HASH en .env "
                  "(obtenlos en https://my.telegram.org → API development tools).")
        return 1

    _ensure_session_dir()

    async def _login() -> int:
        from telethon import TelegramClient
        client = TelegramClient(_session_path(), int(api_id), api_hash)
        # start() gestiona los prompts (teléfono, código, contraseña 2FA) por sí solo.
        await client.start(phone=phone or None)
        me = await client.get_me()
        await client.disconnect()
        etiqueta = getattr(me, "username", None) or getattr(me, "first_name", "?")
        log.info("   [+] Sesión de Telegram creada para @%s (id=%s).",
                 etiqueta, getattr(me, "id", "?"))
        return 0

    try:
        code = asyncio.run(_login())
    except Exception as e:  # noqa: BLE001
        log.error("No se pudo iniciar sesión en Telegram: %s", ocultar_secretos(e))
        return 1
    finally:
        _lock_down_session()
    return code


# ═══════════════════════════════════════════════════════════════════════════════
# Escaneo (no interactivo) — se llama dentro del flujo de dark web
# ═══════════════════════════════════════════════════════════════════════════════

def _norm_channel(tok: str) -> str:
    """Normaliza '@x', 't.me/x', 'https://t.me/s/x' → 'x'."""
    tok = tok.strip()
    tok = re.sub(r"^(https?://)?t\.me/(s/)?", "", tok)
    return tok.lstrip("@").strip("/")


def _coincide(texto: str, variantes: List[str], palabra_completa: bool) -> Optional[str]:
    """Primera variante que aparece en el texto. Con `palabra_completa` se exige
    que no vaya pegada a otras letras (lista de vigilancia: «acme» no debe casar
    dentro de «acmecorp» ni de un bloque en base64)."""
    if palabra_completa:
        try:
            from .darkweb_sources import _buscar_variante
            return next((v for v in variantes if _buscar_variante(texto, v) >= 0), None)
        except Exception:  # noqa: BLE001
            pass
    low = texto.lower()
    return next((v for v in variantes if v.lower() in low), None)


def _posicion(texto: str, termino: str) -> int:
    """Dónde está la mención real (no la primera vez que salen esas letras)."""
    try:
        from .darkweb_sources import _buscar_variante
        pos = _buscar_variante(texto, termino)
        if pos >= 0:
            return pos
    except Exception:  # noqa: BLE001
        pass
    return max(0, texto.lower().find(termino.lower()))


# ═══════════════════════════════════════════════════════════════════════════════
# Memoria entre pasadas: qué historial ya está recorrido
# ═══════════════════════════════════════════════════════════════════════════════
# Buscar cada término en el historial de cada canal es una petición por pareja
# (24 términos × 41 canales ≈ 1.000) y nunca cabía en el tiempo: los últimos
# términos se quedaban siempre sin mirar. Pero el historial ya recorrido no cambia:
# basta con recordar hasta qué mensaje llegó cada pareja (canal, término), leer hoy
# TODO lo publicado desde entonces y cotejarlo con todos los términos a la vez.
#
# Eso no da por bueno hoy lo de ayer: lo nuevo se lee siempre, y las menciones
# antiguas se vuelven a pedir a Telegram por su número de mensaje, de modo que
# una borrada o editada deja de salir. Cada pareja se recorre entera otra vez al
# cabo de un mes. En disco no se guarda ningún texto: ni mensajes ni términos
# (van con HMAC), solo números de mensaje.

class _Historial:
    VERSION = 1

    def __init__(self, ruta: str = ""):
        self.ruta = ruta
        self.sal, self.parejas, self.busquedas = secrets.token_hex(16), {}, {}
        try:
            with open(ruta, encoding="utf-8") as fh:
                d = json.load(fh)
            if isinstance(d, dict) and d.get("version") == self.VERSION and d.get("sal"):
                self.sal = str(d["sal"])
                self.parejas = d["parejas"] if isinstance(d.get("parejas"), dict) else {}
                self.busquedas = d["busquedas"] if isinstance(d.get("busquedas"), dict) else {}
        except (OSError, ValueError):
            pass                        # sin memoria: se recorre todo, como la primera vez

    def clave(self, texto: str) -> str:
        return hmac.new(self.sal.encode(), texto.strip().lower().encode("utf-8", "replace"),
                        hashlib.sha256).hexdigest()[:24]

    def leer(self, modo: str, canal_id, termino: str) -> Optional[Dict]:
        """{"h": último mensaje cubierto, "t": cuándo se recorrió entero, "ids": menciones}"""
        m = ((self.parejas.get(f"{modo}:{canal_id}") or {}).get(self.clave(termino)))
        if isinstance(m, dict) and isinstance(m.get("h"), int) and isinstance(m.get("t"), (int, float)):
            return m
        return None

    def anotar(self, modo: str, canal_id, termino: str, hasta: int, cuando: float, ids: List[int]) -> None:
        self.parejas.setdefault(f"{modo}:{canal_id}", {})[self.clave(termino)] = {
            "h": int(hasta), "t": cuando, "u": time.time(), "ids": sorted(set(ids), reverse=True)[:MAX_IDS]}

    def toca_revision(self, marca: Dict, termino: str, dias: int) -> bool:
        # Escalonado (hasta diez días de diferencia) para que no caduquen todas a la vez.
        return time.time() - marca["t"] > (dias + int(self.clave(termino)[:4], 16) % 10) * 86400

    def guardar(self) -> None:
        if not self.ruta:
            return
        ahora = time.time()
        # Lo que nadie usa desde hace tres meses se olvida (canales o términos retirados).
        parejas = {c: {t: m for t, m in ts.items() if ahora - m.get("u", m.get("t", 0)) < 90 * 86400}
                   for c, ts in self.parejas.items()}
        datos = {"version": self.VERSION, "sal": self.sal, "parejas": {c: ts for c, ts in parejas.items() if ts},
                 "busquedas": {k: b for k, b in self.busquedas.items() if ahora - b.get("t", 0) < 30 * 86400}}
        try:
            escribir_atomico(self.ruta, json.dumps(datos))
        except (OSError, TypeError, ValueError) as e:
            log.debug("   [·] Telegram: no se pudo guardar la memoria entre pasadas: %s", e)


# ═══════════════════════════════════════════════════════════════════════════════
# Canales ya abiertos y esperas que ha pedido Telegram
# ═══════════════════════════════════════════════════════════════════════════════
class _Agenda:
    """Identificador y «access_hash» de cada canal abierto, y hasta cuándo ha pedido
    Telegram no repetir cada operación.

    Abrir un canal por su nombre es la petición que antes limita una cuenta (unas
    cincuenta seguidas); con el identificador guardado no hace falta. El access_hash
    solo sirve con esta misma cuenta: no da acceso a nada sin el fichero de sesión.
    Aun así el fichero va al lado de la sesión y con permisos 600.

    Las esperas se guardan porque valen para la cuenta, no para el proceso: el escaneo
    de un dominio que empieza justo después no debe reintentar antes de tiempo.
    """
    VERSION = 1
    CADUCA = 90 * 86400         # canales que nadie abre desde hace tres meses

    def __init__(self, ruta: str):
        self.ruta = ruta
        self.canales: Dict[str, Dict] = {}
        self.esperas: Dict[str, float] = {}
        try:
            with open(ruta, encoding="utf-8") as fh:
                d = json.load(fh)
        except (OSError, ValueError):
            return
        if not isinstance(d, dict) or d.get("version") != self.VERSION:
            return
        ahora = time.time()
        for nombre, c in (d.get("canales") if isinstance(d.get("canales"), dict) else {}).items():
            if (isinstance(c, dict) and type(c.get("id")) is int and type(c.get("hash")) is int
                    and isinstance(c.get("u"), (int, float))):
                self.canales[nombre] = c
        for op, hasta in (d.get("esperas") if isinstance(d.get("esperas"), dict) else {}).items():
            if op in _OPERACIONES and isinstance(hasta, (int, float)) and ahora < hasta < ahora + 30 * 86400:
                self.esperas[op] = hasta

    def leer(self, nombre: str) -> Optional[Dict]:
        return self.canales.get(nombre.lower())

    def anotar(self, nombre: str, entidad) -> None:
        if _es_canal_utilizable(entidad):
            self.canales[nombre.lower()] = {"id": entidad.id, "hash": entidad.access_hash, "u": time.time()}

    def olvidar(self, nombre: str) -> None:
        self.canales.pop(nombre.lower(), None)

    def guardar(self) -> None:
        ahora = time.time()
        datos = {"version": self.VERSION,
                 "canales": {n: c for n, c in self.canales.items() if ahora - c["u"] < self.CADUCA},
                 "esperas": {op: h for op, h in self.esperas.items() if h > ahora}}
        try:
            escribir_atomico(self.ruta, json.dumps(datos))
        except (OSError, TypeError, ValueError) as e:
            log.debug("   [·] Telegram: no se pudieron guardar los canales abiertos: %s", e)


# Telegram limita cada operación por separado: que no deje abrir más canales por su
# nombre no impide leer los que ya están abiertos.
_OPERACIONES = {
    "descubrir": "buscar canales nuevos", "verificar": "comprobar los canales ya conocidos",
    "abrir": "abrir canales por su nombre", "unirse": "unirse a canales", "leer": "leer los mensajes recientes",
    "releer": "volver a ver menciones anteriores", "buscar": "buscar en el historial",
}
MARGEN_ESPERA_S = 5         # lo que debe quedar, como poco, después de esperar
MAX_ESPERAS_SEGUIDAS = 3    # si tras esperar lo pedido vuelve a limitar tantas veces, se deja esa operación por hoy


class _Espera(Exception):
    """Telegram no deja hacer esta operación todavía y aquí no toca (o no cabe) esperar."""


def _es_canal_utilizable(ent) -> bool:
    """Canal o grupo con un access_hash que sirva para leerlo (los «min» no sirven)."""
    return (any(getattr(ent, a, None) for a in ("broadcast", "megagroup", "gigagroup"))
            and type(getattr(ent, "id", None)) is int and type(getattr(ent, "access_hash", None)) is int
            and not getattr(ent, "min", None))


def _nombres_de(ent) -> set:
    """Todos los @nombres de un canal, en minúsculas (puede tener varios)."""
    nombres = [getattr(ent, "username", None)] + [getattr(u, "username", None) for u in getattr(ent, "usernames", None) or []]
    return {n.lower() for n in nombres if n}


_avisado_flood_max = False


def _espera_maxima() -> int:
    """Segundos seguidos que se acepta esperar parado cuando Telegram lo pide.

    TELEGRAM_FLOOD_MAX_S, la variable antigua, cortaba la pasada entera en cuanto la
    espera la superaba. Ya no se aplica: con su valor de siempre (20) seguiría dejando
    la búsqueda a medias. Si sigue en el .env se dice, para que nadie crea que manda."""
    global _avisado_flood_max
    if _env("TELEGRAM_FLOOD_MAX_S") and not _env("TELEGRAM_ESPERA_MAX_S") and not _avisado_flood_max:
        _avisado_flood_max = True
        log.warning("   [!] TELEGRAM_FLOOD_MAX_S ya no se usa y se ignora: si Telegram pide esperar, se espera mientras "
                    "quepa en el tiempo de la fuente. Bórrala del .env; para poner otro tope, TELEGRAM_ESPERA_MAX_S.")
    return max(0, _int_env("TELEGRAM_ESPERA_MAX_S", 300))


# Con otro nombre para que las pruebas no esperen de verdad.
_dormir = asyncio.sleep

MAX_IDS = 60        # menciones que se vuelven a pedir por pareja (canal, término)

# Vocabulario que hace sospechoso a un canal aunque la marca vaya pegada a otra palabra.
_RE_NOMBRE_SOSPECHOSO = re.compile(
    r"(?i)check|combo|config|bullet|crack|leak|log[sz]?\b|hack|dump|steal|free|gratis|carding|fullz|cuentas|"
    r"accounts?|breach|filtra|brute|premium|barat|чек|брут|слив")
_RE_TECNICO = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]*:[0-9a-f:]+|[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$", re.I)

# Errores que dicen que el canal no existe o no se puede leer: reintentar no lo arregla.
_ERRORES_DEL_CANAL = ("UsernameNotOccupiedError", "UsernameInvalidError", "ChannelPrivateError", "ChannelInvalidError",
                      "ChatAdminRequiredError", "ValueError", "InviteHashExpiredError", "PeerIdInvalidError")


def _es_tecnico(termino: str) -> bool:
    """IP o huella: nadie las escribe en un canal de venta. Van las últimas."""
    return bool(_RE_TECNICO.match(termino.strip()))


def _chats_de(res) -> Dict:
    """Lo que interesa de una búsqueda global, en datos simples (se puede recordar)."""
    chats, users = [], []
    for ch in getattr(res, "chats", []) or []:
        uname = getattr(ch, "username", None)
        broadcast, mega = bool(getattr(ch, "broadcast", False)), bool(getattr(ch, "megagroup", False))
        if uname and (broadcast or mega):      # solo canales y grupos públicos con @username
            subs = getattr(ch, "participants_count", None)
            chats.append({"canal": uname, "titulo": getattr(ch, "title", "") or "", "broadcast": broadcast,
                          "megagroup": mega, "participantes": subs if isinstance(subs, int) else None})
    for u in getattr(res, "users", []) or []:
        uname = getattr(u, "username", None)
        if uname:
            users.append({"canal": uname, "bot": bool(getattr(u, "bot", False)),
                          "titulo": " ".join(x for x in (getattr(u, "first_name", "") or "",
                                                         getattr(u, "last_name", "") or "") if x)})
    return {"chats": chats, "users": users}


def _canal_dudoso(nombre: str, termino: str) -> bool:
    """El nombre solo contiene la marca como trozo de otra palabra y nada en él
    suena a venta de cuentas: casi seguro es otra cosa que se llama parecido."""
    return not _coincide(nombre, [termino], True) and not _RE_NOMBRE_SOSPECHOSO.search(nombre)


async def _search_scan(domain: str, terms: Optional[List[str]] = None,
                       discovery_extra: Optional[List[str]] = None,
                       budget_s: Optional[float] = None) -> Dict:
    """
    Corrutina principal: conecta con la sesión existente (sin prompts), descubre
    canales, se une (con tope, solo si se activó) y busca menciones en cada uno.

    Dos modos:
      · dominio (por defecto): busca las variantes del dominio.
      · lista de vigilancia (`terms`): busca esos términos literales.
        `discovery_extra` añade términos al descubrimiento de canales; los
        canales, grupos o bots cuyo NOMBRE contiene un término vigilado se
        devuelven aparte en `nombres_coincidentes`.

    `terminos_completados` son los términos cuyo historial está recorrido entero
    en TODOS los canales y cotejados con lo publicado desde entonces. Un canal que
    falló o no dio tiempo a abrir deja el término fuera de esa lista.

    Cuando Telegram pide esperar, la espera vale solo para esa operación: se hace
    mientras tanto lo demás, se vuelve cuando ha pasado y, si no queda otra cosa que
    hacer, se espera parado hasta TELEGRAM_ESPERA_MAX_S siempre que quepa en el
    presupuesto. Nunca se repite una petición antes de lo que pide Telegram.
    """
    from telethon import TelegramClient, functions, types

    api_id = int(_env("TELEGRAM_API_ID"))
    api_hash = _env("TELEGRAM_API_HASH")

    # Parámetros conservadores (ajustables por entorno).
    max_join       = _int_env("TELEGRAM_MAX_JOIN", 8)       # canales nuevos a unirse por escaneo
    hist_limit     = _int_env("TELEGRAM_HISTORY_LIMIT", 60)  # mensajes a revisar por término/canal
    max_hits_ch    = _int_env("TELEGRAM_MAX_HITS_PER_CHANNEL", 8)
    if budget_s is None:
        budget_s   = _float_env("TELEGRAM_BUDGET_S", 90.0)   # presupuesto global del escaneo TG
    sleep_between  = _float_env("TELEGRAM_SLEEP_S", 0.8)     # respiro entre peticiones (anti-flood)
    espera_max     = _espera_maxima()                        # tope de cada espera pedida por Telegram
    do_discovery   = _env("TELEGRAM_DISCOVERY").lower() not in ("0", "false", "no", "off")
    # Unirse a canales está DESACTIVADO por defecto para proteger la cuenta. Los canales públicos se leen igual sin unirse. Solo
    # se une si el operador lo activa explícitamente con TELEGRAM_JOIN=1.
    do_join        = _env("TELEGRAM_JOIN").lower() in ("1", "true", "yes", "on")
    # Filtros de calidad del descubrimiento (para centrarse en canales de
    # filtraciones FAMOSOS y evitar chats de cripto/spam):
    broadcast_only = _env("TELEGRAM_BROADCAST_ONLY").lower() not in ("0", "false", "no", "off")
    min_subs       = _int_env("TELEGRAM_MIN_SUBS", 2000)
    # Los canales de «checkers» y «configs» son pequeños y a menudo grupos: para
    # los términos extra de la lista de vigilancia el filtro es más laxo.
    min_subs_extra = _int_env("TELEGRAM_VIGILANCIA_MIN_SUBS", 300)
    # Memoria entre pasadas (ver _Historial).
    incremental    = _env("TELEGRAM_INCREMENTAL").lower() not in ("0", "false", "no", "off")
    dias_historial = _int_env("TELEGRAM_HISTORIAL_DIAS", 30)     # cada cuánto se recorre entero otra vez
    dias_descubrir = _int_env("TELEGRAM_DISCOVERY_DIAS", 7)      # cada cuánto se repite cada búsqueda de canales
    nuevos_max     = _int_env("TELEGRAM_NUEVOS_MAX", 1500)       # tope de mensajes nuevos por canal

    deadline = time.monotonic() + budget_s
    def _time_left() -> float:
        return deadline - time.monotonic()

    modo_lista = bool(terms)
    modo = "lista" if modo_lista else "dominio"
    # Reparto del presupuesto (fracción que debe QUEDAR al acabar cada etapa). En
    # modo lista lo importante es buscar, no descubrir: una pasada con muchos
    # términos se quedaba sin tiempo antes de buscar el primero.
    queda_tras_descubrir, queda_tras_resolver, queda_tras_recientes = (0.75, 0.62, 0.42) if modo_lista else (0.5, 0.25, 0.15)
    recientes_limit = max(1, _int_env("TELEGRAM_VIGILANCIA_RECIENTES", 200) if modo_lista else 100)
    variants = list(dict.fromkeys(t for t in (terms or []) if t)) if modo_lista else _domain_variants(domain)
    # Del dominio, «@dominio» sobra: todo texto que lo contiene contiene «dominio».
    a_buscar = (sorted(variants, key=_es_tecnico) if modo_lista             # sorted es estable
                else [v for v in variants[:3] if not (v.startswith("@") and v[1:] in variants)])
    result: Dict = {
        "hits": [],
        "channels_discovered": [],
        "channels_scanned": 0,
        "joined": 0,
        "mode": "mtproto",
        "status": "ok",
        "terminos_completados": [],
        "nombres_coincidentes": [],
        "consulta": estado.consulta(estado.NO_COMPROBADO, "no se llegó a buscar"),
    }
    memoria = _Historial(os.path.join(os.path.dirname(_session_path()) or ".", "historial.json") if incremental else "")

    agenda = _Agenda(os.path.join(os.path.dirname(_session_path()) or ".", "telegram_canales.json"))

    # Al conectar, una espera corta la hace la librería: si no, daría la sesión por no válida.
    client = TelegramClient(_session_path(), api_id, api_hash, flood_sleep_threshold=20)
    try:
        await asyncio.wait_for(client.connect(), timeout=45)
        if not await asyncio.wait_for(client.is_user_authorized(), timeout=30):
            result["status"] = "needs_setup"
            result["consulta"] = estado.consulta(estado.NO_COMPROBADO, "la sesión de Telegram no es válida "
                                                                       "(python main.py --telegram-setup)")
            log.warning("   [!] Telegram MTProto: sin sesión válida. "
                        "Ejecuta 'python main.py --telegram-setup' una vez.")
            return result

        # A partir de aquí la librería no espera por su cuenta (lo haría sin avisar y a mitad
        # de una petición con límite de tiempo): todas las esperas se deciden abajo.
        client.flood_sleep_threshold = 0
        seguidas: Dict[str, int] = {}       # operación → límites seguidos sin una petición buena
        esperas = {"veces": 0, "mayor_s": 0, "esperados_s": 0, "operaciones": []}

        async def _sleep_polite():
            if sleep_between > 0:
                await _dormir(sleep_between)

        def _falta(op: str) -> float:
            """Segundos que faltan para poder repetir esta operación (0 = ya se puede)."""
            if seguidas.get(op, 0) >= MAX_ESPERAS_SEGUIDAS:
                return float("inf")
            return max(0.0, agenda.esperas.get(op, 0) - time.time())

        def _cabe(falta: float, reserva: float) -> bool:
            return falta <= espera_max and _time_left() - falta > max(reserva, MARGEN_ESPERA_S)

        async def _esperar(op: str):
            falta = _falta(op)
            log.info("   [·] Telegram: %.0f s de espera para %s (los pide Telegram).", falta, _OPERACIONES[op])
            esperas["esperados_s"] = round(esperas["esperados_s"] + falta)
            await _dormir(falta)

        async def _pedir(op: str, hacer, segundos: float = 30.0, reserva: Optional[float] = None):
            """Una petición con límite de tiempo. Si Telegram pide esperar, se anota para
            toda la cuenta y, con `reserva` (segundos que deben quedar después), se espera
            aquí y se repite. Si no cabe, o sin `reserva`, sale con `_Espera`."""
            while True:
                falta = _falta(op)
                if falta > 0:
                    if reserva is None or not _cabe(falta, reserva):
                        raise _Espera(op)
                    await _esperar(op)
                    continue
                try:
                    res = await asyncio.wait_for(hacer(), timeout=max(1.0, segundos))
                    seguidas.pop(op, None)
                    return res
                except Exception as e:  # noqa: BLE001
                    # FloodWaitError, FloodPremiumWaitError y SlowModeWaitError: todos traen `seconds`.
                    pide = getattr(e, "seconds", None)
                    if not isinstance(pide, (int, float)):
                        raise
                    agenda.esperas[op] = time.time() + max(1, pide) + 1
                    agenda.guardar()        # si el proceso muere, el siguiente también debe respetarla
                    seguidas[op] = seguidas.get(op, 0) + 1
                    esperas["veces"] += 1
                    esperas["mayor_s"] = max(esperas["mayor_s"], int(pide))
                    if _OPERACIONES[op] not in esperas["operaciones"]:
                        esperas["operaciones"].append(_OPERACIONES[op])
                    log.info("   [·] Telegram pide esperar %d s para %s; el resto de la búsqueda sigue.",
                             pide, _OPERACIONES[op])

        a_medias: Dict[tuple, List] = {}        # lecturas cortadas por una espera: se siguen donde iban

        async def _mensajes(op: str, n: int, **filtros):
            """(mensajes, error). Con error, los que dio tiempo a leer: van del más nuevo
            al más viejo y sin huecos. Error «espera»: hay que volver a llamar igual."""
            clave = (op, n, *sorted(filtros.items()))
            leidos: List = a_medias.setdefault(clave, [])
            _canal, entity = entidades[n]

            async def _iterar():
                resto = dict(filtros)
                if leidos:
                    resto.update(offset_id=leidos[-1].id, limit=filtros["limit"] - len(leidos))
                if resto["limit"] > 0:
                    async for m in client.iter_messages(entity, **resto):
                        leidos.append(m)
            try:
                await _pedir(op, _iterar, min(90.0, _time_left()))
                return leidos, ""
            except _Espera:
                return leidos, "espera"
            except asyncio.TimeoutError:
                return leidos, "sin tiempo"
            except Exception as e:  # noqa: BLE001
                return leidos, type(e).__name__

        # ── 1) DESCUBRIMIENTO: búsqueda global de canales de filtraciones ─────
        # Cada búsqueda se recuerda unos días: los canales que devuelve cambian poco
        # y es la petición por la que antes limitan una cuenta.
        discovered: Dict[str, Dict] = {}
        nombres: Dict[str, Dict] = {}
        recien_vistos: Dict[str, object] = {}       # canales que la búsqueda de hoy ya trae listos para leer
        if do_discovery:
            base = _discovery_terms()
            extra = [t for t in (discovery_extra or []) if t and t not in base]
            desc = {"busquedas": len(extra) + len(base), "hechas": 0, "reutilizadas": 0, "sin_hacer": 0, "dias": dias_descubrir}
            # Primero los términos extra (los propios del caso), después los genéricos.
            for term in extra + base:
                es_extra = term in extra
                clave_b = memoria.clave("descubrir|" + term)
                previa = memoria.busquedas.get(clave_b)
                crudo = None
                if isinstance(previa, dict) and time.time() - previa.get("t", 0) < dias_descubrir * 86400:
                    crudo = previa
                    desc["reutilizadas"] += 1
                elif _time_left() > 0 and (
                        _time_left() > budget_s * queda_tras_descubrir or not (discovered or modo_lista)):
                    try:
                        encontrados = await _pedir(
                            "descubrir", lambda t=term: client(functions.contacts.SearchRequest(q=t, limit=30)),
                            reserva=budget_s * queda_tras_descubrir)
                        crudo = _chats_de(encontrados)
                        recien_vistos.update({n: ch for ch in getattr(encontrados, "chats", []) or []
                                              if _es_canal_utilizable(ch) for n in _nombres_de(ch)})
                        memoria.busquedas[clave_b] = {**crudo, "t": time.time()}
                        desc["hechas"] += 1
                        await _sleep_polite()
                    except _Espera:
                        pass                # no se pregunta nada: se sigue con lo que ya se sabe
                    except Exception as e:  # noqa: BLE001
                        log.debug("   [·] Descubrimiento Telegram '%s': %s", term, type(e).__name__)
                        await _sleep_polite()
                if crudo is None:
                    desc["sin_hacer"] += 1
                    crudo = previa if isinstance(previa, dict) else {}      # mejor la lista vieja que ninguna
                # Bots y usuarios cuyo nombre contiene un término vigilado (un
                # «checker» se suele repartir desde un bot con su nombre).
                for u in (crudo.get("users") or []) if modo_lista else []:
                    quien = _coincide(f"{u['canal']} {u['titulo']}", variants, False)
                    if quien:
                        nombres.setdefault(u["canal"].lower(), {
                            "canal": u["canal"], "titulo": u["titulo"], "tipo": "bot" if u.get("bot") else "usuario",
                            "participantes": None, "termino": quien})
                for ch in crudo.get("chats") or []:
                    uname, titulo, subs = ch["canal"], ch["titulo"], ch["participantes"]
                    quien = _coincide(f"{uname} {titulo}", variants, False) if modo_lista else None
                    if quien:
                        # Un canal que se LLAMA como algo vigilado interesa tenga el
                        # tamaño que tenga: se anota y se lee.
                        nombres.setdefault(uname.lower(), {
                            "canal": uname, "titulo": titulo, "participantes": subs, "termino": quien,
                            "tipo": "grupo" if ch["megagroup"] else "canal"})
                    else:
                        # Filtro anti-ruido: por defecto solo CANALES de difusión
                        # (broadcast). Los megagrupos suelen ser chats de cripto/combo.
                        if broadcast_only and not ch["broadcast"] and not es_extra:
                            continue
                        # Filtro por popularidad: si el dato viene y es bajo, se
                        # descarta (si no viene, se conserva para no perder famosos).
                        minimo = min_subs_extra if es_extra else min_subs
                        if minimo > 0 and isinstance(subs, int) and subs < minimo:
                            continue
                    discovered.setdefault(uname.lower(), {
                        "canal": uname, "titulo": titulo, "participantes": subs, "termino": term,
                        "megagroup": ch["megagroup"]})
            result["descubrimiento"] = desc
        result["channels_discovered"] = sorted(discovered.values(),
                                                key=lambda d: d["canal"].lower())
        result["nombres_coincidentes"] = sorted(nombres.values(), key=lambda d: d["canal"].lower())

        # ── 2) Lista de canales a revisar: coincidentes + curados + env + descubiertos ──
        curados = [c for c in (_norm_channel(c) for c in _curated_channels()) if c]
        propios_lista = {c.lower() for c in curados}
        # Los que solo se parecen de nombre van los últimos y se leen por encima (lo
        # reciente, con todos los términos): recorrer su historial quitaba tiempo a los demás.
        dudosos = {k for k, n in nombres.items() if n.get("tipo") in ("canal", "grupo") and k not in propios_lista
                   and _canal_dudoso(f"{n['canal']} {n['titulo']}", n["termino"])}
        objetivos: List[str] = [n["canal"] for k, n in nombres.items()
                                if n.get("tipo") in ("canal", "grupo") and k not in dudosos]
        objetivos += curados
        objetivos += [d["canal"] for k, d in discovered.items() if k not in dudosos]
        objetivos += [n["canal"] for k, n in nombres.items() if k in dudosos]
        vistos_obj: set = set()
        objetivos = [o for o in objetivos if not (o.lower() in vistos_obj or vistos_obj.add(o.lower()))]

        # ── 3) Abrir los canales (y unirse solo si se activó, con tope) ───────
        # Por orden: los que ya vienen en la búsqueda de hoy, los de pasadas anteriores
        # (una sola petición para todos) y, al final, los que hay que pedir por su nombre.
        joined = 0
        entidades: Dict[int, tuple] = {}            # posición en `objetivos` → (nombre, entidad)
        por_abrir: List[int] = list(range(len(objetivos)))
        inexistentes: List[str] = []
        fallidos: List[str] = []

        async def _alta(n: int, entity):
            nonlocal joined
            por_abrir.remove(n)
            agenda.anotar(objetivos[n], entity)
            entidades[n] = (objetivos[n], entity)
            if do_join and joined < max_join:
                try:
                    await _pedir("unirse", lambda: client(functions.channels.JoinChannelRequest(entity)))
                    joined += 1
                    await _sleep_polite()
                except Exception:  # noqa: BLE001
                    pass  # ya unido / privado / no unible / limitado: se intenta leer igual

        async def _abrir_conocidos():
            """Canales con identificador guardado. Se pide su ficha, no solo por si ya no
            existen: un @nombre puede haber pasado a otro canal, y ese hay que abrirlo."""
            for n in [i for i in por_abrir if objetivos[i].lower() in recien_vistos]:
                await _alta(n, recien_vistos[objetivos[n].lower()])
            conocidos = [i for i in por_abrir if agenda.leer(objetivos[i])]
            tandas = [conocidos[k:k + 100] for k in range(0, len(conocidos), 100)]
            while tandas and _time_left() > budget_s * queda_tras_resolver:
                tanda = tandas.pop(0)
                ids = [types.InputPeerChannel(agenda.leer(objetivos[i])["id"], agenda.leer(objetivos[i])["hash"]) for i in tanda]
                try:
                    res = await _pedir("verificar", lambda: client(functions.channels.GetChannelsRequest(id=ids)),
                                       reserva=budget_s * queda_tras_resolver)
                except _Espera:
                    return
                except Exception as e:  # noqa: BLE001
                    log.debug("   [·] Canales conocidos: %s", type(e).__name__)
                    if len(tanda) > 1 and type(e).__name__ in _ERRORES_DEL_CANAL:
                        tandas[:0] = [[i] for i in tanda]       # uno malo echa abajo la petición entera
                    elif type(e).__name__ in _ERRORES_DEL_CANAL:
                        agenda.olvidar(objetivos[tanda[0]])
                    continue
                fichas = {getattr(ch, "id", None): ch for ch in getattr(res, "chats", []) or [] if _es_canal_utilizable(ch)}
                for i in tanda:
                    ch = fichas.get(agenda.leer(objetivos[i])["id"])
                    if ch is not None and objetivos[i].lower() in _nombres_de(ch):
                        await _alta(i, ch)
                    else:
                        agenda.olvidar(objetivos[i])            # se fue o cambió de nombre: se abre de nuevo
                await _sleep_polite()

        async def _abrir_siguiente():
            n = por_abrir[0]
            try:
                entity = await _pedir("abrir", lambda: client.get_entity(objetivos[n]))
            except _Espera:
                return                      # sigue en la cola para cuando se pueda
            except Exception as e:  # noqa: BLE001
                log.debug("   [·] Canal '%s' no resoluble: %s", objetivos[n], type(e).__name__)
                por_abrir.pop(0)
                (inexistentes if type(e).__name__ in _ERRORES_DEL_CANAL else fallidos).append(objetivos[n])
            else:
                await _alta(n, entity)
            await _sleep_polite()

        # ── 4) Buscar ─────────────────────────────────────────────────────────
        hits_canal: Dict[str, int] = {}
        seen: set = set()

        def _anotar(msg, entity, canal: str, term: str) -> List[str]:
            """Añade el mensaje a los resultados si nombra algo de lo buscado.
            Devuelve los términos que nombra (aunque ya estuviera anotado)."""
            texto = (getattr(msg, "message", None) or "")
            if modo_lista:
                # El nombre del fichero adjunto cuenta: las herramientas y las
                # listas se reparten como adjuntos con un texto mínimo.
                adjunto = getattr(getattr(msg, "file", None), "name", None) or ""
                if adjunto:
                    texto = f"{texto}\n[adjunto: {adjunto}]"
            if not texto:
                return []
            uname = getattr(entity, "username", None)
            clave_canal = (uname or canal).lower()
            # En la lista cada término es una pregunta distinta: un mensaje que nombra
            # dos cuenta para los dos. Las variantes de un dominio son la misma.
            encontrados = [v for v in a_buscar if _coincide(texto, [v], True)]
            for matched in encontrados if modo_lista else encontrados[:1]:
                if (clave_canal, msg.id, matched if modo_lista else "") in seen:
                    continue
                # El extracto se centra en la coincidencia: en un volcado de
                # miles de líneas los primeros 400 caracteres no son los nuestros.
                # Las contraseñas se tapan antes de cortar: partida por el borde, una
                # contraseña ya no se reconoce y quedaba a la vista.
                tapado = ocultar_credenciales(texto)[0]
                pos = _posicion(tapado, matched)
                recorte, clave = recortar_tapado(tapado, max(0, pos - 150), pos + 250)
                extracto = re.sub(r"\s+", " ", recorte)
                if not modo_lista and not clave and hits_canal.get(clave_canal, 0) >= max_hits_ch:
                    break                           # el tope es para la charla, no para las credenciales
                seen.add((clave_canal, msg.id, matched if modo_lista else ""))
                url = (f"https://t.me/{uname}/{msg.id}" if uname
                       else f"https://t.me/c/{getattr(entity, 'id', '')}/{msg.id}")
                fecha = msg.date.date().isoformat() if getattr(msg, "date", None) else ""
                result["hits"].append(pista_contrasena.anotar({
                    "fuente":   f"telegram/{uname or canal}",
                    "canal":    uname or canal,
                    "variante": matched,
                    "query":    term,
                    "url":      url,
                    "fecha":    fecha,
                    "extracto": extracto,
                    "incluye_contrasena": clave,
                    "iocs":     _extract_iocs(extracto if modo_lista else texto, domain),
                    "via_tor":  False,
                }, texto, domain))
                hits_canal[clave_canal] = hits_canal.get(clave_canal, 0) + 1
            return encontrados

        # ── 4a) Lo publicado desde la última pasada (o, en un canal nuevo, los
        # últimos mensajes), cotejado con TODOS los términos a la vez. Una petición
        # por canal en vez de una por término y canal.
        tope_canal: Dict[int, int] = {}                 # canal → último mensaje leído hoy
        cubiertas: set = set()                          # parejas (canal, término) al día
        revisar: List[tuple] = []                       # al día, pero toca recorrerlas de nuevo
        conocidas: Dict[tuple, List[int]] = {}          # menciones ya vistas de cada pareja
        recientes_vistos: set = set()                   # canales intentados
        recientes_leidos: set = set()                   # canales leídos de verdad
        recientes = {"limite": recientes_limit, "canales": 0, "mensajes": 0, "desde": ""}
        mas_antiguo = ""

        async def _leer_recientes(n: int):
            nonlocal mas_antiguo
            canal, entity = entidades[n]
            cid = getattr(entity, "id", None) or canal.lower()
            marcas = {t: memoria.leer(modo, cid, t) for t in a_buscar}
            validas = {t: m for t, m in marcas.items() if m}
            desde = min((m["h"] for m in validas.values()), default=0)
            faltan_marcas = len(validas) < len(a_buscar)
            # Si algún término no tiene el historial hecho, se leen al menos los
            # últimos mensajes; y siempre, todo lo nuevo desde la marca más antigua.
            if faltan_marcas:
                msgs, err = await _mensajes("leer", n, limit=recientes_limit)
                err_recientes = err
                agotado = not err and len(msgs) < recientes_limit
                if msgs and validas and not err and not agotado and msgs[-1].id > desde + 1:
                    mas, err = await _mensajes("leer", n, limit=nuevos_max, offset_id=msgs[-1].id, min_id=desde)
                    llega = not err and len(mas) < nuevos_max
                    msgs = msgs + mas
                else:
                    llega = agotado or (bool(msgs) and msgs[-1].id <= desde + 1)
            else:
                msgs, err = await _mensajes("leer", n, limit=nuevos_max, min_id=desde)
                err_recientes = err
                agotado, llega = False, not err and len(msgs) < nuevos_max
            menciones: Dict[str, List[int]] = {}
            for m in msgs:
                for t in _anotar(m, entity, canal, "(mensajes recientes)"):
                    menciones.setdefault(t, []).append(m.id)
            if err == "espera":
                return                      # lo leído ya está cotejado; se sigue cuando Telegram deje
            recientes_vistos.add(n)
            a_medias.clear()
            recientes["mensajes"] += len(msgs)
            if not err_recientes:
                recientes["canales"] += 1
                recientes_leidos.add(n)
                if faltan_marcas and msgs and getattr(msgs[-1], "date", None):
                    # `desde`: la fecha a partir de la cual TODOS los canales leídos están
                    # cubiertos (el canal más activo es el que menos atrás llega).
                    mas_antiguo = max(mas_antiguo, msgs[-1].date.date().isoformat())
            if err:
                log.debug("   [·] Recientes de '%s': %s", canal, err)
            tope = max([m.id for m in msgs] + [desde]) if msgs or not err else 0
            if tope:
                tope_canal[n] = tope
            # Menciones de pasadas anteriores: se vuelven a pedir por su número. Si no
            # se puede, la pareja no se da por cubierta y se busca otra vez.
            viejos = sorted({i for m in validas.values() for i in m.get("ids") or []}
                            - {m.id for m in msgs}, reverse=True)
            siguen: Dict[str, List[int]] = {}
            releidas = True
            for corte in range(0, 0 if agotado else len(viejos), 100):
                try:
                    trozo = viejos[corte:corte + 100]
                    for m in await _pedir("releer", lambda ids=trozo: client.get_messages(entity, ids=ids),
                                          reserva=budget_s * 0.1) or []:
                        if m is not None:
                            for t in _anotar(m, entity, canal, "(visto en pasadas anteriores)"):
                                siguen.setdefault(t, []).append(m.id)
                except Exception as e:  # noqa: BLE001
                    log.debug("   [·] Menciones anteriores de '%s': %s", canal, type(e).__name__)
                    releidas = False
                    break
            mas_viejo = min((m.id for m in msgs), default=None)
            for t in a_buscar:
                marca = marcas[t]
                conocidas[(n, t)] = menciones.get(t, []) + siguen.get(t, [])
                if agotado:                             # se ha leído el canal entero
                    memoria.anotar(modo, cid, t, tope, time.time(), conocidas[(n, t)])
                    cubiertas.add((n, t))
                elif marca and (llega or (mas_viejo is not None and marca["h"] >= mas_viejo - 1)) \
                        and (releidas or not marca.get("ids")):
                    memoria.anotar(modo, cid, t, tope, marca["t"], conocidas[(n, t)])
                    cubiertas.add((n, t))
                    if memoria.toca_revision(marca, t, dias_historial) and _a_fondo(n):
                        revisar.append((n, t))
            ya_recorridas.update((n, t) for t in a_buscar if (n, t) in cubiertas and _a_fondo(n))
            await _sleep_polite()

        # ── 4b) Historial completo de las parejas que aún no lo tienen ────────
        # El término va por fuera: si se acaba el tiempo, los primeros términos
        # (los más importantes) han pasado por TODOS los canales y se sabe con
        # exactitud qué quedó sin buscar. La revisión mensual, con lo que sobre.
        ya_recorridas: set = set()
        intentadas: set = set()
        recortes: List[Dict] = []
        ilegibles: set = set()
        buscadas = 0

        def _a_fondo(n: int) -> bool:
            return n not in ilegibles and entidades[n][0].lower() not in dudosos

        def _sin_historial() -> Iterator[tuple]:
            return ((n, t) for t in a_buscar for n in sorted(entidades)
                    if (n, t) not in cubiertas and (n, t) not in intentadas and _a_fondo(n))

        async def _buscar(n: int, term: str):
            nonlocal buscadas
            canal, entity = entidades[n]
            clave_canal = (getattr(entity, "username", None) or canal).lower()
            if not modo_lista and hits_canal.get(clave_canal, 0) >= max_hits_ch:
                intentadas.add((n, term))
                cubiertas.add((n, term))                # ya hay de sobra de este canal
                recortes.append({"canal": canal, "termino": term, "motivo": "tope de menciones por canal"})
                return
            msgs, err = await _mensajes("buscar", n, search=term, limit=hist_limit)
            ids = [m.id for m in msgs if term in _anotar(m, entity, canal, term)]
            if err == "espera":
                return
            intentadas.add((n, term))
            if err:
                log.debug("   [·] Búsqueda en '%s' término '%s': %s", canal, term, err)
                if err in _ERRORES_DEL_CANAL:
                    ilegibles.add(n)
            else:
                buscadas += 1
                cubiertas.add((n, term))
                if len(msgs) >= hist_limit:
                    recortes.append({"canal": canal, "termino": term,
                                     "motivo": f"más de {hist_limit} resultados; se leen los más recientes"})
                if n in tope_canal:
                    cid = getattr(entity, "id", None) or canal.lower()
                    memoria.anotar(modo, cid, term, tope_canal[n], time.time(),
                                   ids + conocidas.get((n, term), []))
            await _sleep_polite()

        # ── 4c) El reparto: en cada vuelta, lo primero que se pueda hacer ─────
        # Abrir, leer lo reciente, recorrer el historial. Las dos primeras dejan una parte
        # del tiempo a lo siguiente. Si Telegram limita una, se sigue con las otras y se
        # vuelve a ella en cuanto pasa la espera, antes que al resto del historial: un
        # canal sin abrir pesa más que el último término en los canales ya vistos.
        await _abrir_conocidos()
        while _time_left() > 0:
            limitado = "abrir" in agenda.esperas or "leer" in agenda.esperas
            deja_abrir = budget_s * (min(queda_tras_resolver, 0.2) if limitado else queda_tras_resolver)
            deja_leer = budget_s * (min(queda_tras_recientes, 0.1) if limitado else queda_tras_recientes)
            sin_leer = next((n for n in sorted(entidades) if n not in recientes_vistos), None)
            pareja = next(_sin_historial(), None)
            puede_abrir = bool(por_abrir) and not _falta("abrir")
            puede_leer = sin_leer is not None and not _falta("leer")
            if puede_abrir and _time_left() > deja_abrir:
                await _abrir_siguiente()
            elif puede_leer and _time_left() > deja_leer:
                await _leer_recientes(sin_leer)
            elif pareja and not _falta("buscar"):
                await _buscar(*pareja)
            elif puede_leer:                            # sin más historial que mirar, el tiempo sobra
                await _leer_recientes(sin_leer)
            elif puede_abrir:
                await _abrir_siguiente()
            elif not _falta("buscar") and any(p not in intentadas and _a_fondo(p[0]) for p in revisar):
                await _buscar(*next(p for p in revisar if p not in intentadas and _a_fondo(p[0])))
            else:
                paradas = [op for op, queda in (("abrir", por_abrir), ("leer", sin_leer is not None), ("buscar", pareja)) if queda]
                op = min(paradas, key=_falta, default="")
                if not op or not _cabe(_falta(op), 0):
                    break
                await _esperar(op)

        en_orden = sorted(entidades)
        sin_abrir = fallidos + [objetivos[n] for n in por_abrir]
        result["joined"] = joined
        result["channels_scanned"] = len(entidades)
        result["canales"] = [getattr(entidades[n][1], "username", None) or entidades[n][0] for n in en_orden]
        result["canales_sin_leer"] = sin_abrir
        result["canales_solo_recientes"] = [entidades[n][0] for n in en_orden if entidades[n][0].lower() in dudosos]
        result["canales_inexistentes"] = inexistentes + [entidades[n][0] for n in sorted(ilegibles)]
        if recientes["canales"]:
            recientes["desde"] = mas_antiguo or "el principio (historial ya recorrido)"
        recientes["previstos"] = len(entidades) + len(sin_abrir)
        result["recientes"] = recientes
        result["esperas"] = esperas
        if sin_abrir:
            log.info("   [·] Telegram MTProto: %d canal(es) sin abrir (tiempo o límite).", len(sin_abrir))
        a_fondo = [n for n in en_orden if _a_fondo(n)]

        # ── 5) Qué se ha mirado de verdad ─────────────────────────────────────
        pendientes = {t: sum(1 for n in a_fondo if (n, t) not in cubiertas) for t in a_buscar}
        completos = [t for t in a_buscar if a_fondo and not pendientes[t] and not sin_abrir]
        result["terminos_completados"] = completos
        if entidades and len(recientes_leidos) == len(entidades) and not sin_abrir:
            result["terminos_solo_recientes"] = [t for t in a_buscar if t not in completos]
        else:
            result["terminos_solo_recientes"] = []
        result["historial_recortado"] = recortes
        previstas = len(a_buscar) * (len(a_fondo) + len(sin_abrir))
        hechas = len(a_buscar) * len(a_fondo) - sum(pendientes.values())
        result["historial"] = {"parejas": previstas, "ya_recorridas": len(ya_recorridas), "buscadas_hoy": buscadas,
                               "pendientes": previstas - hechas}
        motivos = []
        # Solo lo que ha dejado algo a medias; una espera que se cumplió no es un motivo.
        for op, queda in (("abrir", por_abrir), ("leer", len(recientes_vistos) < len(entidades)), ("buscar", sum(pendientes.values()))):
            falta = _falta(op) if queda else 0
            if falta:
                motivos.append(f"Telegram pide esperar {falta:.0f} s más para {_OPERACIONES[op]}" if falta != float("inf")
                               else f"Telegram no deja {_OPERACIONES[op]} aunque se espera lo que pide")
        mirados = recientes["canales"]
        if sum(pendientes.values()):
            motivos.append(f"historial pendiente de {sum(1 for v in pendientes.values() if v)} término(s)"
                           + (f", sí mirados en los mensajes recientes de {mirados} de {recientes['previstos']} canal(es)"
                              if mirados else ""))
        if sin_abrir:
            motivos.append(f"{len(sin_abrir)} canal(es) sin abrir")
        if not entidades:
            motivos.append("no se pudo abrir ningún canal")
        result["consulta"] = (estado.por_cobertura(hechas, previstas, "; ".join(motivos)) if previstas
                              else estado.consulta(estado.NO_COMPROBADO, "; ".join(motivos) or "ningún canal que leer"))
        if previstas and mirados and result["consulta"]["estado"] == estado.NO_COMPROBADO:
            # Ningún historial terminado, pero lo publicado hace poco sí se ha leído.
            result["consulta"] = estado.consulta(estado.PARCIAL, "; ".join(motivos), hechas, previstas)
    finally:
        agenda.guardar()
        if incremental:
            memoria.guardar()
        try:
            await asyncio.wait_for(client.disconnect(), timeout=10)
        except Exception:  # noqa: BLE001
            pass

    if result["hits"]:
        log.info("   [+] Telegram MTProto: %d menciones en %d canales (%d nuevos unidos).",
                 len(result["hits"]), result["channels_scanned"], result["joined"])
    if result["channels_discovered"]:
        log.info("   [+] Telegram MTProto: %d canales de filtraciones descubiertos.",
                 len(result["channels_discovered"]))
    if result["consulta"]["estado"] != estado.OK:
        log.info("   [·] Telegram MTProto: %s.", estado.texto(result))
    return result


# Dos conexiones a la vez con el mismo fichero de sesión fallan («database is
# locked»): la lista de vigilancia y el escaneo de un dominio pueden coincidir.
_cerrojo_sesion = threading.Lock()


def run_telegram_mtproto(domain: str, terms: Optional[List[str]] = None,
                         discovery_extra: Optional[List[str]] = None,
                         budget_s: Optional[float] = None) -> Dict:
    """
    Punto de entrada SÍNCRONO (para encajar en el modelo de hilos del proyecto).
    Crea su propio bucle asyncio, ejecuta el escaneo y devuelve el dict resultado.
    Degrada con elegancia: cualquier fallo devuelve status='error' sin propagar.
    """
    def _fallo(st: str, est: str, motivo: str) -> Dict:
        return {"hits": [], "channels_discovered": [], "status": st, "mode": "mtproto",
                "consulta": estado.consulta(est, motivo)}

    if not is_configured():
        return _fallo("no_config", estado.NO_CONFIGURADO, "faltan TELEGRAM_API_ID / TELEGRAM_API_HASH o Telethon")
    if not _cerrojo_sesion.acquire(timeout=max(0.0, _float_env("TELEGRAM_ESPERA_SESION_S", 120.0))):
        log.warning("   [!] Telegram MTProto: la sesión la está usando otra búsqueda; se omite esta.")
        return {**_fallo("error", estado.NO_COMPROBADO, "la sesión la estaba usando otra búsqueda"),
                "error": "sesión ocupada"}
    try:
        return asyncio.run(_search_scan(domain, terms=terms, discovery_extra=discovery_extra,
                                        budget_s=budget_s))
    except Exception as e:  # noqa: BLE001
        motivo = motivo_de_red(e, 200) or type(e).__name__
        log.warning("   [!] Telegram MTProto falló (%s); se omite esta fuente.", motivo)
        return {**_fallo("error", estado.NO_COMPROBADO, motivo), "error": motivo}
    finally:
        _lock_down_session()
        _cerrojo_sesion.release()
