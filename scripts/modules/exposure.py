#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Monitorización de exposición y filtraciones (enfoque defensivo y legal).

Seis capas complementarias, todas sin acceder a sistemas ajenos:

  Capa 1 — Brechas de datos (XposedOrNot; HIBP, LeakCheck y Dehashed opcionales):
      Correos del dominio. Con la clave gratuita de dominio (XON_API_KEYS) se
      obtienen todos los afectados de una vez, sin gastar la cuota por correo.

  Capa 2 — Índice dark web (motores .onion vía Tor + IntelX opcional):
      Menciones del dominio en servicios indexados en Tor. Los motores son los de
      darkweb_sources.TOR_SEARCH_ENGINES; se les pregunta una sola vez.

  Capa 3 — Leaks en fuentes abiertas:
      URLScan histórico · GitHub code search · Pastebin Pro · IntelX.

  Capa 4 — Ransomware & ciberataques (APIs públicas):
      ransomware.live (últimas 100 víctimas sin clave), RansomLook (víctimas del
      último año) y Maltiverse (reputación).

  Capa 5 — Páginas .onion que nombran el dominio, vía Tor (solo con --tor).

  Capa 6 — Foros, leak sites, infostealers, pastes y Telegram (darkweb_sources).

Regla común: «0 resultados» solo se dice cuando se ha preguntado. Cada capa lleva
la clave «consulta» (ver estado.py) y `summary["cobertura"]` las reúne.
"""

import os
import re
import socket
import threading
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote

import requests

from . import estado
from .tor_utils import motivo_de_red
from .utils import get_logger, make_session, ocultar_secretos, run_named_parallel, run_parallel
from .vigilancia import _num

log = get_logger()

XON_BASE        = "https://api.xposedornot.com/v1"
HIBP_BASE       = "https://haveibeenpwned.com/api/v3"
LEAKCHECK_BASE  = "https://leakcheck.io/api/v2"
PASTEBIN_SCRAPE = "https://scrape.pastebin.com/api_scraping.php"
MALTIVERSE      = "https://api.maltiverse.com"

# Presupuesto GLOBAL (segundos) para TODA la FASE 4 (todas las capas en paralelo).
# Si se agota, las capas que no terminaron se marcan como {"status": "timeout"}
# y el escaneo continúa con lo que haya: ninguna capa lenta (Tor/.onion) cuelga
# la fase. Configurable con EXPOSURE_BUDGET_S. Debe ser mayor que DARKWEB_BUDGET_S
# (con margen: la capa 6 todavía reintenta Hudson Rock al terminar las demás fuentes).
EXPOSURE_BUDGET_S = _num("EXPOSURE_BUDGET_S", 360)

NIVELES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

# Vocabulario que convierte «este fichero nombra el dominio» en algo que mirar.
_RE_SECRETO = re.compile(
    r"(?i)(passw(?:or)?d|passwd|contrase[nñ]a|secret|api[_-]?key|access[_-]?key|client[_-]?secret|"
    r"private[_ -]?key|connection[_ -]?string|bearer\s+[a-z0-9]|\btoken\b|AKIA[0-9A-Z]{12})")
# Un secreto al que se le da valor: «password=x», «"api_key": "x"», «?token=x».
_RE_SECRETO_CON_VALOR = re.compile(
    r"(?i)(?:passw(?:or)?d|passwd|contrase[nñ]a|secret|api[_-]?key|access[_-]?key|private[_-]?key|(?<![a-z])(?:token|pwd))"
    r"[\w-]{0,20}[\"']?\s*[:=]\s*[\"']?(?P<valor>[^\s\"'&;,]{6,})")
# Dominios de una lista. No lo son la clave de una asignación («server.port=»,
# «spring.mail.host:») ni un nombre de fichero o de clase («index.js», «app.settings»).
_RE_UN_DOMINIO = re.compile(r"(?<![\w.-])(?:[a-z0-9-]+\.)+([a-z]{2,})\b(?![\w-]|\.\w|[\"']?\s*=|[\"']?\s*:(?!\d))", re.IGNORECASE)
_TLD_DE_LISTAS = {"ru", "cn", "jp", "br", "in", "pl", "nl", "us", "ca", "ch", "be", "se", "mx", "ar", "cl", "kr", "tr", "cz",
                  "au", "gr", "ro", "hu", "dk", "no", "fi", "at", "ie", "ua", "vn", "ir", "za", "tw", "nz", "tv", "cc", "biz",
                  "xyz", "top", "club", "shop", "store", "gov", "edu", "mobi", "asia"}


def _claves_xon() -> Dict[str, str]:
    """XON_API_KEYS="dominio:clave;dominio2:clave2" (gratuita, una por dominio verificado)."""
    pares = [p.split(":", 1) for p in re.split(r"[;,\s]+", os.getenv("XON_API_KEYS", "")) if ":" in p]
    return {d.strip().lower(): c.strip() for d, c in pares if d.strip() and c.strip()}


def _sin_clave(texto: str) -> str:
    """Contraseña enmascarada: basta con saber que la había, no hace falta copiarla."""
    return "********" if texto else ""


def _xon_dominio(dominio: str, clave: str) -> Dict:
    """XposedOrNot por dominio: ver `ExposureMonitor._xon_domain_breaches`."""
    from .personas import espera_429
    vacio = {"breaches": [], "count": 0, "emails": [], "por_correo": {}}
    try:
        for intento in range(2):
            r = requests.post(f"{XON_BASE}/domain-breaches/", timeout=30,
                              headers={"x-api-key": clave, "Content-Length": "0"})
            if r.status_code != 429 or intento:
                break
            time.sleep(espera_429(r, 5, 30))
        if r.status_code != 200:
            return {**vacio, "consulta": estado.consulta(estado.NO_COMPROBADO, f"HTTP {r.status_code}")}
        data = r.json()
        m = data.get("metrics")
        if data.get("status") != "success" or not isinstance(m, dict):
            return {**vacio, "consulta": estado.consulta(estado.NO_COMPROBADO, "respuesta inesperada")}
        por_correo: Dict[str, List[str]] = {}
        for d in m.get("Breaches_Details") or []:
            correo = str(d.get("email") or "").lower().strip()
            # Una clave puede cubrir varios dominios verificados: aquí, solo el nuestro.
            if correo.endswith("@" + dominio):
                por_correo.setdefault(correo, [])
                if d.get("breach") and d["breach"] not in por_correo[correo]:
                    por_correo[correo].append(d["breach"])
        nombres = sorted({b for v in por_correo.values() for b in v})
        return {"breaches": nombres, "count": len(nombres), "emails": sorted(por_correo),
                "por_correo": por_correo, "consulta": estado.consulta(estado.OK)}
    except Exception as e:  # noqa: BLE001
        log.debug("XON domain: %s", ocultar_secretos(e))
        return {**vacio, "consulta": estado.consulta(estado.NO_COMPROBADO, motivo_de_red(e))}


class DominiosPrimero:
    """Los dominios de TODO el lote, preguntados antes que ningún correo.

    Hudson Rock y XposedOrNot cuentan en la misma cuota las consultas por dominio (una,
    con el recuento entero) y las consultas por correo (decenas, una persona cada una). Con
    los correos del primer dominio por delante, el segundo se encontraba el límite agotado
    y se quedaba sin su dato principal. Aquí se guarda lo que contestó cada uno y qué falta,
    para reintentarlo antes de escribir su informe.
    """

    def __init__(self, dominios: List[str]):
        self.dominios = list(dict.fromkeys(str(d).lower().strip() for d in dominios))
        self._hechas: Dict[Tuple[str, str], Dict] = {}
        self._turno = threading.Lock()

    @staticmethod
    def _consultar(fuente: str, dominio: str) -> Dict:
        try:
            if fuente == "hudson_rock":
                from . import darkweb_sources
                return darkweb_sources.check_hudson_rock(dominio)
            return _xon_dominio(dominio, _claves_xon()[dominio])
        except Exception as e:  # noqa: BLE001
            return {"consulta": estado.consulta(estado.NO_COMPROBADO, motivo_de_red(e))}

    def anotar(self, fuente: str, dominio: str, respuesta: Dict) -> None:
        """Recuerda una respuesta buena, la consiguiera quien la consiguiera."""
        if isinstance(respuesta, dict) and respuesta and estado.comprobado(respuesta):
            self._hechas[(fuente, dominio.lower())] = respuesta

    def previas(self, dominio: str) -> Dict[str, Dict]:
        """{fuente: respuesta} de las que ya contestaron por ese dominio."""
        return {f: r for (f, d), r in list(self._hechas.items()) if d == dominio.lower()}

    def pendientes(self) -> List[Tuple[str, str]]:
        con_xon = _claves_xon()
        todas = [("hudson_rock", d) for d in self.dominios] + [("xposedornot", d) for d in self.dominios if d in con_xon]
        return [p for p in todas if p not in self._hechas]

    def preguntar(self, espera_s: float) -> List[Tuple[str, str]]:
        """Pregunta lo que falte, insistiendo durante `espera_s` segundos como mucho (más lo
        que tarde la última ronda). Devuelve lo que sigue pendiente."""
        with self._turno:
            fin, pausa = time.monotonic() + espera_s, 15.0
            while True:
                frenadas = set()
                for fuente, dominio in self.pendientes():
                    if fuente in frenadas:
                        continue
                    r = self._consultar(fuente, dominio)
                    self.anotar(fuente, dominio, r)
                    if "429" in str(estado.leer(r).get("motivo")):
                        frenadas.add(fuente)        # con los demás dominios contestaría lo mismo
                faltan = self.pendientes()
                if not faltan or time.monotonic() + pausa > fin:
                    return faltan
                time.sleep(pausa)
                pausa = min(pausa * 2, 60.0)


def _tor_available() -> bool:
    """Comprueba si hay un proxy Tor activo en 127.0.0.1:9050."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)
        result = sock.connect_ex(("127.0.0.1", 9050))
        sock.close()
        return result == 0
    except OSError:
        return False


class ExposureMonitor:
    def __init__(self, domain: str, emails: Optional[List[str]] = None,
                 run_tor: bool = False, threads: int = 10,
                 use_browser: bool = False, use_pivot: bool = False,
                 cache_dir: Optional[str] = None, previas: Optional[Dict[str, Dict]] = None):
        self.domain   = domain.lower().strip()
        # Lo que ya contestó la consulta por dominio al empezar el lote (DominiosPrimero).
        self.previas  = previas or {}
        # Los correos llegan auto-descubiertos desde Hunter (main.py).
        self.emails   = sorted({e.lower().strip() for e in (emails or []) if "@" in e})
        self.run_tor  = run_tor
        self.threads  = threads
        # Renderizado con Firefox/Playwright (opcional, --browser). Solo se usa
        # como respaldo cuando una página depende de JavaScript.
        self.use_browser = use_browser
        # Pivoting (opcional, --pivot): relanza la búsqueda con los IOCs hallados.
        self.use_pivot = use_pivot
        # Carpeta de salidas: recuerda qué se comprobó y cuándo (rotación, caché del
        # día, último dato bueno). Sin ella todo funciona, pero sin memoria.
        self.cache_dir = cache_dir
        self.session  = make_session()
        self.hibp_key       = os.getenv("HIBP_API_KEY", "")
        self.intelx_key     = os.getenv("INTELX_API_KEY", "")
        self.urlscan_key    = os.getenv("URLSCAN_API_KEY", "")
        self.github_token   = os.getenv("GITHUB_TOKEN", "")
        self.pastebin_key   = os.getenv("PASTEBIN_API_KEY", "")
        self.leakcheck_key  = os.getenv("LEAKCHECK_API_KEY", "")
        self.dehashed_key   = os.getenv("DEHASHED_API_KEY", "")
        self.dehashed_email = os.getenv("DEHASHED_EMAIL", "")   # ya no se usa (API v2)
        self.dehashed_balance = None
        self.dehashed_total   = 0
        self.dehashed_parcial = self.leakcheck_parcial = ""
        self._tor_up        = _tor_available()

    # ============================================================
    # CAPA 1 — Brechas de datos
    # ============================================================
    def _xon_domain_breaches(self) -> Dict:
        """XposedOrNot por dominio: todos los correos del dominio que salen en alguna
        brecha, en una consulta. Es gratis, pero exige verificar el dominio en su web
        y poner la clave en XON_API_KEYS.

        La dirección que se usaba antes (GET /domain-breaches/<dominio>) no existe:
        contestaba con un error y se leía como «0 brechas»."""
        vacio = {"breaches": [], "count": 0, "emails": [], "por_correo": {}}
        clave = _claves_xon().get(self.domain)
        if not clave:
            return {**vacio, "consulta": estado.consulta(
                estado.NO_CONFIGURADO, "falta la clave gratuita del dominio en XON_API_KEYS")}
        previa = getattr(self, "previas", {}).get("xposedornot")
        return previa if previa and estado.comprobado(previa) else _xon_dominio(self.domain, clave)

    def _leakcheck_domain(self) -> List[Dict]:
        """LeakCheck.io: busca credenciales filtradas por dominio (API v2).
        OJO: la búsqueda por dominio de la API v2 NO está en el plan gratuito;
        requiere un plan de pago activo (devuelve 403 'Active plan required' si
        la cuenta es gratuita). Con plan activo, devuelve emails/contraseñas/fuente."""
        if not self.leakcheck_key:
            return []
        results = []
        try:
            r = self.session.get(
                f"{LEAKCHECK_BASE}/query/{self.domain}",
                headers={"X-API-Key": self.leakcheck_key},
                params={"type": "domain"},
                timeout=20,
            )
            if r.status_code == 401:
                log.debug("LeakCheck: clave inválida o caducada")
                return [{"error": "auth", "message": "LeakCheck: clave inválida o caducada"}]
            if r.status_code == 403:
                # No es un límite de uso: la cuenta no tiene plan de pago activo,
                # que es lo que exige la búsqueda por dominio de la API v2.
                msg = "LeakCheck: la búsqueda por dominio (API v2) requiere un plan de pago"
                try:
                    api_err = (r.json() or {}).get("error", "")
                    if api_err:
                        msg = f"LeakCheck: '{api_err}' — la API v2 por dominio requiere plan de pago"
                except ValueError:
                    pass
                log.debug(msg)
                return [{"error": "plan_required", "message": msg}]
            if r.status_code == 429:
                log.debug("LeakCheck: límite de peticiones alcanzado")
                return [{"error": "rate_limit", "message": "LeakCheck: límite de peticiones alcanzado"}]
            if r.status_code != 200:
                return [{"error": "http", "message": f"LeakCheck: HTTP {r.status_code}"}]
            data = r.json()
            if not data.get("success"):
                return [{"error": "api", "message": f"LeakCheck: {str(data.get('error') or 'respuesta sin éxito')[:80]}"}]
            total, leidos = data.get("found"), len(data.get("result") or [])
            if isinstance(total, int) and total > leidos:
                self.leakcheck_parcial = f"LeakCheck tiene {total} registros y ha entregado {leidos}"
            for entry in data.get("result") or []:
                results.append({
                    "email":    entry.get("email", ""),
                    "username": entry.get("username", ""),
                    "password": _sin_clave(entry.get("password", "")),
                    "incluye_contrasena": bool(entry.get("password")),
                    # La v2 devuelve un objeto {"name", "breach_date"}; el informe espera una lista.
                    "source":   self._fuentes_leakcheck(entry),
                    "last_breach": entry.get("last_breach") or (
                        entry["source"].get("breach_date") or "" if isinstance(entry.get("source"), dict) else ""),
                })
        except Exception as e:  # noqa: BLE001
            log.debug("LeakCheck: %s", ocultar_secretos(e))
            return results + [{"error": "red", "message": f"LeakCheck: {motivo_de_red(e)}"}]
        return results

    @staticmethod
    def _fuentes_leakcheck(entry: Dict) -> List[str]:
        """Nombres de las brechas de un registro, venga como venga («source» en la
        v2 es un objeto; «sources» era una lista)."""
        src = entry.get("source") or entry.get("sources") or []
        if isinstance(src, dict):
            src = [src]
        elif isinstance(src, str):
            src = [src]
        return [str(x.get("name") or "") if isinstance(x, dict) else str(x) for x in src]

    def _dehashed_domain(self) -> List[Dict]:
        """Dehashed (API v2): la mayor BD de credenciales filtradas.
        Busca por dominio y devuelve email, usuario, contraseña (clara o hash), IP,
        nombre y base de datos de origen. Requiere DEHASHED_API_KEY (de pago, por
        créditos; cada búsqueda consume créditos). DEHASHED_EMAIL ya no es necesario
        en la v2, se conserva en .env solo por compatibilidad.

        Endpoint: POST https://api.dehashed.com/v2/search con cabecera
        `Dehashed-Api-Key`. En la v2 los campos de cada entrada pueden venir como
        listas (varios emails/contraseñas por registro), por eso se normalizan."""
        if not self.dehashed_key:
            return []

        def _flat(v) -> str:
            if isinstance(v, (list, tuple)):
                return ", ".join(str(x) for x in v if x)
            return str(v or "")

        results: List[Dict] = []
        self.dehashed_error = ""
        try:
            r = self.session.post(
                "https://api.dehashed.com/v2/search",
                headers={"Dehashed-Api-Key": self.dehashed_key,
                         "Accept": "application/json",
                         "Content-Type": "application/json"},
                json={"query": f"domain:{self.domain}", "page": 1,
                      "size": 100, "de_dupe": True},
                timeout=25,
            )
            if r.status_code in (401, 403):
                log.warning("Dehashed: clave inválida o sin créditos (HTTP %s)", r.status_code)
                self.dehashed_error = f"clave inválida o sin créditos (HTTP {r.status_code})"
                return []
            if r.status_code == 429:
                log.warning("Dehashed: límite de peticiones (429)")
                self.dehashed_error = "HTTP 429"
                return []
            if r.status_code != 200:
                log.debug("Dehashed: HTTP %s %s", r.status_code, ocultar_secretos(r.text[:120]))
                self.dehashed_error = f"HTTP {r.status_code}"
                return []
            data = r.json() or {}
            self.dehashed_balance = data.get("balance")
            self.dehashed_total   = data.get("total", 0)
            leidos = len(data.get("entries") or [])
            if isinstance(self.dehashed_total, int) and self.dehashed_total > leidos:
                self.dehashed_parcial = f"Dehashed tiene {self.dehashed_total} registros y se han leído los {leidos} primeros"
            for entry in data.get("entries", []) or []:
                results.append({
                    "email":    _flat(entry.get("email")),
                    "username": _flat(entry.get("username")),
                    "password": _sin_clave(_flat(entry.get("password"))),
                    "hashed_password": _sin_clave(_flat(entry.get("hashed_password"))),
                    "incluye_contrasena": bool(_flat(entry.get("password"))),
                    "name":     _flat(entry.get("name")),
                    "ip":       _flat(entry.get("ip_address")),
                    "database": _flat(entry.get("database_name")),
                    "source":   "dehashed",
                })
        except Exception as e:  # noqa: BLE001
            log.debug("Dehashed: %s", ocultar_secretos(e))
            self.dehashed_error = motivo_de_red(e)
        return results

    def _xon_correos(self, correos: List[str]) -> List[Dict]:
        """XposedOrNot para una lista de correos (25 consultas a la hora por IP).

        La consulta vive en `comprobar_correos.brechas_xon`: la misma caché del día, la
        misma cuota y la misma rotación que `--emails`. Un correo sin respuesta sale con
        `no_comprobado` y, si consta, la fecha en que se miró por última vez."""
        if not correos:
            return []
        from .comprobar_correos import brechas_xon
        original = {c.strip().lower(): c for c in correos}
        return [{**f, "email": original.get(f["email"], f["email"])}
                for f in brechas_xon(list(original), getattr(self, "cache_dir", None))]

    def _hibp_get(self, ruta: str) -> Tuple[Optional[object], str]:
        """GET a HIBP: (datos, "") si contesta ([] cuando dice 404, «no está») o (None, motivo)."""
        cab = {"hibp-api-key": self.hibp_key, "user-agent": "osint-unredacted"}
        try:
            for intento in range(2):
                r = requests.get(f"{HIBP_BASE}/{ruta}", headers=cab, timeout=15)
                if r.status_code != 429 or intento:
                    break
                espera = str(r.headers.get("retry-after") or "")
                time.sleep(min(int(espera) + 1 if espera.isdigit() else 6, 30))
            if r.status_code == 200:
                return r.json(), ""
            if r.status_code == 404:
                return [], ""
            return None, f"HTTP {r.status_code}"
        except Exception as e:  # noqa: BLE001
            return None, motivo_de_red(e)

    def _hibp_check_email(self, email: str) -> Dict:
        """Have I Been Pwned: filtraciones por email (requiere suscripción de pago)."""
        datos, motivo = self._hibp_get(f"breachedaccount/{quote(email)}?truncateResponse=true")
        if datos is None:
            return {"breaches": [], "error": motivo}
        return {"breaches": [b.get("Name") for b in datos if isinstance(b, dict) and b.get("Name")]}

    def _hibp_domain(self) -> Dict:
        """HIBP por dominio: {correo: [brechas]} de todo el dominio, si está verificado
        en la cuenta de HIBP (403 si no lo está o el plan no llega)."""
        datos, motivo = self._hibp_get(f"breacheddomain/{self.domain}")
        if datos is None:
            motivo = "el dominio no está verificado en HIBP o supera el plan" if motivo == "HTTP 403" else motivo
            return {"por_correo": {}, "consulta": estado.consulta(estado.NO_COMPROBADO, motivo)}
        por = {f"{alias}@{self.domain}".lower(): list(b) for alias, b in datos.items()} if isinstance(datos, dict) else {}
        return {"por_correo": por, "consulta": estado.consulta(estado.OK)}

    def layer_breaches(self) -> Dict:
        """Capa 1: brechas de datos (XposedOrNot + HIBP + LeakCheck + Dehashed)."""
        log.info("   [*] Capa 1: brechas de datos (XposedOrNot / HIBP / LeakCheck / Dehashed)...")
        # Por dominio primero: si contesta, los correos propios ya no gastan cuota.
        domain_breaches = self._xon_domain_breaches()
        hibp_dom = self._hibp_domain() if self.hibp_key else {
            "por_correo": {}, "consulta": estado.consulta(estado.NO_CONFIGURADO, "falta HIBP_API_KEY")}
        xon_ok, hibp_ok = estado.comprobado(domain_breaches), estado.comprobado(hibp_dom)

        # Los afectados que descubren las consultas por dominio se añaden a la lista.
        correos = sorted(set(self.emails) | set(domain_breaches["por_correo"]) | set(hibp_dom["por_correo"]))
        propios = [c for c in correos if c.endswith("@" + self.domain)]
        por_dominio = set(propios) if xon_ok else set()
        filas = {c: {"email": c, "breaches": list(domain_breaches["por_correo"].get(c, [])),
                     "found": c in domain_breaches["por_correo"]} for c in por_dominio}
        for f in self._xon_correos([c for c in correos if c not in por_dominio]):
            filas[f["email"]] = f

        hibp_errores = []
        if self.hibp_key:
            for email in correos:
                if hibp_ok and email in propios:
                    h = {"breaches": hibp_dom["por_correo"].get(email, [])}
                else:
                    h = self._hibp_check_email(email)
                    time.sleep(1.6)
                row = filas[email]
                if h.get("error"):
                    hibp_errores.append(h["error"])
                    continue
                # HIBP ha contestado: el correo está comprobado aunque XposedOrNot no lo hiciera.
                row.pop("no_comprobado", None)
                if h["breaches"]:
                    row["breaches"] = sorted(set(row.get("breaches", []) + h["breaches"]))
                    row["found"] = True
        per_email = [filas[c] for c in correos if c in filas]

        # LeakCheck: búsqueda por dominio (más rápida que por email)
        leakcheck_results = self._leakcheck_domain()
        leakcheck_error   = next((r for r in leakcheck_results if r.get("error")), None) or {}

        # Dehashed: la BD más completa de credenciales
        dehashed_results = self._dehashed_domain()
        dehashed_error = getattr(self, "dehashed_error", "")

        def _de_pago(clave: str, variable: str, error: str, parcial: str = "") -> Dict:
            if not clave:
                return estado.consulta(estado.NO_CONFIGURADO, f"falta {variable}")
            if error:
                return estado.consulta(estado.NO_COMPROBADO, error)
            return estado.consulta(estado.PARCIAL, parcial) if parcial else estado.consulta(estado.OK)

        hibp = hibp_dom["consulta"]
        if self.hibp_key and not hibp_ok:
            hibp = estado.por_cobertura(len(correos) - len(hibp_errores), len(correos),
                                        hibp_errores[0] if hibp_errores else "")
        out = {
            "results":             per_email,
            "hibp_used":           bool(self.hibp_key),
            "domain_breaches":     domain_breaches,
            "leakcheck":           leakcheck_results,
            "leakcheck_error":     leakcheck_error,
            "dehashed":            dehashed_results,
            "fuentes": {
                "xposedornot_dominio": domain_breaches["consulta"],
                "hibp":      hibp,
                "leakcheck": _de_pago(self.leakcheck_key, "LEAKCHECK_API_KEY", leakcheck_error.get("message", ""),
                                      getattr(self, "leakcheck_parcial", "")),
                "dehashed":  _de_pago(self.dehashed_key, "DEHASHED_API_KEY", dehashed_error,
                                      getattr(self, "dehashed_parcial", "")),
            },
        }
        self._contar_correos(out, self.domain)
        if out["unchecked_emails"]:
            log.warning("   [!] Brechas: %d de %d correos SIN comprobar",
                        out["unchecked_emails"], len(per_email))
        return out

    @staticmethod
    def _contar_correos(breaches: Dict, dominio: str) -> None:
        """Recuentos y estado de la capa 1 a partir de sus filas."""
        filas = breaches.get("results") or []
        sin = [f for f in filas if f.get("no_comprobado")]
        breaches["checked_emails"] = len(filas) - len(sin)
        breaches["unchecked_emails"] = len(sin)
        breaches["compromised_emails"] = len({str(f.get("email") or "").lower() for f in filas if f.get("found")}
                                             | _credenciales_de_pago(breaches, dominio)[0])
        motivo = ""
        if sin:
            motivo = f"{len(sin)} de {len(filas)} correos sin comprobar ({sin[0].get('error') or 'sin respuesta'})"
        cons = estado.por_cobertura(len(filas) - len(sin), len(filas), motivo or "no se conoce ningún correo del dominio")
        # Sin correos conocidos pero con la consulta por dominio hecha, sí está comprobado.
        if not filas and estado.comprobado(breaches.get("domain_breaches")):
            cons = estado.consulta(estado.OK)
        breaches["consulta"] = cons

    # ============================================================
    # CAPA 2 — Índice dark web vía Tor
    # ============================================================
    def layer_ahmia(self) -> Dict:
        """Capa 2: índice dark web (motores .onion vía Tor + IntelX).

        Es una vista de la búsqueda que comparten las capas 2, 5 y 6. Antes se
        preguntaba aparte a 4 motores, y si ninguno contestaba se anunciaba «sin
        resultados» como buena noticia, con los 4 en la lista de consultados."""
        log.info("   [*] Capa 2: dark web index (motores .onion / IntelX)...")
        from .darkweb_sources import TOR_ENGINES_BUDGET_S, buscar_en_motores, intelx_del_dominio
        enlaces: List[Dict] = []
        usados: List[str] = []
        fallos: List[str] = []
        cons = estado.consulta(estado.NO_COMPROBADO, "Tor no está activo")

        if self._tor_up:
            b = buscar_en_motores(self.domain, TOR_ENGINES_BUDGET_S)
            cons = b["consulta"]
            usados = [m["motor"] for m in b["motores"] if m["estado"] in ("ok", "parcial")]
            fallos = [m["motor"] for m in b["motores"] if m["estado"] not in ("ok", "parcial")]
            enlaces += [{"title": h.get("texto", "")[:100] or h.get("enlace", ""),
                         "onion": h.get("enlace", "").replace("http://", ""),
                         "description": h.get("texto", "")[:200],
                         "source": f"tor:{h.get('motor', '').lower()}"} for h in b["hits"]]
        ix = intelx_del_dominio(self.domain, self.intelx_key, self.cache_dir) if self.intelx_key else None
        if ix and ix["consulta"]["estado"] in (estado.OK, estado.PARCIAL):
            usados.append("IntelX")
            enlaces += [{"title": x["nombre"][:120], "onion": "", "description": x.get("id", ""),
                         "source": "intelx:dark-web"} for x in ix["registros"] if x["medio"] == "dark web"]

        unicos = list({(x["onion"] or x["title"]): x for x in reversed(enlaces) if x["onion"] or x["title"]}
                      .values())[::-1]
        if not self._tor_up and not usados:
            status = "requires_tor_or_intelx"
        elif usados:
            status = "success"
        else:
            status = "error"
        mensaje = ""
        if status == "requires_tor_or_intelx":
            mensaje = ("Tor no detectado en 127.0.0.1:9050. "
                       "Activa Tor (`sudo systemctl start tor`) y usa --tor para búsqueda completa. "
                       "Alternativa: INTELX_API_KEY.")
        elif fallos:
            mensaje = f"Sin respuesta útil de {len(fallos)} motor(es): {', '.join(fallos)}."
        return {
            "status":  status,
            "method":  (f"tor ({', '.join(usados)})" if self._tor_up else "intelx") if usados else
                       ("none" if not self._tor_up else "ningún motor ha contestado: no equivale a «sin menciones»"),
            "total":   len(unicos),
            "links":   unicos,
            "message": mensaje,
            "tor_active": self._tor_up,
            "motores_sin_respuesta": fallos,
            "consulta": cons,
        }

    # ============================================================
    # CAPA 3 — Leaks en fuentes abiertas
    # ============================================================
    def _urlscan_domain_history(self) -> Tuple[List[Dict], Dict]:
        """URLScan.io: historial de análisis públicos del dominio."""
        if not self.urlscan_key:
            return [], estado.consulta(estado.NO_CONFIGURADO, "falta URLSCAN_API_KEY")
        try:
            r = self.session.get(
                f"https://urlscan.io/api/v1/search/?q=domain%3A{self.domain}&size=25",
                headers={"API-Key": self.urlscan_key}, timeout=20,
            )
            if r.status_code != 200:
                return [], estado.consulta(estado.NO_COMPROBADO, f"HTTP {r.status_code}")
            data = r.json()
            items = [{"id": res.get("task", {}).get("uuid", ""),
                      "date": res.get("task", {}).get("time", "")[:10],
                      "url":  res.get("task", {}).get("url", ""),
                      "ip":   res.get("page", {}).get("ip", ""),
                      "country": res.get("page", {}).get("country", ""),
                      "source": "urlscan"}
                     for res in data.get("results", [])]
            if data.get("has_more"):
                return items, estado.consulta(estado.PARCIAL, "solo los 25 análisis más recientes")
            return items, estado.consulta(estado.OK)
        except Exception as e:  # noqa: BLE001
            log.debug("URLScan: %s", ocultar_secretos(e))
            return [], estado.consulta(estado.NO_COMPROBADO, motivo_de_red(e))

    def _github_code_search(self) -> Tuple[List[Dict], int, Dict]:
        """GitHub: ficheros públicos AJENOS que nombran el dominio.

        Se busca la frase exacta (sin comillas GitHub parte «acme.com» en palabras) y
        se dejan fuera los repositorios propios. Cada resultado se clasifica:
          · `credenciales`  junto al dominio hay algo que parece una clave
          · `listado`       el fichero es una lista de dominios (rankings, bloqueos)
        Solo lo primero cuenta para el nivel: antes bastaban 6 menciones de
        cualquier tipo, y las listas de dominios más visitados las dan siempre."""
        if not self.github_token:
            return [], 0, estado.consulta(estado.NO_CONFIGURADO, "falta GITHUB_TOKEN")
        from .codigo_org import _TLD_REALES
        from .darkweb_sources import _buscar_variante
        from .ioc_extractor import _es_marcador
        org = os.getenv("GITHUB_ORG", "").strip().lower()
        try:
            r = self.session.get(
                "https://api.github.com/search/code",
                headers={"Authorization": f"Bearer {self.github_token}",
                         "Accept": "application/vnd.github.text-match+json",
                         "X-GitHub-Api-Version": "2022-11-28"},
                params={"q": f'"{self.domain}"' + (f" -org:{org}" if org else ""), "per_page": 100}, timeout=30,
            )
            if r.status_code != 200:
                return [], 0, estado.consulta(estado.NO_COMPROBADO, f"HTTP {r.status_code}")
            data  = r.json()
            items, descartados = [], 0
            for it in data.get("items", []):
                repo = (it.get("repository") or {}).get("full_name", "")
                trozos = [str(m.get("fragment") or "") for m in it.get("text_matches") or []]
                casan = [t for t in trozos if _buscar_variante(t, self.domain) >= 0]
                if (org and repo.lower().startswith(org + "/")) or (trozos and not casan):
                    descartados += 1            # nuestro propio código, u otro dominio que contiene el nuestro
                    continue
                dominios = {m.group(0).lower() for t in casan for m in _RE_UN_DOMINIO.finditer(t)
                            if m.group(1).lower() in _TLD_REALES | _TLD_DE_LISTAS
                            and not m.group(0).lower().endswith(self.domain)}
                con_valor = any(not _es_marcador(m.group("valor")) for t in casan for m in _RE_SECRETO_CON_VALOR.finditer(t))
                listado = len(dominios) >= 6 and not con_valor
                items.append({"repo": repo, "file": it.get("path", ""), "url": it.get("html_url", ""),
                              "source": "github", "listado": listado,
                              "credenciales": not listado and any(_RE_SECRETO.search(t) for t in casan)})
            items.sort(key=lambda x: (not x["credenciales"], x["listado"]))
            total = max(len(items), data.get("total_count", 0) - descartados)
            if data.get("incomplete_results") or data.get("total_count", 0) > 100:
                cons = estado.consulta(estado.PARCIAL, "GitHub no devolvió todos los resultados",
                                       len(data.get("items", [])), data.get("total_count", 0))
            else:
                cons = estado.consulta(estado.OK)
            return items, total, cons
        except Exception as e:  # noqa: BLE001
            log.debug("GitHub: %s", ocultar_secretos(e))
            return [], 0, estado.consulta(estado.NO_COMPROBADO, motivo_de_red(e))

    def _pastebin_pro_search(self) -> Tuple[List[Dict], str, Dict]:
        """Pastebin Pro scraping API: los 250 pastes públicos más recientes.

        Sin cuenta Pro no hay forma de buscar. La alternativa «vía Tor» que había
        aquí se quitó: Pastebin bloquea los nodos de salida (falló en todos los
        escaneos) y miraba 30 pastes de los miles que se publican cada día."""
        if not self.pastebin_key:
            return [], "sin PASTEBIN_API_KEY (cuenta Pro) no se busca en Pastebin.", estado.consulta(
                estado.NO_CONFIGURADO, "falta PASTEBIN_API_KEY")
        from .darkweb_sources import _buscar_variante
        try:
            r = self.session.get(
                PASTEBIN_SCRAPE,
                params={"limit": 250, "api_user_key": self.pastebin_key},
                timeout=20,
            )
            if r.status_code != 200:
                motivo = "IP sin acceso: verifica que la cuenta es Pro" if r.status_code == 403 else f"HTTP {r.status_code}"
                return [], motivo, estado.consulta(estado.NO_COMPROBADO, motivo)
            try:
                pastes_raw = [p for p in r.json() if isinstance(p, dict) and p.get("key")]
            except ValueError:
                # Pastebin contesta 200 con un texto cuando la IP no está autorizada.
                return [], "la IP no está autorizada en la cuenta Pro", estado.consulta(
                    estado.NO_COMPROBADO, "la IP no está autorizada en la cuenta Pro")

            def _leer(paste):
                r2 = requests.get(f"https://pastebin.com/raw/{paste['key']}", timeout=8)
                return r2.text if r2.status_code == 200 else None

            hits, leidos = [], 0
            for paste, texto in run_parallel(_leer, pastes_raw, max_workers=6, label="pastebin", timeout=90):
                if not isinstance(texto, str):
                    continue
                leidos += 1
                if _buscar_variante(texto, self.domain) >= 0:
                    hits.append({"id": paste["key"], "date": paste.get("date", ""),
                                 "url": f"https://pastebin.com/{paste['key']}",
                                 "title": paste.get("title", paste["key"])[:80],
                                 "tags": "pastebin | contiene dominio"})
            return hits, "", estado.por_cobertura(leidos, len(pastes_raw), "pastes que no se pudieron leer")
        except Exception as e:  # noqa: BLE001
            motivo = motivo_de_red(e)
            log.debug("Pastebin Pro: %s", motivo)
            return [], f"Error: {motivo}", estado.consulta(estado.NO_COMPROBADO, motivo)

    def layer_pastes(self) -> Dict:
        """Capa 3: leaks en fuentes abiertas (URLScan + GitHub + Pastebin + IntelX)."""
        log.info("   [*] Capa 3: leaks en fuentes abiertas (URLScan / GitHub / Pastebin / IntelX)...")

        from .darkweb_sources import intelx_del_dominio
        urlscan_items, c_urlscan             = self._urlscan_domain_history()
        github_items, github_total, c_github = self._github_code_search()
        pastebin_hits, pb_nota, c_pastebin   = self._pastebin_pro_search()
        ix = intelx_del_dominio(self.domain, self.intelx_key, getattr(self, "cache_dir", None))
        intelx_items = [{"id": x.get("id", ""), "date": x["fecha"], "url": x.get("id", ""),
                         "tags": f"intelx | {x['medio']} | {x['nombre'][:60]}"}
                        for x in ix["registros"] if x["medio"] in ("paste", "volcado", "foro")]
        github_claves = sum(1 for i in github_items if i.get("credenciales"))

        pastes: List[Dict] = []
        for item in urlscan_items[:20]:
            pastes.append({"id": item["id"], "date": item["date"],
                           "url": f"https://urlscan.io/result/{item['id']}/",
                           "tags": f"urlscan | IP:{item.get('ip','')} | {item.get('country','')}"})
        for item in github_items[:15]:
            pastes.append({"id": item["url"], "date": "",
                           "url": item["url"],
                           "tags": f"github | repo:{item['repo']} | {item['file']}"
                                   + (" | posible credencial" if item.get("credenciales") else "")})
        for item in pastebin_hits[:20]:
            pastes.append({"id": item.get("id", ""), "date": item.get("date", ""),
                           "url": item.get("url", ""), "tags": item.get("tags", "pastebin")})
        for item in intelx_items[:10]:
            pastes.append({"id": item.get("id", ""), "date": item.get("date", ""),
                           "url": item.get("url", ""), "tags": item.get("tags", "intelx")})

        fuentes_activas = []
        if urlscan_items:
            fuentes_activas.append(f"urlscan ({len(urlscan_items)} análisis históricos)")
        if github_items:
            fuentes_activas.append(f"github ({github_total} menciones en repos públicos"
                                   + (f", {github_claves} con posible credencial)" if github_claves else ")"))
        if pastebin_hits:
            fuentes_activas.append(f"pastebin ({len(pastebin_hits)} pastes con mención)")
        if intelx_items:
            fuentes_activas.append(f"intelx ({len(intelx_items)} registros)")

        notas = []
        if pb_nota:
            notas.append(f"Pastebin: {pb_nota}")
        fuentes = {"urlscan": c_urlscan, "github": c_github, "pastebin": c_pastebin, "intelx": ix["consulta"]}
        nombres = {"urlscan": "URLScan", "github": "GitHub", "intelx": "IntelX"}
        for f, nombre in nombres.items():
            if fuentes[f]["estado"] in (estado.NO_COMPROBADO, estado.PARCIAL):
                notas.append(f"{nombre}: {estado.texto({'consulta': fuentes[f]})}.")
        pedidas = {f: c for f, c in fuentes.items() if c["estado"] != estado.NO_CONFIGURADO}
        bien = [f for f, c in pedidas.items() if c["estado"] == estado.OK]
        cons = (estado.por_cobertura(len(bien), len(pedidas), "no del todo: " + ", ".join(set(pedidas) - set(bien)))
                if pedidas else estado.consulta(estado.NO_CONFIGURADO, "ninguna fuente tiene clave"))
        if not bien and any(c["estado"] == estado.PARCIAL for c in pedidas.values()):
            cons["estado"] = estado.PARCIAL

        return {
            "status":         "success" if pastes else "no_results",
            "total":          len(pastes),
            "pastes":         pastes,
            "urlscan_count":  len(urlscan_items),
            "github_total":   github_total,
            "github_sample":  github_items[:5],
            "github_credenciales": github_claves,
            "pastebin_count": len(pastebin_hits),
            "intelx_count":   len(intelx_items),
            "fuentes":        fuentes_activas,
            "notas":          notas,
            "consultas":      fuentes,
            "consulta":       cons,
        }

    # ============================================================
    # CAPA 4 — Ransomware & Ciberataques (APIs públicas gratuitas)
    # ============================================================
    def _casar_victima(self, web: str, titulo: str, descripcion: str) -> str:
        """Cómo nombra una entrada a la empresa: «dominio», «mencion» (su descripción
        cita el dominio), «marca» (se llama parecido: puede ser otra) o ""."""
        from .darkweb_sources import casar_victima
        return casar_victima(web, titulo, descripcion, self.domain)

    def _ransomware_live_search(self) -> Dict:
        """ransomware.live: víctimas e incidentes que nombran a la empresa.

        Sin clave solo queda la versión 1: las 100 últimas entradas (unos 3 días de
        víctimas), y se dice cuáles. Con RANSOMWARE_LIVE_API_KEY (gratuita) se busca
        en todo el histórico; eso envía el dominio a su servicio, por eso es opcional."""
        from .darkweb_sources import RANSOMWARE_LIVE, RANSOMWARE_LIVE_PRO, json_publico
        res = {"victims": [], "cyberattacks": [], "a_revisar": [], "error": None, "cobertura": []}
        fallos = []

        def _victima(web, titulo, desc, grupo, fecha, fuente, ist=None, url=""):
            tipo = self._casar_victima(web, titulo, desc)
            if tipo:
                (res["a_revisar"] if tipo == "marca" else res["victims"]).append({
                    "grupo": grupo, "victima": titulo, "sitio": web, "publicado": str(fecha or "")[:10],
                    "descripcion": str(desc or "")[:300], "infostealer": ist or {},
                    "coincidencia": tipo, "url": url, "fuente": fuente})

        clave = os.getenv("RANSOMWARE_LIVE_API_KEY", "").strip()
        previstas = 2
        if clave:
            previstas = 3
            datos, motivo = json_publico(f"{RANSOMWARE_LIVE_PRO}/victims/search", {"X-API-KEY": clave},
                                         {"q": self.domain})
            lista = datos.get("victims") if isinstance(datos, dict) else datos
            if isinstance(lista, list):
                res["cobertura"].append("todo el histórico de ransomware.live")
                for v in lista:
                    _victima(v.get("website") or "", v.get("victim") or "", v.get("description") or "",
                             v.get("group", ""), v.get("discovered") or v.get("attackdate"),
                             "ransomware.live", v.get("infostealer"))
            else:
                fallos.append(f"búsqueda con clave: {motivo or 'formato inesperado'}")

        datos, motivo = json_publico(f"{RANSOMWARE_LIVE}/recentvictims")
        if isinstance(datos, list):
            fechas = sorted(str(v.get("discovered") or "")[:10] for v in datos if v.get("discovered"))
            res["cobertura"].append(f"{len(datos)} últimas víctimas de ransomware.live"
                                    + (f" (desde el {fechas[0]})" if fechas else ""))
            vistas = {(v["grupo"], v["victima"]) for v in res["victims"] + res["a_revisar"]}
            for v in datos:
                if (v.get("group_name", ""), v.get("post_title", "")) not in vistas:
                    _victima(v.get("website") or "", v.get("post_title") or "", v.get("description") or "",
                             v.get("group_name", ""), v.get("published"),
                             "ransomware.live/recentvictims", v.get("infostealer"))
        else:
            fallos.append(f"víctimas: {motivo or 'formato inesperado'}")

        datos, motivo = json_publico(f"{RANSOMWARE_LIVE}/recentcyberattacks")
        if isinstance(datos, list):
            res["cobertura"].append(f"{len(datos)} últimos ciberataques en prensa")
            for a in datos:
                titulo = f"{a.get('victim') or ''} · {a.get('title') or ''}"
                tipo = self._casar_victima(a.get("domain") or "", titulo, a.get("summary") or "")
                if tipo:
                    (res["a_revisar"] if tipo == "marca" else res["cyberattacks"]).append({
                        "titulo": a.get("title", ""), "dominio": a.get("domain", ""),
                        "victima": a.get("victim", ""), "pais": a.get("country", ""),
                        "fecha": a.get("date", ""), "resumen": (a.get("summary") or "")[:300],
                        "url": a.get("url", ""), "coincidencia": tipo,
                        "fuente": "ransomware.live/recentcyberattacks"})
        else:
            fallos.append(f"ciberataques: {motivo or 'formato inesperado'}")

        res["error"] = "; ".join(fallos) or None
        res["consulta"] = estado.por_cobertura(previstas - len(fallos), previstas, "; ".join(fallos))
        return res

    def _ransomlook_search(self) -> Dict:
        """RansomLook: víctimas del último año (ver darkweb_sources.buscar_ransomlook).

        Leía los campos «victim» y «title», que esa API no tiene (es «post_title»):
        no podía encontrar nada."""
        from .darkweb_sources import buscar_ransomlook
        return buscar_ransomlook(self.domain)

    def _maltiverse_check(self) -> Dict:
        """Maltiverse: reputación del dominio en bases de threat intelligence.
        API pública y gratuita (sin clave para consultas básicas)."""
        try:
            r = self.session.get(f"{MALTIVERSE}/hostname/{self.domain}", timeout=15)
            if r.status_code != 200:
                return {"status": "error", "code": r.status_code,
                        "consulta": estado.consulta(estado.NO_COMPROBADO, f"HTTP {r.status_code}")}
            d = r.json()
            return {
                "status":       "success",
                "clasificacion": d.get("classification", "neutral"),
                "blacklist":    d.get("blacklist", []),
                "threat_types": d.get("threat_types", []),
                "creation_time": d.get("creation_time", ""),
                "last_seen":    d.get("last_seen", ""),
                "tags":         d.get("tag", []),
                "consulta":     estado.consulta(estado.OK),
            }
        except Exception as e:  # noqa: BLE001
            log.debug("Maltiverse: %s", ocultar_secretos(e))
            return {"status": "error", "message": motivo_de_red(e),
                    "consulta": estado.consulta(estado.NO_COMPROBADO, motivo_de_red(e))}

    def layer_ransomware(self) -> Dict:
        """Capa 4: monitorización de ransomware y ciberataques.
        Comprueba si el dominio o empresa aparece en leak sites de grupos activos."""
        log.info("   [*] Capa 4: ransomware & ciberataques (ransomware.live / RansomLook / Maltiverse)...")

        rw_live   = self._ransomware_live_search()
        rlook     = self._ransomlook_search()
        ransomlook_hits = rlook["hits"]
        maltiverse = self._maltiverse_check()

        total_victims    = len(rw_live.get("victims", []))
        total_attacks    = len(rw_live.get("cyberattacks", []))
        total_ransomlook = len(ransomlook_hits)

        # Equipos infectados, solo si la víctima ES la empresa: los de otra que nos cita en su
        # descripción son suyos. Con varias publicaciones, la cifra mayor de cada cosa.
        infostealer_data = {}
        propias = [v["infostealer"] for v in rw_live["victims"]
                   if v.get("coincidencia") == "dominio" and isinstance(v.get("infostealer"), dict) and v["infostealer"]]
        if propias:
            infostealer_data = {nuestro: max(i[suyo] if isinstance(i.get(suyo), int) else 0 for i in propias) for nuestro, suyo in (
                ("empleados_comprometidos", "employees"), ("usuarios_comprometidos", "users"),
                ("terceros_afectados", "thirdparties"))}

        # CRÍTICO solo si un grupo publica el DOMINIO como víctima. Que lo cite la
        # descripción de otra víctima, o un catálogo sin fecha, es alto; y la marca
        # suelta no cuenta (va a `a_revisar`: puede ser otra empresa que se llame igual).
        directas = [v for v in rw_live["victims"] + ransomlook_hits
                    if v.get("coincidencia") == "dominio" and "catálogo" not in str(v.get("grupo"))]
        # En Maltiverse manda la clasificación: `blacklist` guarda también etiquetas
        # «benign» y entradas de hace años.
        clasificacion = str(maltiverse.get("clasificacion") or "").lower()
        nivel_riesgo = "LOW"
        if directas:
            nivel_riesgo = "CRITICAL"
        elif total_victims or total_attacks or total_ransomlook or clasificacion == "malicious":
            nivel_riesgo = "HIGH"
        elif clasificacion == "suspicious":
            nivel_riesgo = "MEDIUM"

        fuentes = {"ransomware_live": rw_live["consulta"], "ransomlook": rlook["consulta"],
                   "maltiverse": estado.leer(maltiverse)}
        bien = sum(1 for c in fuentes.values() if c["estado"] == estado.OK)
        cons = estado.por_cobertura(bien, len(fuentes), "; ".join(
            f"{f}: {estado.texto({'consulta': c})}" for f, c in fuentes.items() if c["estado"] != estado.OK))
        cobertura = list(rw_live["cobertura"])
        if rlook["revisadas"]:
            cobertura.append(f"{rlook['revisadas']} publicaciones y filtraciones de RansomLook"
                             + (f" (desde el {rlook['desde']})" if rlook["desde"] else ""))

        return {
            "status":              "success" if bien else "error",
            "nivel_riesgo":        nivel_riesgo,
            "victims":             rw_live.get("victims", []),
            "cyberattacks":        rw_live.get("cyberattacks", []),
            "ransomlook":          ransomlook_hits,
            "maltiverse":          maltiverse,
            "infostealer":         infostealer_data,
            "total_incidents":     total_victims + total_attacks + total_ransomlook,
            "a_revisar":           rw_live["a_revisar"] + rlook["a_revisar"],
            "consultas":           fuentes,
            "consulta":            cons,
            "nota": ("Se ha mirado: " + "; ".join(cobertura) + "." if cobertura
                     else "Ninguna fuente de víctimas ha contestado: no equivale a «sin incidentes»."),
        }

    # ============================================================
    # CAPA 5 — Tor profundo (DarkWebMonitor)
    # ============================================================
    def layer_tor(self) -> Dict:
        """Capa 5: crawling .onion profundo vía Tor (DarkWebMonitor)."""
        log.info("   [*] Capa 5: dark web crawling profundo vía Tor...")
        try:
            from .darkweb_monitor import DarkWebMonitor
            return DarkWebMonitor(self.domain).run_all()
        except Exception as e:  # noqa: BLE001
            return {"status": "error", "message": motivo_de_red(e, 120)}

    # ============================================================
    # CAPA 6 — Foros dark web + leak sites directos + infostealers
    # ============================================================
    def layer_darkweb_sources(self) -> Dict:
        """
        Capa 6: búsqueda activa en fuentes dark web conocidas.

        Leak sites de ransomware, foros, motores .onion, infostealers (Hudson Rock),
        pastes, Telegram e IntelX. Ver darkweb_sources.run_full_darkweb_scan.
        """
        log.info("   [*] Capa 6: foros dark web + leak sites directos + infostealers...")
        from .darkweb_sources import run_full_darkweb_scan
        result = run_full_darkweb_scan(
            domain        = self.domain,
            intelx_key    = self.intelx_key,
            use_tor       = self._tor_up,
            scan_leaksites= self._tor_up,  # solo si Tor activo
            use_browser   = self.use_browser,
            cache_dir     = self.cache_dir,
            hudson        = self.previas.get("hudson_rock"),
        )
        poner_infostealer(result, self.previas.get("hudson_rock"), self.domain, self.cache_dir)
        return result

    # ============================================================
    # Orquestación
    # ============================================================
    def run_all(self) -> Dict:
        # Todas las capas son independientes — se lanzan en paralelo
        layer_results = run_named_parallel({
            "breaches":     self.layer_breaches,
            "ahmia":        self.layer_ahmia,
            "pastes":       self.layer_pastes,
            "ransomware":   self.layer_ransomware,
            "tor":          (self.layer_tor if self.run_tor
                             else lambda: {"status": "skipped", "consulta": estado.consulta(
                                 estado.OMITIDO, "solo con --tor")}),
            "dark_sources": self.layer_darkweb_sources,
        }, max_workers=6, timeout=EXPOSURE_BUDGET_S)

        breaches     = layer_results.get("breaches",     {})
        ahmia        = layer_results.get("ahmia",        {})
        pastes       = layer_results.get("pastes",       {})
        ransomware   = layer_results.get("ransomware",   {})
        tor          = layer_results.get("tor",          {"status": "skipped"})
        dark_sources = layer_results.get("dark_sources", {})

        # La capa 5 parte de la misma búsqueda que la 2: sin quitar repetidos, cada
        # resultado salía dos veces en el informe.
        onion_links = [{"title": x["title"],
                        "link": f"http://{x['onion']}" if x.get("onion") else x.get("description", ""),
                        "description": x.get("description", ""),
                        "source": x.get("source", "tor")}
                       for x in ahmia.get("links", [])]
        analyzed_threats = []
        if isinstance(tor, dict):
            analyzed_threats = tor.get("analyzed_threats", [])
            vistos = {x["link"].rstrip("/") for x in onion_links}
            for tr in tor.get("raw_results", []):
                if tr.get("link") and tr["link"].rstrip("/") not in vistos:
                    vistos.add(tr["link"].rstrip("/"))
                    onion_links.append(tr)

        rw_nivel  = ransomware.get("nivel_riesgo", "LOW")
        ds_nivel  = dark_sources.get("nivel_riesgo", "LOW")
        infostealer  = dark_sources.get("infostealer") or {}
        hr_empleados = infostealer.get("employees", 0)
        hr_usuarios  = infostealer.get("users", 0)

        summary = {
            "emails_comprometidos":    breaches.get("compromised_emails", 0),
            "menciones_onion":         ahmia.get("total", 0),
            "urlscan_historico":       pastes.get("urlscan_count", 0),
            "github_menciones":        pastes.get("github_total", 0),
            "github_credenciales":     pastes.get("github_credenciales", 0),
            "pastebin_hits":           pastes.get("pastebin_count", 0),
            "intelx_pastes":           pastes.get("intelx_count", 0),
            "ransomware_incidents":    ransomware.get("total_incidents", 0),
            "ransomware_nivel":        rw_nivel,
            "maltiverse_clasificacion": ransomware.get("maltiverse", {}).get("clasificacion", ""),
            # Capa 6 — fuentes dark web
            "leaksite_hits":           len(dark_sources.get("leaksites_hits", [])),
            "ransomlook_hits":         len(dark_sources.get("ransomlook_hits", [])),
            "forum_hits":              len(dark_sources.get("forum_hits", [])),
            "tor_search_hits":         len(dark_sources.get("tor_search_hits", [])),
            "paste_hits":              len(dark_sources.get("paste_hits", [])),
            "telegram_hits":           len(dark_sources.get("telegram_hits", [])),
            "infostealer_empleados":   hr_empleados,
            "infostealer_usuarios":    hr_usuarios,
            "infostealer_comprobado":  estado.comprobado(infostealer),
            "infostealer_ultimo_dato": infostealer.get("ultimo_dato") or {},
            "pulsedive_riesgo":        dark_sources.get("pulsedive", {}).get("risk", ""),
            "dark_sources_nivel":      ds_nivel,
        }

        # Menciones de la marca suelta: hay que mirarlas a mano, no suben el nivel.
        vistas, a_revisar = set(), []
        for x in (ransomware.get("a_revisar") or []) + (dark_sources.get("a_revisar") or []):
            clave = (x.get("grupo", x.get("fuente", "")), str(x.get("victima") or x.get("url") or x.get("onion")).lower())
            if clave not in vistas:
                vistas.add(clave)
                a_revisar.append(x)
        summary["menciones_a_revisar"] = len(a_revisar)

        result = {
            "status":       "success",
            "keyword":      self.domain,
            "breaches":     breaches,
            "ahmia":        ahmia,
            "pastes":       pastes,
            "ransomware":   ransomware,
            "dark_sources": dark_sources,   # Capa 6
            "tor":          tor,
            "a_revisar":    a_revisar,
            "summary":      summary,
            # compatibilidad con contrato anterior
            "total_links_found": len(onion_links),
            "raw_results":       onion_links,
            "analyzed_threats":  analyzed_threats,
            "timestamp":         time.strftime("%Y-%m-%d %H:%M:%S"),
        }

        valorar(result)

        # ── IOCs: extraer indicadores accionables de todo el corpus recolectado ──
        try:
            from .ioc_extractor import extract_iocs_from_results
            ioc_result = extract_iocs_from_results(result, target_domain=self.domain)
            result["iocs"] = ioc_result
            summary["iocs_total"] = ioc_result.get("total", 0)
        except Exception as e:  # noqa: BLE001
            log.debug("IOC extractor: %s", ocultar_secretos(e))
            result["iocs"] = {"iocs": {}, "counts": {}, "total": 0}

        # ── Pivoting: relanzar la búsqueda con los IOCs descubiertos (opt-in) ──
        if self.use_pivot:
            try:
                from .pivot import run_pivot
                result["pivoting"] = run_pivot(
                    self.domain, result, breaches=breaches,
                    use_tor=self._tor_up,
                )
                summary["pivot_hits"] = result["pivoting"].get("total", 0)
            except Exception as e:  # noqa: BLE001
                log.debug("pivoting: %s", ocultar_secretos(e))
                result["pivoting"] = {"status": "error", "hits": [], "total": 0}
        else:
            result["pivoting"] = {"status": "desactivado", "hits": [], "total": 0}

        return result


# ============================================================
# Nivel global y segunda pasada de correos
# ============================================================
_CAPAS = {"breaches": "Brechas de datos", "ahmia": "Índice dark web", "pastes": "Fuentes abiertas",
          "ransomware": "Ransomware", "dark_sources": "Fuentes dark web", "tor": "Páginas .onion"}


def _credenciales_de_pago(breaches: Optional[Dict], dominio: str) -> Tuple[set, bool]:
    """(correos del dominio, ¿algún registro con contraseña?) de LeakCheck y Dehashed, que se
    consultan por dominio."""
    correos, con_clave = set(), False
    for fuente in ("leakcheck", "dehashed"):
        for r in (breaches or {}).get(fuente) or []:
            if isinstance(r, dict) and not r.get("error"):
                correos |= {c.strip().lower() for c in str(r.get("email") or "").split(",")
                            if re.search(r"[@.]" + re.escape(dominio) + r"\s*$", c, re.I) and "@" in c}
                con_clave = con_clave or bool(r.get("incluye_contrasena"))
    return correos, con_clave


def _nivel_de_fuentes(ds: Dict) -> str:
    """Nivel de la capa 6: la misma regla que `run_full_darkweb_scan`, para volver a
    calcularlo cuando el dato de Hudson Rock llega después."""
    from .darkweb_sources import pulsedive_con_riesgo
    from .pastes import con_credenciales

    def _n(clave: str) -> int:
        return len(ds.get(clave) or [])
    info = ds.get("infostealer") or {}
    previo = info.get("ultimo_dato") or {}
    victima = any(h.get("coincidencia") == "dominio" and "catálogo" not in str(h.get("grupo"))
                  for h in ds.get("ransomlook_hits") or [])
    if _n("leaksites_hits") or victima or (info.get("employees") or previo.get("employees") or 0) > 0:
        return "CRITICAL"
    if _n("ransomlook_hits") or _n("forum_hits") or _n("tor_search_hits") or (info.get("users") or previo.get("users") or 0) > 0:
        return "HIGH"
    if (con_credenciales(ds.get("paste_hits")) or _n("intelx_hits") or pulsedive_con_riesgo(ds.get("pulsedive"))
            or any("." in str(h.get("variante") or "") for h in ds.get("telegram_hits") or [])):
        return "MEDIUM"
    return "LOW"


def poner_infostealer(ds: Dict, info: Optional[Dict], dominio: str, cache_dir: str = None) -> bool:
    """Pone en la capa 6 el recuento de Hudson Rock conseguido en otro momento del mismo
    escaneo, si ella no lo tiene. True si ha cambiado algo."""
    if not info or not estado.comprobado(info) or not isinstance((ds or {}).get("cobertura"), dict) \
            or estado.comprobado(ds.get("infostealer")):
        return False
    from .darkweb_sources import _DECIDEN_NIVEL, con_ultimo_dato
    ds["infostealer"] = con_ultimo_dato(dict(info), dominio, cache_dir)
    cob = ds["cobertura"]
    cob["hudson_rock"] = estado.leer(info)
    empleados, usuarios = info.get("employees", 0), info.get("users", 0)
    if empleados or usuarios:
        ds["fuentes_activas"] = [*(ds.get("fuentes_activas") or []), f"hudson_rock ({empleados} emp, {usuarios} usr)"]
    ds["nivel_riesgo"] = _nivel_de_fuentes(ds)
    ds["nivel_incompleto"] = (any(estado.leer({"consulta": cob.get(f)})["estado"] != estado.OK for f in _DECIDEN_NIVEL)
                              or (cob.get("leaksites") or {}).get("estado") == estado.NO_COMPROBADO)
    pedidas = {f: c for f, c in cob.items() if c["estado"] != estado.NO_CONFIGURADO}
    faltan = [f for f, c in pedidas.items() if c["estado"] != estado.OK]
    ds["consulta"] = estado.por_cobertura(len(pedidas) - len(faltan), len(pedidas),
                                          "sin comprobar del todo: " + ", ".join(faltan) if faltan else "")
    return True


def poner_consultas_de_dominio(dw: Dict, previas: Dict[str, Dict], cache_dir: str = None) -> None:
    """Completa la fase 4 de un dominio con lo que `DominiosPrimero` consiguió después."""
    if not isinstance(dw, dict) or "summary" not in dw:
        return
    dominio, resumen = str(dw.get("keyword") or ""), dw["summary"]
    ds, info = dw.get("dark_sources") or {}, previas.get("hudson_rock")
    if poner_infostealer(ds, info, dominio, cache_dir):
        resumen.update(infostealer_empleados=info.get("employees", 0), infostealer_usuarios=info.get("users", 0),
                       infostealer_comprobado=True, infostealer_ultimo_dato={}, dark_sources_nivel=ds["nivel_riesgo"])
    b, xon = dw.get("breaches") or {}, previas.get("xposedornot")
    if xon and isinstance(b.get("results"), list) and not estado.comprobado(b.get("domain_breaches")):
        b["domain_breaches"] = xon
        b.setdefault("fuentes", {})["xposedornot_dominio"] = xon["consulta"]
        filas = {f["email"].lower(): f for f in b["results"] if isinstance(f, dict) and f.get("email")}
        for c in {*xon["por_correo"], *(c for c in filas if c.endswith("@" + dominio))}:
            f = filas.get(c) or {}
            brechas = sorted({*(f.get("breaches") or []), *xon["por_correo"].get(c, [])})
            filas[c] = {"email": f.get("email") or c, "breaches": brechas, "found": bool(f.get("found") or c in xon["por_correo"])}
        b["results"] = [filas[c] for c in sorted(filas)]
        ExposureMonitor._contar_correos(b, dominio)
        resumen["emails_comprometidos"] = b["compromised_emails"]
    valorar(dw)


def valorar(dw: Dict) -> None:
    """Nivel de exposición global (el peor de todas las capas) y cobertura.

    `nivel_incompleto` avisa de que faltan fuentes que podrían subirlo: un «BAJO»
    con Hudson Rock caído no es lo mismo que un «BAJO» comprobado."""
    summary = dw["summary"]
    nivel = "LOW"
    if summary.get("menciones_onion", 0) > 0 or summary.get("github_credenciales", 0) > 0:
        nivel = "MEDIUM"
    if summary.get("emails_comprometidos", 0) > 0 or summary.get("pastebin_hits", 0) > 0 \
            or any(_credenciales_de_pago(dw.get("breaches"), str(dw.get("keyword") or ""))):
        nivel = "HIGH"
    for otro in (summary.get("ransomware_nivel"), summary.get("dark_sources_nivel")):
        nivel = max(nivel, otro if otro in NIVELES else "LOW", key=NIVELES.index)
    summary["nivel_exposicion"] = nivel

    cobertura = {c: estado.leer(dw.get(c)) for c in _CAPAS}
    summary["cobertura"] = cobertura
    summary["sin_comprobar"] = [f"{_CAPAS[c]}: {estado.texto({'consulta': q})}" for c, q in cobertura.items()
                                if q["estado"] in (estado.NO_COMPROBADO, estado.PARCIAL)]
    ds = dw.get("dark_sources") or {}
    summary["nivel_incompleto"] = nivel != "CRITICAL" and bool(
        ds.get("nivel_incompleto", True)
        or any(cobertura[c]["estado"] == estado.NO_COMPROBADO for c in ("breaches", "ransomware")))


def completar_correos(darkweb: Dict, correos: List[str], cache_dir: str = None) -> Dict:
    """Segunda pasada de la capa 1, al final del escaneo.

    Cuando arranca la capa solo se conocen los correos de Hunter y MONITOR_EMAILS;
    los de las alarmas externas y los autores de código llegan después y nunca se
    comprobaban contra las brechas. También reintenta los que se quedaron sin mirar.
    Actualiza `darkweb` (recuentos y nivel) y lo devuelve."""
    b = (darkweb or {}).get("breaches")
    if not isinstance(b, dict) or not isinstance(b.get("results"), list) or "summary" not in darkweb:
        return darkweb
    dominio = darkweb.get("keyword", "")
    filas = {f["email"]: f for f in b["results"] if isinstance(f, dict) and f.get("email")}
    nuevos = [c for c in dict.fromkeys(str(x).lower().strip() for x in correos or [])
              if c.endswith("@" + dominio) and c not in filas]
    if estado.comprobado(b.get("domain_breaches")):
        # La consulta por dominio ya cubrió todo el dominio: si no salió, no está.
        for c in nuevos:
            filas[c] = {"email": c, "found": False, "breaches": []}
        nuevos = []
    pendientes = [c for c, f in filas.items() if f.get("no_comprobado")] + nuevos
    if pendientes:
        mon = ExposureMonitor.__new__(ExposureMonitor)
        mon.session, mon.cache_dir = make_session(), cache_dir
        for f in mon._xon_correos(pendientes):
            filas[f["email"]] = f
    b["results"] = [filas[c] for c in sorted(filas)]
    ExposureMonitor._contar_correos(b, dominio)
    darkweb["summary"]["emails_comprometidos"] = b["compromised_emails"]
    valorar(darkweb)
    return darkweb
