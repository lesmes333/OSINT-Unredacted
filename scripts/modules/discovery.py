#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Módulo de descubrimiento de activos para un dominio.

PRIMERA PASADA — fuentes pasivas, todas en paralelo:
  sin clave:  crt.sh, certspotter, HackerTarget, RapidDNS, THC (ip.thc.org),
              Wayback Machine, Common Crawl, subdomain.center, Subfinder (CLI),
              SAN del certificado del apex, DNS + WHOIS.
  con clave:  AlienVault OTX (ALIENVAULT_API_KEY), urlscan (URLSCAN_API_KEY,
              sin clave solo ve 30 días), DNSdumpster (DNSDUMPSTER_API_KEY),
              Netlas (NETLAS_API_KEY), BeVigil (BEVIGIL_API_KEY). certspotter
              admite clave opcional (CERTSPOTTER_API_KEY).

SEGUNDA PASADA — solo resolución DNS (no se conecta a los hosts), en este orden:
  1. histórico:      nombres ya vistos en escaneos anteriores (intel.db)
  2. fuerza bruta:   diccionario (DNS_WORDLIST / wordlists/ / interno)
  3. cruce:          etiquetas de los dominios hermanos probadas en este
  4. plantillas:     piezas propias (clientes…) × plantillas de nombres de la casa
  5. permutaciones:  etiquetas base × marcadores de entorno
  6. segundo nivel:  etiquetas habituales bajo subdominios que ya tienen hijos

La segunda pasada usa como semilla TODO lo conocido (fuentes pasivas, zona DNS,
listas internas e histórico), por eso va después. La excepción es el diccionario,
que no depende de nadie: se resuelve mientras contestan las fuentes externas y
se anota en su turno. Los pasos grandes pasan antes por la criba de dns_async.py,
que solo descarta los nombres que seguro no existen.

Cada fuente deja su estado en `source_status`: el log distingue una fuente
CAÍDA (HTTP 502, timeout, sin clave) de una que respondió sin datos. Una fuente
que contestó solo en parte (límite de filas, una consulta de dos) queda en
`source_partial`. El resumen de ambas va en la clave «consulta» del resultado.
"""

import glob
import json
import os
import random
import re
import subprocess
import string
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, NamedTuple, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

import dns.exception
import dns.name
import dns.rdatatype
import dns.resolver

from . import estado

from .wordlists import (
    COMMON_SUBDOMAIN_LABELS,
    CORE_PERMUTATION_BASES,
    ENV_MARKERS,
    HOUSE_STRUCT_TOKENS,
    SECOND_LEVEL_LABELS,
    generate_house_candidates,
    generate_permutations,
)

from .active_check import ActiveChecker
from .utils import (clean_subdomain, escribir_atomico, get_logger, make_session, motivo_de_red, ocultar_secretos,
                    run_named_parallel, run_parallel)

log = get_logger()

# Qué se sabe de un nombre tras preguntar por él. «Sin respuesta» NO es «no existe».
EXISTE = "existe"
NO_EXISTE = "no_existe"
SIN_RESPUESTA = "sin_respuesta"


class Resolucion(NamedTuple):
    estado: str
    ips: Tuple[str, ...] = ()
    canonico: str = ""   # destino final si el nombre es un CNAME


class Comodin(NamedTuple):
    """Lo que devuelve una zona a un nombre inventado (ips vacías = CNAME colgante)."""
    ips: frozenset
    canonico: str = ""


# La zona no contestó: no se sabe si tiene comodín.
COMODIN_DESCONOCIDO = "desconocido"

# Por debajo de este número de nombres no compensa la criba asíncrona.
_MIN_CRIBA = 200
# Escaneos seguidos sin aportar un solo nombre para mencionar una fuente en el log.
_ESCANEOS_A_CERO = 5

# ============================================================
# Servicios de terceros abandonados que SÍ resuelven
# ============================================================
# Un CNAME hacia un bucket o una página borrados sigue resolviendo (contesta el
# proveedor), así que la búsqueda de CNAME colgantes no lo ve. Lo delata la página
# de error del proveedor. Se exige a la vez el destino Y su texto exacto: el texto
# solo aparece en cualquier artículo sobre el tema, y el destino solo es lo normal.
#   (servicio, destino del CNAME, texto de su página de error, ¿reclamable?, nota)
SERVICIOS_ABANDONABLES = (
    ("Amazon S3", re.compile(r"(^|\.)s3([.-][a-z0-9-]+)*\.amazonaws\.com$"), ("NoSuchBucket",),
     "si", "cualquiera puede crear un bucket con ese nombre"),
    ("GitHub Pages", re.compile(r"\.github\.io$"), ("There isn't a GitHub Pages site here",),
     "posible", "salvo que el dominio esté verificado en la organización de GitHub"),
    ("Heroku", re.compile(r"\.(herokuapp|herokudns|herokussl)\.com$"),
     ("herokucdn.com/error-pages/no-such-app.html",), "posible", "depende de la verificación de Heroku"),
    ("Bitbucket", re.compile(r"\.bitbucket\.io$"), ("Repository not found",), "posible", ""),
    ("Surge", re.compile(r"\.surge\.sh$"), ("project not found",), "si", "basta con publicar un proyecto"),
    ("Pantheon", re.compile(r"\.pantheonsite\.io$"), ("404 - Unknown site", "404 error unknown site"), "posible", ""),
    ("Fastly", re.compile(r"\.fastly\.net$"), ("Fastly error: unknown domain",),
     "posible", "depende de la verificación de Fastly"),
    ("Google Cloud Storage", re.compile(r"(^|\.)storage\.googleapis\.com$"), ("NoSuchBucket",),
     "no", "Google exige demostrar la propiedad del dominio: es un registro muerto"),
)


def huella_servicio_abandonado(status: int, texto: str) -> str:
    """Texto de error de proveedor que aparece en una respuesta web ('' si ninguno).

    Está separada para que quien ya descargó la página guarde solo la huella y no
    el cuerpo. No hace ninguna petición.
    """
    if int(status or 0) < 400 or not texto:
        return ""
    cabeza = texto[:20000].replace("&#39;", "'").replace("’", "'").lower()
    for _, _, textos, _, _ in SERVICIOS_ABANDONABLES:
        for t in textos:
            if t.lower() in cabeza:
                return t
    return ""


def servicio_abandonado(cnames: Sequence[str], huella: str) -> Optional[Dict]:
    """¿El CNAME lleva a un servicio de terceros que ya no tiene nuestro contenido?

    :param cnames: cadena de CNAME del nombre.
    :param huella: lo que devolvió `huella_servicio_abandonado` para su web.
    """
    if not huella:
        return None
    for cname in cnames or []:
        destino = str(cname).lower().rstrip(".")
        for servicio, patron, textos, reclamable, nota in SERVICIOS_ABANDONABLES:
            if huella in textos and patron.search(destino):
                return {"servicio": servicio, "destino": destino, "huella": huella,
                        "reclamable": reclamable, "nota": nota}
    return None


class PassiveDiscovery:
    """
    Descubrimiento pasivo de activos (subdominios, DNS, WHOIS) con verificación
    opcional de actividad (ICMP/TCP). Las fuentes se consultan en paralelo.
    """

    # Fuentes cuyos nombres NO son semilla de las permutaciones genéricas: sus
    # piezas ya las explotan las plantillas de la casa, y como bases dispararían
    # el número de candidatos sin aportar.
    FUENTES_INTERNAS = {"zona_dns", "lista_interna", "historico", "github_org"}

    def __init__(self, domain: str, threads: int = 20, timeout: int = 20,
                 semillas: Dict[str, List[str]] = None,
                 historico: List[str] = None,
                 hermanos: Dict[str, List[str]] = None,
                 codigo: List[str] = None,
                 output_dir: str = None):
        """
        :param semillas:  {fuente: [fqdn…]} nombres de fuentes internas (zona DNS,
                          listas). Entran tal cual, resuelvan o no: la higiene DNS
                          necesita también los que ya no resuelven.
        :param historico: nombres vistos en escaneos anteriores. Solo entran los
                          que SIGUEN resolviendo (fuente `historico`).
        :param hermanos:  {dominio_hermano: [fqdn…]} nombres conocidos de los
                          otros dominios de la organización; sus etiquetas se
                          prueban en este dominio.
        :param codigo:    nombres declarados en el código de la organización
                          (GitHub). Solo entran los que resuelven (fuente
                          `github_org`): el código arrastra ejemplos y restos.
        :param output_dir: carpeta de salidas. Con ella se recuerda entre escaneos
                          qué certificados se habían visto y qué fuentes llevan
                          tiempo a cero. Sin ella esas dos cosas no se calculan.
        """
        self.output_dir = output_dir
        self.domain = domain
        self.threads = threads
        self.timeout = timeout
        self.semillas = semillas or {}
        self.historico = historico or []
        self.hermanos = hermanos or {}
        self.codigo = codigo or []
        # Nombres del código que NO resuelven (para el informe de higiene).
        self.codigo_sin_resolver: List[str] = []
        # Nombres del código por los que se preguntó y nadie contestó.
        self.codigo_sin_comprobar: List[str] = []
        self.subdomains: Set[str] = set()
        # Mapa subdominio -> conjunto de fuentes que lo reportaron (para el informe)
        self.sources: Dict[str, Set[str]] = {}
        # Mapa subdominio -> IPs resueltas (se rellena en la segunda pasada).
        self.resolved_ips: Dict[str, List[str]] = {}
        self.dns_records: Dict = {}
        # Estado de cada fuente que NO pudo responder: {fuente: motivo}.
        self.source_status: Dict[str, str] = {}
        # Fuentes que contestaron, pero solo en parte: {fuente: motivo}.
        self.source_partial: Dict[str, str] = {}
        # Fuentes que agotaron el presupuesto. Su hilo puede seguir vivo: ya no
        # cambia el estado y, al cerrar el descubrimiento, tampoco añade nombres.
        self._fuera_de_plazo: Set[str] = set()
        self._cerrado = False
        # Recuento por fuente de la primera pasada y de cada paso de la segunda.
        self.source_counts: Dict[str, int] = {}
        self._tl = threading.local()
        self._lock = threading.Lock()
        # Cobertura de cada paso de la segunda pasada: {paso: bloque «consulta»}.
        self.consulta_pasos: Dict[str, Dict] = {}
        # Nombres cuya consulta DNS se quedó sin respuesta (timeout / SERVFAIL
        # tras el reintento). Si son muchos, un "0 nuevos" no es de fiar.
        self._sin_respuesta: Set[str] = set()
        # Comodines DNS: {zona: [ips]} (p. ej. c.dominio si existe *.c.dominio).
        self.wildcards: Dict[str, List[str]] = {}
        self._wildcard_cache: Dict[str, object] = {}
        self._wildcard_cerrojos: Dict[str, threading.Lock] = {}
        # Tipos de registro del dominio que no se pudieron consultar: {tipo: motivo}.
        self.dns_records_fallidos: Dict[str, str] = {}
        # Certificados emitidos para el dominio (certspotter) y novedades.
        self.certificados_ct: Dict = {}
        self._futuro_diccionario = None
        self._permutados: Set[str] = set()      # combinaciones ya probadas en este escaneo
        self.session = self._vigilar(make_session())
        # crt.sh va sin reintentos automáticos: con ellos, dos intentos de 40 s
        # se convertían en seis y la fuente se salía siempre del presupuesto.
        self.session_sin_reintentos = self._vigilar(make_session(retries=0))

    # ------------------------------------------------------------
    # Estado de las fuentes
    # ------------------------------------------------------------
    def _vigilar(self, session):
        """Anota en `source_status` cualquier petición fallida de la fuente en curso.

        Las fuentes capturan sus propios errores y devuelven 0, así que desde
        fuera "caída" y "sin datos" eran indistinguibles. Envolver la sesión
        evita tocar cada fuente: la fuente activa se lee del hilo.
        """
        original = session.request

        def request(method, url, **kw):
            fuente = getattr(self._tl, "fuente", None)
            if fuente in self._fuera_de_plazo:
                fuente = None  # llegó tarde: su estado ya está fijado
            try:
                r = original(method, url, **kw)
            except Exception as e:  # noqa: BLE001
                if fuente:
                    nombre = type(e).__name__
                    self.source_status[fuente] = "timeout" if "Timeout" in nombre else f"sin conexión ({nombre})"
                raise
            if fuente:
                if r.status_code == 200:
                    self.source_status.pop(fuente, None)
                else:
                    self.source_status[fuente] = f"HTTP {r.status_code}"
            return r

        session.request = request
        return session

    def _fallo(self, fuente: str, motivo: str) -> None:
        if fuente not in self._fuera_de_plazo:
            self.source_status[fuente] = motivo

    def _parcial(self, fuente: str, motivo: str) -> None:
        if fuente not in self._fuera_de_plazo:
            self.source_partial[fuente] = motivo

    def _error(self, fuente: str, e: Exception) -> None:
        """Excepción dentro de una fuente. Los fallos de red ya los anotó la sesión;
        lo que queda es un HTTP 200 con un contenido que no se entiende, y eso
        tampoco es «sin datos»."""
        log.debug(f"    [!] Error en {fuente}: {ocultar_secretos(e)}")
        if fuente not in self.source_status:
            self._fallo(fuente, f"respuesta ilegible ({type(e).__name__})")

    def _es_pagina_web(self, fuente: str, texto: str) -> bool:
        """Un 200 con una página (reto, mantenimiento) donde se esperaba texto o JSON no es «sin datos»."""
        if not texto.lstrip("\ufeff \t\r\n").startswith("<"):
            return False
        self._fallo(fuente, "respuesta ilegible (HTML)")
        return True

    def _con_fuente(self, nombre: str, fn):
        """Envuelve una fuente para que la sesión sepa a quién atribuir los fallos."""
        def _run():
            self._tl.fuente = nombre
            try:
                return fn()
            finally:
                self._tl.fuente = None
        return _run

    # ------------------------------------------------------------
    # Helper interno: registrar subdominios encontrados por una fuente
    # ------------------------------------------------------------
    def _add(self, raw: str, source: str) -> None:
        sub = clean_subdomain(raw, self.domain)
        if not sub or sub == self.domain:
            return
        with self._lock:
            if self._cerrado and source in self._fuera_de_plazo:
                return  # quien llama ya está recorriendo los resultados
            self.subdomains.add(sub)
            self.sources.setdefault(sub, set()).add(source)

    def _conocidos(self) -> Set[str]:
        """Copia de los nombres: otros hilos pueden estar añadiendo."""
        with self._lock:
            return set(self.subdomains)

    # ------------------------------------------------------------
    # 1. crt.sh - Certificate Transparency
    # ------------------------------------------------------------
    def query_crtsh(self) -> int:
        # crt.sh es la fuente CT más rica pero también la más lenta (respuestas de
        # 25-40s son habituales) y devuelve 502 de forma intermitente. Con el
        # timeout genérico (20s) se perdían TODAS sus entradas. Se le da un timeout
        # propio (CRTSH_TIMEOUT, def 45s) y un reintento ante 502/timeout/JSON vacío.
        url = f"https://crt.sh/?q=%25.{self.domain}&output=json"
        crt_timeout = float(os.getenv("CRTSH_TIMEOUT", "40"))
        data = None
        for intento in range(2):
            if intento:
                time.sleep(2)  # sus 502 suelen ser de un instante
            try:
                r = self.session_sin_reintentos.get(url, timeout=crt_timeout)
                if r.status_code != 200:
                    log.debug(f"    [!] crt.sh HTTP {r.status_code} (intento {intento + 1})")
                    continue
                data = r.json()
                if data:
                    break
            except Exception as e:  # noqa: BLE001
                self._error("crt.sh", e)
        if not data:
            return 0
        count = 0
        for entry in data:
            names = []
            for field in ("name_value", "common_name"):
                val = entry.get(field, "")
                if val:
                    names.extend(val.split("\n"))
            for name in names:
                before = len(self.subdomains)
                self._add(name, "crt.sh")
                count += len(self.subdomains) - before
        return count

    # ------------------------------------------------------------
    # 2. certspotter (sslmate) - Certificate Transparency
    # ------------------------------------------------------------
    def query_certspotter(self) -> int:
        """Certificados sin caducar del dominio, página a página.

        La API devuelve un tramo por petición y se sigue con `after=<último id>`
        hasta que contesta vacío. Con `output_dir` se guarda el último id: los
        escaneos siguientes solo piden lo nuevo y pueden avisar de un certificado
        recién emitido. CERTSPOTTER_API_KEY es opcional (cuenta gratuita).
        """
        clave = os.getenv("CERTSPOTTER_API_KEY", "").strip()
        ruta = self._ruta_estado("certspotter")
        memoria = self._leer_estado(ruta)
        certs: Dict[str, Dict] = dict(memoria.get("certificados") or {})
        emisores: Dict[str, str] = dict(memoria.get("emisores") or {})
        ultimo = str(memoria.get("ultimo_id") or "")
        # Hasta tener una foto completa no se avisa de nada: lo que falte por leer
        # no es «nuevo».
        base_completa = bool(ultimo and memoria.get("base_completa"))
        primera_vez = not base_completa
        max_paginas = max(1, int(os.getenv("CERTSPOTTER_MAX_PAGINAS", "8") or 8))
        nuevos: List[Dict] = []
        completo, motivo = False, ""
        hechas = 0
        while hechas < max_paginas:
            params = {"domain": self.domain, "include_subdomains": "true",
                      "expand": ["dns_names", "issuer"]}
            if ultimo:
                params["after"] = ultimo
            try:
                r = self.session_sin_reintentos.get(
                    "https://api.certspotter.com/v1/issuances", params=params, timeout=self.timeout,
                    headers={"Authorization": f"Bearer {clave}"} if clave else {})
                if r.status_code in (401, 403) and clave:
                    log.info(f"    [!] certspotter: clave rechazada (HTTP {r.status_code}); se sigue sin ella")
                    clave = ""
                    continue
                if r.status_code in (400, 404) and ultimo and not hechas:
                    # El id guardado ya no vale: se empieza de cero, sin avisar de
                    # «nuevos» porque no se puede saber cuáles lo son.
                    ultimo, primera_vez, base_completa, certs = "", True, False, {}
                    continue
                if r.status_code != 200:
                    motivo = f"HTTP {r.status_code}"
                    break
                pagina = r.json()
                if not isinstance(pagina, list):
                    raise ValueError("no es una lista")
            except Exception as e:  # noqa: BLE001
                self._error("certspotter", e)
                motivo = self.source_status.get("certspotter", type(e).__name__)
                break
            hechas += 1
            if not pagina:
                completo = True
                break
            for c in pagina:
                ident = str(c.get("id") or "")
                emisor = ((c.get("issuer") or {}).get("friendly_name")
                          or (c.get("issuer") or {}).get("name") or "desconocido")
                ficha = {"nombres": [str(n) for n in (c.get("dns_names") or [])], "emisor": emisor,
                         "desde": c.get("not_before") or "", "hasta": c.get("not_after") or ""}
                if not primera_vez and ident not in certs:
                    nuevos.append({"id": ident, **ficha, "emisor_nuevo": emisor not in emisores})
                certs[ident] = ficha
            siguiente = str(pagina[-1].get("id") or "")
            if not siguiente or siguiente == ultimo:
                motivo = "la paginación no avanza"
                break
            ultimo = siguiente
        else:
            motivo = f"quedan páginas por leer (tope {max_paginas})"
        ahora = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        certs = {i: c for i, c in certs.items() if not c.get("hasta") or c["hasta"] >= ahora}
        for c in certs.values():
            emisores.setdefault(c["emisor"], ahora[:10])
            for name in c["nombres"]:
                self._add(name, "certspotter")
        if not completo and certs:
            # Hay nombres (de esta vez o recordados), pero no es la foto entera.
            self.source_status.pop("certspotter", None)
            self._parcial("certspotter", motivo)
        if "certspotter" not in self._fuera_de_plazo:
            con = (estado.consulta(estado.OK) if completo else
                   estado.consulta(estado.PARCIAL if hechas else estado.NO_COMPROBADO, motivo))
            self.certificados_ct = {"consulta": con, "total": len(certs), "primera_vez": primera_vez,
                                    "comparado": bool(ruta) and not primera_vez, "nuevos": nuevos,
                                    "emisores": sorted({c["emisor"] for c in certs.values()})}
            if hechas:
                self._guardar_estado(ruta, {"ultimo_id": ultimo, "base_completa": base_completa or completo,
                                            "certificados": certs, "emisores": emisores})
        return len(certs)

    # ------------------------------------------------------------
    # Memoria entre escaneos (ficheros ocultos en la carpeta de salidas)
    # ------------------------------------------------------------
    def _ruta_estado(self, que: str) -> str:
        if not self.output_dir:
            return ""
        return os.path.join(self.output_dir, f".{que}_{self.domain.replace('.', '_')}.json")

    @staticmethod
    def _leer_estado(ruta: str) -> Dict:
        if not ruta or not os.path.isfile(ruta):
            return {}
        try:
            with open(ruta, encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError) as e:
            log.info(f"    [!] No se pudo leer {ruta}: {e}; se empieza de cero")
            return {}

    @staticmethod
    def _guardar_estado(ruta: str, data: Dict) -> None:
        if not ruta:
            return
        try:
            escribir_atomico(ruta, json.dumps(data, ensure_ascii=False))
        except OSError as e:
            log.info(f"    [!] No se pudo guardar {ruta}: {e}")

    # ------------------------------------------------------------
    # 3. HackerTarget - hostsearch
    # ------------------------------------------------------------
    def query_hackertarget(self) -> int:
        url = f"https://api.hackertarget.com/hostsearch/?q={self.domain}"
        try:
            r = self.session.get(url, timeout=self.timeout)
            if r.status_code != 200:
                return 0
            if self._es_pagina_web("hackertarget", r.text):
                return 0
            # Los avisos de la API ("API count exceeded", "error check your
            # search parameter") vienen como texto SIN comas. Antes se buscaba
            # "error" en toda la respuesta y un host llamado `errors.dominio`
            # tiraba la lista entera.
            if "," not in r.text:
                if r.text.strip():
                    self._fallo("hackertarget", r.text.strip()[:60])
                return 0
            count = 0
            for line in r.text.splitlines():
                host = line.split(",")[0]
                before = len(self.subdomains)
                self._add(host, "hackertarget")
                count += len(self.subdomains) - before
            return count
        except Exception as e:  # noqa: BLE001
            self._error("hackertarget", e)
            return 0

    # ------------------------------------------------------------
    # 4. RapidDNS
    # ------------------------------------------------------------
    def query_rapiddns(self) -> int:
        url = f"https://rapiddns.io/subdomain/{self.domain}?full=1"
        try:
            r = self.session.get(url, timeout=self.timeout)
            if r.status_code != 200:
                return 0
            count = 0
            # El final se mira aparte: `x.ejemplo.com.otro.net` no es nuestro.
            for sub in re.findall(r"[A-Za-z0-9_.-]+\." + re.escape(self.domain)
                                  + r"(?![A-Za-z0-9_-]|\.[A-Za-z0-9])", r.text):
                self._add(sub, "rapiddns")
                count += 1
            # Aquí la respuesta buena también es HTML: se reconoce por la tabla o por el dominio pedido.
            if not count and "<table" not in r.text.lower() and self.domain not in r.text.lower():
                self._fallo("rapiddns", "respuesta ilegible (no es la página de resultados)")
            return count
        except Exception as e:  # noqa: BLE001
            self._error("rapiddns", e)
            return 0

    # ------------------------------------------------------------
    # 5. THC (ip.thc.org) - base de subdominios gratuita, sin clave
    # ------------------------------------------------------------
    def query_thc(self) -> int:
        """Sustituye a Anubis (jldc.me), que desde 2026 responde 403 a los scripts.

        Devuelve texto plano coloreado con códigos ANSI, uno por línea; `l=`
        sube el límite por defecto de 100 entradas.
        """
        url = f"https://ip.thc.org/sb/{self.domain}?l=1000"
        try:
            r = self.session.get(url, timeout=self.timeout)
            if r.status_code != 200:
                return 0
            texto = re.sub(r"\x1b\[[0-9;]*m", "", r.text)
            if self._es_pagina_web("thc", texto):
                return 0
            count = 0
            for line in texto.splitlines():
                line = line.strip()
                if not line or line.startswith(";"):
                    continue
                before = len(self.subdomains)
                self._add(line, "thc")
                count += len(self.subdomains) - before
            if sum(1 for ln in texto.splitlines() if ln.strip() and not ln.startswith(";")) >= 1000:
                self._parcial("thc", "llegó al tope de 1000 nombres")
            return count
        except Exception as e:  # noqa: BLE001
            self._error("thc", e)
            return 0

    # ------------------------------------------------------------
    # 6. AlienVault OTX - DNS pasivo + URLs vistas (ALIENVAULT_API_KEY)
    # ------------------------------------------------------------
    def query_otx(self) -> int:
        # Sin clave OTX responde 429 ("Anonymous access is limited") casi
        # siempre: con la clave gratuita el mismo endpoint funciona.
        api_key = os.getenv("ALIENVAULT_API_KEY", "").strip()
        headers = {"X-OTX-API-KEY": api_key} if api_key else {}
        base = f"https://otx.alienvault.com/api/v1/indicators/domain/{self.domain}"
        count = 0
        fallos, avisos = [], []
        for ruta, clave, campo in (("passive_dns", "passive_dns", "hostname"),
                                   ("url_list?limit=500", "url_list", "hostname")):
            try:
                r = self.session.get(f"{base}/{ruta}", headers=headers, timeout=self.timeout)
                if r.status_code != 200:
                    fallos.append(f"HTTP {r.status_code}" + ("" if api_key else " (sin clave)"))
                    continue
                d = r.json()
                lista = d.get(clave) or []
                for record in lista:
                    before = len(self.subdomains)
                    self._add(record.get(campo, ""), "otx")
                    count += len(self.subdomains) - before
                if d.get("has_next"):
                    avisos.append(f"leídas {len(lista)} de {d['actual_size']} URL" if d.get("actual_size")
                                  else f"leídas {len(lista)} URL y hay más")
            except Exception as e:  # noqa: BLE001
                fallos.append(type(e).__name__)
                log.debug(f"    [!] Error en otx ({ruta}): {ocultar_secretos(e)}")
        # Solo se da por caída si fallaron las DOS consultas.
        if len(fallos) == 2:
            self._fallo("otx", fallos[0])
        elif "otx" not in self._fuera_de_plazo:
            self.source_status.pop("otx", None)
            if fallos:
                avisos.append(f"una de las dos consultas falló: {fallos[0]}")
            if avisos:
                self._parcial("otx", "; ".join(avisos))
        return count

    # ------------------------------------------------------------
    # 7. Wayback Machine (web.archive.org)
    # ------------------------------------------------------------
    def query_wayback(self) -> int:
        url = (
            "https://web.archive.org/cdx/search/cdx?"
            f"url=*.{self.domain}/*&output=json&fl=original&collapse=urlkey&limit=10000"
        )
        try:
            # Wayback tarda 15-20 s con dominios medianos: con el timeout
            # genérico (20 s) se quedaba fuera la mitad de las veces.
            r = self.session.get(url, timeout=float(os.getenv("WAYBACK_TIMEOUT", "45")))
            if r.status_code != 200:
                return 0
            rows = r.json()
            if len(rows) > 10000:
                # Vienen por orden alfabético de host: los últimos se quedan fuera.
                self._parcial("wayback", "llegó al tope de 10000 URL")
            count = 0
            for row in rows[1:]:  # primera fila = cabecera
                if not row:
                    continue
                host = urlparse(row[0]).netloc
                # Como el resto de fuentes, se cuentan SUBDOMINIOS NUEVOS, no
                # filas procesadas: Wayback devuelve miles de URLs de un puñado
                # de hosts y el log daba a entender que había miles de activos.
                before = len(self.subdomains)
                self._add(host, "wayback")
                count += len(self.subdomains) - before
            return count
        except Exception as e:  # noqa: BLE001
            self._error("wayback", e)
            return 0

    # ------------------------------------------------------------
    # 8. DNSdumpster - API oficial (DNSDUMPSTER_API_KEY, gratis)
    # ------------------------------------------------------------
    def query_dnsdumpster(self) -> int:
        """API de DNSdumpster. El formulario web antiguo (CSRF + POST) dejó de
        existir y esta fuente devolvía 0 sin avisar; ahora hace falta clave."""
        api_key = os.getenv("DNSDUMPSTER_API_KEY", "").strip()
        if not api_key:
            self._fallo("dnsdumpster", "sin clave (DNSDUMPSTER_API_KEY)")
            return 0
        url = f"https://api.dnsdumpster.com/domain/{self.domain}"
        try:
            r = self.session.get(url, headers={"X-API-Key": api_key}, timeout=self.timeout)
            if r.status_code != 200:
                return 0
            data = r.json()
        except Exception as e:  # noqa: BLE001
            self._error("dnsdumpster", e)
            return 0
        try:
            total_a = int(data.get("total_a_recs") or 0)
        except (TypeError, ValueError):
            total_a = 0
        if total_a > len(data.get("a") or []):
            self._parcial("dnsdumpster", f"el plan gratuito entrega {len(data.get('a') or [])} de {total_a} registros")
        count = 0
        for tipo in ("a", "cname", "mx", "ns"):
            for rec in data.get(tipo, []) or []:
                # `host` es el nombre; en CNAME/MX/NS el destino también puede
                # ser del dominio. _add descarta lo que no pertenezca.
                for campo in ("host", "target"):
                    val = rec.get(campo) if isinstance(rec, dict) else None
                    if isinstance(val, str) and val:
                        before = len(self.subdomains)
                        self._add(val, "dnsdumpster")
                        count += len(self.subdomains) - before
        return count

    # ------------------------------------------------------------
    # 9. Subfinder (CLI, pasivo)
    # ------------------------------------------------------------
    def query_subfinder(self) -> int:
        try:
            # NOTA: SIN '-all' a propósito. '-all' añade fuentes-scraper lentas que
            # disparan el tiempo a ~60s (se pasa de DISCOVERY_BUDGET_S y la fuente se
            # descarta como error). Sin '-all' las fuentes con clave API (config en
            # ~/.config/subfinder/provider-config.yaml) siguen usándose: ~36 subdominios
            # en ~16s vs 38 en 61s. Merece la pena por caber en el presupuesto global.
            result = subprocess.run(
                ["subfinder", "-d", self.domain, "-silent", "-timeout", "15"],
                capture_output=True,
                text=True,
                timeout=90,
            )
            count = self._leer_subfinder(result.stdout)
            if result.returncode != 0:
                error = " ".join((result.stderr or "").split())[-80:]
                motivo = f"terminó con error {result.returncode}: {ocultar_secretos(error)}".rstrip(": ")
                (self._parcial if count else self._fallo)("subfinder", motivo)
            return count
        except FileNotFoundError:
            self._fallo("subfinder", "no instalado")
            log.debug("    [!] Subfinder no instalado (opcional).")
            return 0
        except subprocess.TimeoutExpired as e:
            # Subfinder escribe según encuentra: lo ya escrito vale.
            count = self._leer_subfinder(e.stdout)
            (self._parcial if count else self._fallo)("subfinder", "timeout a los 90 s")
            return count
        except Exception as e:  # noqa: BLE001
            self._error("subfinder", e)
            return 0

    def _leer_subfinder(self, salida) -> int:
        if isinstance(salida, bytes):
            salida = salida.decode("utf-8", "replace")
        lineas = [ln for ln in (salida or "").splitlines() if ln.strip()]
        for ln in lineas:
            self._add(ln, "subfinder")
        return len(lineas)

    # ------------------------------------------------------------
    # 10. Netlas (https://netlas.io) - requiere NETLAS_API_KEY (gratis con límite)
    # ------------------------------------------------------------
    def query_netlas(self) -> int:
        api_key = os.getenv("NETLAS_API_KEY", "").strip()
        if not api_key:
            self._fallo("netlas", "sin clave (NETLAS_API_KEY)")
            return 0
        url = "https://app.netlas.io/api/domains/"
        params = {"q": f"*.{self.domain}", "fields": "domain", "source_type": "include"}
        try:
            r = self.session.get(url, params=params, headers={"X-API-Key": api_key}, timeout=self.timeout)
            if r.status_code != 200:
                log.debug(f"    [!] Netlas: HTTP {r.status_code}")
                return 0
            count = 0
            items = r.json().get("items", [])
            if len(items) >= 20:
                # Tamaño de página de la API; cada página de más gasta cuota.
                self._parcial("netlas", "solo la primera página (20 nombres)")
            for item in items:
                name = item.get("data", {}).get("domain")
                if name:
                    self._add(name, "netlas")
                    count += 1
            return count
        except Exception as e:  # noqa: BLE001
            self._error("netlas", e)
            return 0

    # ------------------------------------------------------------
    # 11. BeVigil (https://bevigil.com) - requiere BEVIGIL_API_KEY (gratis)
    # ------------------------------------------------------------
    def query_bevigil(self) -> int:
        api_key = os.getenv("BEVIGIL_API_KEY", "").strip()
        if not api_key:
            self._fallo("bevigil", "sin clave (BEVIGIL_API_KEY)")
            return 0
        # Se pide a través del cliente con caché: la fase de apps móviles hace esta
        # misma consulta después, y sin compartirla cada escaneo gastaba un
        # crédito de los 50 mensuales en repetirla.
        from .bevigil import BeVigil
        try:
            cliente = BeVigil(self.domain, api_key, max_credits=1,
                              cache_dir=os.path.join(self.output_dir or "outputs", ".bevigil_cache"))
            self._vigilar(cliente.session)
            nombres = cliente.subdomains()
        except Exception as e:  # noqa: BLE001
            self._error("bevigil", e)
            return 0
        if self.source_status.get("bevigil") == "HTTP 404":
            self.source_status.pop("bevigil", None)  # 404 = no hay datos del dominio
        elif cliente.fallos and "bevigil" not in self.source_status:
            self._fallo("bevigil", cliente.fallos[0].split(": ", 1)[-1])
        for name in nombres:
            self._add(name, "bevigil")
        return len(nombres)

    # ------------------------------------------------------------
    # 12. urlscan.io - búsqueda pública de escaneos de páginas
    # ------------------------------------------------------------
    def query_urlscan_search(self) -> int:
        """Subdominios vistos por urlscan.io al escanear páginas del dominio.

        Aporta activos que nunca emitieron certificado ni aparecen en DNS
        pasivo, porque basta con que alguien (o el propio urlscan) haya
        visitado la URL alguna vez.

        Con URLSCAN_API_KEY se busca en todo el histórico; la búsqueda anónima
        solo cubre los últimos 30 días y admite 100 resultados como mucho.
        """
        api_key = os.getenv("URLSCAN_API_KEY", "").strip()
        size = 10000 if api_key else 100
        url = f"https://urlscan.io/api/v1/search/?q=domain%3A{self.domain}&size={size}"
        try:
            r = self.session.get(url, headers={"API-Key": api_key} if api_key else {},
                                 timeout=self.timeout)
            if r.status_code != 200:
                return 0
            data = r.json()
        except Exception as e:  # noqa: BLE001
            self._error("urlscan", e)
            return 0
        if data.get("has_more"):
            self._parcial("urlscan", f"hay más de {size} resultados")
        count = 0
        for res in data.get("results", []):
            page = res.get("page", {}) or {}
            for key in ("domain", "apexDomain"):
                val = page.get(key, "")
                if val:
                    before = len(self.subdomains)
                    self._add(val, "urlscan")
                    count += len(self.subdomains) - before
            # La URL escaneada también revela hermanos del dominio.
            task_url = (res.get("task", {}) or {}).get("url", "")
            if task_url:
                host = urlparse(task_url).hostname or ""
                if host:
                    before = len(self.subdomains)
                    self._add(host, "urlscan")
                    count += len(self.subdomains) - before
        return count

    # ------------------------------------------------------------
    # 13. subdomain.center - agregador pasivo gratuito
    # ------------------------------------------------------------
    def query_subdomain_center(self) -> int:
        url = f"https://api.subdomain.center/?domain={self.domain}"
        try:
            r = self.session.get(url, timeout=self.timeout)
            if r.status_code != 200:
                return 0
            data = r.json()
        except Exception as e:  # noqa: BLE001
            self._error("subdomain.center", e)
            return 0
        if not isinstance(data, list):
            self._fallo("subdomain.center", "respuesta ilegible (no es una lista)")
            return 0
        count = 0
        for name in data:
            before = len(self.subdomains)
            self._add(str(name), "subdomain.center")
            count += len(self.subdomains) - before
        return count

    # ------------------------------------------------------------
    # Common Crawl - índice del rastreo web público más reciente
    # ------------------------------------------------------------
    def query_commoncrawl(self) -> int:
        """Hosts del dominio que el rastreador de Common Crawl llegó a visitar.

        Es independiente de Wayback (otro rastreador, otras semillas) y sirve
        de respaldo cuando archive.org está caído, que pasa a menudo.
        """
        try:
            r = self.session.get("https://index.commoncrawl.org/collinfo.json", timeout=self.timeout)
            if r.status_code != 200:
                return 0
            api = r.json()[0]["cdx-api"]  # el primero es el índice más reciente
            r = self.session.get(api, params={"url": f"*.{self.domain}", "output": "json",
                                              "fl": "url", "limit": "5000"},
                                 timeout=float(os.getenv("WAYBACK_TIMEOUT", "45")))
            # 404 = "no hay capturas", no es una caída.
            if r.status_code == 404:
                self.source_status.pop("commoncrawl", None)
                return 0
            if r.status_code != 200:
                return 0
        except Exception as e:  # noqa: BLE001
            self._error("commoncrawl", e)
            return 0
        count = leidas = 0
        if len(r.text.splitlines()) >= 5000:
            self._parcial("commoncrawl", "llegó al tope de 5000 URL")
        for line in r.text.splitlines():
            try:
                host = urlparse(json.loads(line).get("url", "")).hostname or ""
            except (ValueError, AttributeError):
                continue
            leidas += 1
            if host:
                before = len(self.subdomains)
                self._add(host, "commoncrawl")
                count += len(self.subdomains) - before
        if r.text.strip() and not leidas:
            self._fallo("commoncrawl", "respuesta ilegible (ninguna línea es JSON)")
        return count

    # ------------------------------------------------------------
    # 14. Certificados TLS del apex (nombres alternativos del propio servidor)
    # ------------------------------------------------------------
    def query_tls_san(self) -> int:
        """Lee el certificado que sirve el dominio y extrae sus SAN.

        Un certificado suele cubrir varios nombres a la vez; el servidor los
        entrega en el saludo TLS aunque no estén publicados en ningún sitio.
        """
        import socket
        import ssl

        from .asset_inventory import _decode_cert_unverified

        count = 0
        leidos = 0
        for host in (self.domain, f"www.{self.domain}"):
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((host, 443), timeout=6) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                        # Sin verificar, getpeercert() devuelve {} siempre: hay
                        # que pedir el certificado en binario y decodificarlo.
                        der = ssock.getpeercert(binary_form=True)
                cert = _decode_cert_unverified(der)
            except Exception as e:  # noqa: BLE001
                log.debug(f"    [!] tls_san {host}: {ocultar_secretos(e)}")
                continue
            leidos += 1
            nombres = []
            for field in cert.get("subject", ()):
                for k, v in field:
                    if k == "commonName":
                        nombres.append(v)
            for typ, val in cert.get("subjectAltName", ()):
                if typ == "DNS":
                    nombres.append(val)
            for name in nombres:
                before = len(self.subdomains)
                self._add(name, "tls_san")
                count += len(self.subdomains) - before
        if not leidos:
            self._fallo("tls_san", "sin certificado legible en el puerto 443")
        return count

    # ------------------------------------------------------------
    @staticmethod
    def _load_wordlist() -> List[str]:
        """Diccionario de etiquetas: el interno + DNS_WORDLIST o wordlists/*.txt.

        Si no se indica DNS_WORDLIST se cargan todos los .txt de la carpeta
        `wordlists/` del repositorio (una etiqueta por línea). El diccionario
        interno va siempre delante: es corto y de mucha señal.
        """
        path = os.getenv("DNS_WORDLIST", "").strip()
        if path:
            rutas = [path]
        else:
            raiz = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "wordlists")
            rutas = sorted(glob.glob(os.path.join(raiz, "*.txt")))
        labels = list(COMMON_SUBDOMAIN_LABELS)
        valida = re.compile(r"^(?!.*\.\.)[a-z0-9_]([a-z0-9_.-]{0,61}[a-z0-9])?$")
        for ruta in rutas:
            try:
                with open(ruta, encoding="utf-8", errors="replace") as fh:
                    labels += [ln.strip().lower() for ln in fh
                               if ln.strip() and not ln.startswith("#")
                               and valida.match(ln.strip().lower())]
            except OSError as e:
                log.warning(f"    [!] No se pudo leer el diccionario {ruta}: {e}")
        return list(dict.fromkeys(labels))

    @staticmethod
    def _servidores_dns() -> List[str]:
        servers = os.getenv("DNS_SERVERS", "1.1.1.1,8.8.8.8,9.9.9.9")
        return [s.strip() for s in servers.split(",") if s.strip()]

    def _make_resolver(self) -> "dns.resolver.Resolver":
        """Resolver dedicado (resolvers públicos rápidos) con timeout corto."""
        # Resolvers públicos rápidos y estables (evita depender del DNS local, que
        # puede cachear NXDOMAIN o limitar el ritmo). Configurable con DNS_SERVERS.
        ns = self._servidores_dns()
        resolver = dns.resolver.Resolver(configure=not ns)
        if ns:
            # Orden aleatorio por hilo: reparte la carga entre los resolvers en
            # vez de mandar decenas de miles de consultas solo al primero.
            random.shuffle(ns)
            resolver.nameservers = ns
        resolver.timeout = 2.0
        resolver.lifetime = 5.0
        return resolver

    def _thread_resolver(self) -> "dns.resolver.Resolver":
        """Un resolver por hilo, reutilizado (crear uno por consulta era lo más lento)."""
        resolver = getattr(self._tl, "resolver", None)
        if resolver is None:
            resolver = self._tl.resolver = self._make_resolver()
        return resolver

    # ---------- lectura de una respuesta ----------
    @staticmethod
    def _datos_nxdomain(e) -> Tuple[str, bool]:
        """(destino del CNAME si lo hay, ¿la negativa trae el SOA de la zona?)."""
        try:
            canon = str(e.canonical_name).rstrip(".").lower()
        except Exception:  # noqa: BLE001
            canon = ""
        try:
            con_soa = any(r.authority for r in e.responses().values())
        except Exception:  # noqa: BLE001
            con_soa = True  # sin detalle de la respuesta no hay motivo para dudar
        return canon, con_soa

    @staticmethod
    def _cname_sin_direccion(e) -> str:
        """Destino del CNAME de una respuesta sin registros del tipo pedido."""
        try:
            for rrset in e.kwargs["response"].answer:
                if rrset.rdtype == dns.rdatatype.CNAME:
                    return str(rrset[-1].target).rstrip(".").lower()
        except Exception:  # noqa: BLE001
            pass
        return ""

    def _contrastar_nxdomain(self, fqdn: str, resolver) -> Resolucion:
        """Un NXDOMAIN sin SOA puede ser un BLOQUEO del resolutor, no una ausencia.

        Quad9 contesta así a los dominios que tiene por maliciosos: justo el
        subdominio propio comprometido que más interesa ver. Se pregunta a los
        demás; solo se da por inexistente si lo dicen dos, o si no hay más.
        """
        negativas = 0
        for ns in list(resolver.nameservers):
            otro = dns.resolver.Resolver(configure=False)
            otro.nameservers = [ns]
            otro.timeout, otro.lifetime = 2.0, 3.0
            try:
                ans = otro.resolve(fqdn, "A")
                return Resolucion(EXISTE, tuple(str(r) for r in ans), self._canonico(ans, fqdn))
            except dns.resolver.NXDOMAIN as e:
                canon, con_soa = self._datos_nxdomain(e)
                if canon and canon != fqdn:
                    return Resolucion(EXISTE, (), canon)
                if con_soa:
                    return Resolucion(NO_EXISTE)
                negativas += 1
            except dns.resolver.NoAnswer as e:
                # Sin A puede tener AAAA: se pregunta a este mismo, que no bloquea.
                return self._resolver_aaaa(fqdn, otro, self._cname_sin_direccion(e))
            except Exception:  # noqa: BLE001
                continue
        if negativas >= 2 or len(resolver.nameservers) == 1:
            return Resolucion(NO_EXISTE)
        return Resolucion(SIN_RESPUESTA)

    @staticmethod
    def _canonico(ans, fqdn: str) -> str:
        try:
            canon = str(ans.canonical_name).rstrip(".").lower()
        except Exception:  # noqa: BLE001
            return ""
        return canon if canon != fqdn else ""

    def _resolve_one(self, fqdn: str) -> Resolucion:
        """Pregunta por un nombre y distingue «no existe» de «nadie contestó».

        Un CNAME que apunta a un destino inexistente (CNAME colgante) también
        cuenta como existente, con ips vacías: es justo el caso que interesa para
        detectar secuestros de subdominio. Igual si el destino existe pero no
        tiene dirección.
        """
        fqdn = fqdn.lower().rstrip(".")
        resolver = self._thread_resolver()
        servfail = False
        for _ in range(2):  # un reintento ante timeout / SERVFAIL
            try:
                ans = resolver.resolve(fqdn, "A")
                return Resolucion(EXISTE, tuple(str(r) for r in ans), self._canonico(ans, fqdn))
            except dns.resolver.NXDOMAIN as e:
                canon, con_soa = self._datos_nxdomain(e)
                if canon and canon != fqdn:
                    return Resolucion(EXISTE, (), canon)
                return Resolucion(NO_EXISTE) if con_soa else self._contrastar_nxdomain(fqdn, resolver)
            except dns.resolver.NoAnswer as e:
                return self._resolver_aaaa(fqdn, resolver, self._cname_sin_direccion(e))
            except (dns.name.LabelTooLong, dns.name.NameTooLong, dns.name.EmptyLabel):
                return Resolucion(NO_EXISTE)  # no cabe en una consulta DNS: no puede existir
            except dns.resolver.NoNameservers:
                servfail = True
            except Exception:  # noqa: BLE001
                servfail = False
        # Ni el intento ni el reintento obtuvieron respuesta: NO se sabe si el
        # nombre existe. Con SERVFAIL (contesta rápido) aún se prueba con AAAA.
        if servfail:
            res = self._resolver_aaaa(fqdn, resolver, "")
            if res.estado == EXISTE:
                return res
        return Resolucion(SIN_RESPUESTA)

    def _resolver_aaaa(self, fqdn: str, resolver, canon: str) -> Resolucion:
        """Segunda pregunta para un nombre sin registro A."""
        try:
            ans = resolver.resolve(fqdn, "AAAA")
            return Resolucion(EXISTE, tuple(str(r) for r in ans), self._canonico(ans, fqdn))
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            return Resolucion(EXISTE, (), canon) if canon else Resolucion(NO_EXISTE)
        except Exception:  # noqa: BLE001
            return Resolucion(EXISTE, (), canon) if canon else Resolucion(SIN_RESPUESTA)

    # ---------- comodines ----------
    def _wildcard_de(self, zona: str):
        """Comodín de `zona`: un `Comodin`, None si no hay, o COMODIN_DESCONOCIDO.

        Se pregunta por nombres inventados. Si contesta, se insiste hasta que no
        salgan IPs nuevas: un comodín que reparte entre varias (CDN, balanceador)
        colaba como «activo» a todo nombre que cayera en una IP aún no vista.
        El resultado se guarda: se consulta una vez por zona aunque lo pidan
        muchos hilos a la vez.
        """
        with self._lock:
            cerrojo = self._wildcard_cerrojos.setdefault(zona, threading.Lock())
        with cerrojo:
            if zona in self._wildcard_cache:
                return self._wildcard_cache[zona]
            ips: Set[str] = set()
            canon = ""
            existe = False
            respuestas = fallos = repetidas = 0
            for _ in range(10):
                rnd = "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
                res = self._resolve_one(f"{rnd}.{zona}")
                if res.estado == SIN_RESPUESTA:
                    fallos += 1
                    if fallos >= 2:
                        break
                    continue
                respuestas += 1
                if res.estado == EXISTE:
                    existe = True
                    repetidas = repetidas + 1 if set(res.ips) <= ips else 0
                    ips |= set(res.ips)
                    canon = res.canonico or canon
                if respuestas >= 2 and (not existe or repetidas >= 2):
                    break
            if existe:
                resultado = Comodin(frozenset(ips), canon)
            elif respuestas:
                resultado = None
            else:
                resultado = COMODIN_DESCONOCIDO
            self._wildcard_cache[zona] = resultado
            if existe:
                with self._lock:
                    self.wildcards[zona] = sorted(ips)
            return resultado

    def _bajo_comodin(self, fqdn: str, res: Resolucion) -> Optional[bool]:
        """¿El nombre existe solo porque una zona superior tiene comodín?

        `*.c.dominio` hace que resuelva CUALQUIER `x.c.dominio`: sin esto, cada
        etiqueta del diccionario probada ahí salía como un activo nuevo. Se miran
        todos los niveles, incluido el del propio dominio. Un nombre con IPs
        distintas a las del comodín es real, y también uno SIN IPs (un CNAME
        colgante) si el comodín no lleva al mismo destino: es el secuestrable.
        None = una zona no contestó y no se puede asegurar.
        """
        partes = fqdn[: -len(self.domain) - 1].split(".")
        dudoso = False
        for i in range(1, len(partes) + 1):
            zona = ".".join(partes[i:] + [self.domain])
            comodin = self._wildcard_de(zona)
            if comodin == COMODIN_DESCONOCIDO:
                dudoso = True
            elif comodin is not None and (res.estado != EXISTE
                                          or (res.ips and set(res.ips) <= comodin.ips)
                                          or (res.canonico and res.canonico == comodin.canonico)):
                return True
        return None if dudoso else False

    def _historicos_bajo_comodin(self) -> Set[str]:
        """Conocidos de otros días que hoy no salen, pero cuya zona contesta a todo."""
        return {f for f in self.historico if f != self.domain and f not in self.subdomains
                and f not in self._sin_respuesta
                and self._bajo_comodin(f, Resolucion(NO_EXISTE)) is not False}

    def _known_labels(self) -> Set[str]:
        """Parte izquierda (sin el dominio) de todos los nombres ya conocidos."""
        cola = "." + self.domain
        return {sub[: -len(cola)] for sub in self._conocidos() if sub.endswith(cola)}

    # ---------- resolución por lotes ----------
    def _cribar(self, fqdns: List[str], source: str, limite_s: float) -> List[str]:
        """Quita los que seguro no existen (dns_async). Si no se puede, los devuelve todos."""
        if len(fqdns) < _MIN_CRIBA or not self._activo("DNS_ASYNC"):
            return fqdns
        from .dns_async import cribar
        try:
            c = cribar(fqdns, self._servidores_dns(), limite_s=limite_s,
                       qps=float(os.getenv("DNS_ASYNC_QPS", "700") or 700))
        except Exception as e:  # noqa: BLE001
            log.info(f"    [i] {source}: criba rápida no disponible ({e}); se resuelve uno a uno")
            return fqdns
        log.debug(f"    [i] {source}: criba de {len(fqdns)} nombres en {c.segundos:.1f} s, "
                  f"{len(c.inexistentes)} descartados, {len(c.sin_respuesta)} sin respuesta")
        return [f for f in fqdns if f not in c.inexistentes]

    def _buscar_vivos(self, labels: List[str], source: str, adivinados: bool = True,
                      tope_s: Optional[float] = None) -> List[Tuple[str, Resolucion]]:
        """Resuelve etiquetas contra el dominio y devuelve las vivas, sin registrarlas.

        Deja en `consulta_pasos[source]` cuántas se pudieron mirar de verdad.

        :param adivinados: los nombres salen de un diccionario. Si no se puede
            saber si su zona tiene comodín, no se dan por buenos. Los que alguien
            ya vio o declaró (histórico, código) sí se conservan.
        :param tope_s: segundos para este paso, si son menos que los de los demás.
        """
        labels = [l for l in dict.fromkeys(labels) if l]
        if not labels:
            return []
        # Tope de tiempo: con el DNS caído, 20.000 nombres a 10 s serían una hora.
        presupuesto = float(os.getenv("DNS_PASO_BUDGET_S", "600") or 600)
        if tope_s is not None:
            presupuesto = min(presupuesto, tope_s)
        limite = time.monotonic() + presupuesto
        pendientes = self._cribar([f"{l}.{self.domain}" for l in labels], source, presupuesto / 2)
        cuenta = {"respondidas": 0, "perdidas": 0, "sin_mirar": 0, "sin_tiempo": 0, "dudosas": 0}
        cerrojo = threading.Lock()

        def _mirar(fqdn: str):
            # Si las 200 primeras se pierden todas, el DNS no va: no se insiste.
            if time.monotonic() > limite:
                clave, res = "sin_tiempo", None
            elif cuenta["perdidas"] >= 200 and not cuenta["respondidas"]:
                clave, res = "sin_mirar", None
            else:
                res = self._resolve_one(fqdn)
                clave = "perdidas" if res.estado == SIN_RESPUESTA else "respondidas"
            if clave != "respondidas":
                with cerrojo:
                    cuenta[clave] += 1
                with self._lock:
                    self._sin_respuesta.add(fqdn)
                return None
            with cerrojo:
                cuenta[clave] += 1
            with self._lock:
                self._sin_respuesta.discard(fqdn)  # pudo fallar en un paso anterior
            if res.estado == NO_EXISTE:
                return None
            comodin = self._bajo_comodin(fqdn, res)
            if comodin is None and adivinados:
                with cerrojo:
                    cuenta["dudosas"] += 1
                return None
            return None if comodin else res

        vivos: List[Tuple[str, Resolucion]] = []
        workers = int(os.getenv("DNS_THREADS", "50") or 50)
        for fqdn, res in run_parallel(_mirar, pendientes, max_workers=max(10, workers), label=source):
            if isinstance(res, Resolucion):
                vivos.append((fqdn, res))
            elif isinstance(res, Exception):
                cuenta["perdidas"] += 1
                self._sin_respuesta.add(fqdn)
        self._anotar_cobertura(source, len(labels), cuenta, adivinados)
        return vivos

    def _anotar_cobertura(self, source: str, total: int, cuenta: Dict[str, int], adivinados: bool) -> None:
        perdidas = cuenta["perdidas"] + cuenta["sin_mirar"]
        # Entre miles de nombres inventados siempre se pierde alguno; entre los
        # que ya se conocían, cada uno cuenta.
        tolerable = max(5, total // 100) if adivinados else 0
        motivos = []
        if perdidas > tolerable:
            motivos.append(f"{perdidas} de {total} consultas DNS sin respuesta: "
                           "resultado incompleto (baja DNS_THREADS o cambia DNS_SERVERS)")
        if cuenta["sin_tiempo"]:
            motivos.append(f"{cuenta['sin_tiempo']} de {total} nombres sin mirar: se agotó el tiempo del paso")
        if cuenta["dudosas"]:
            motivos.append(f"{cuenta['dudosas']} nombres resuelven pero no se pudo descartar un comodín DNS: "
                           "no se cuentan")
        if motivos:
            motivo = "; ".join(motivos)
            self.source_status[source] = motivo
            log.info(f"    [!] {source}: {motivo}")
            self.consulta_pasos[source] = estado.por_cobertura(
                total - perdidas - cuenta["sin_tiempo"] - cuenta["dudosas"], total, motivo)
        else:
            self.source_status.pop(source, None)
            self.consulta_pasos[source] = estado.consulta(
                estado.OK, f"{perdidas} sin respuesta" if perdidas else "", total - perdidas, total)

    def _registrar(self, vivos: List[Tuple[str, Resolucion]], source: str) -> int:
        """Añade los nombres que aún no se conocían. Devuelve cuántos eran NUEVOS."""
        conocidos = self._conocidos()
        nuevos = 0
        for fqdn, res in vivos:
            if fqdn in conocidos:
                continue
            self._add(fqdn, source)
            nuevos += 1
            guardadas = self.resolved_ips.setdefault(fqdn, [])
            guardadas += [ip for ip in res.ips if ip not in guardadas]
        return nuevos

    def _resolve_labels(self, labels: List[str], source: str, adivinados: bool = True,
                        tope_s: Optional[float] = None) -> int:
        """Resuelve etiquetas y registra las vivas. Devuelve cuántos nombres NUEVOS aportó.

        Lo comparten todos los pasos de la segunda pasada: hacen lo mismo
        (resolver y descartar comodines), solo cambia de dónde salen las etiquetas.
        """
        conocidas = self._known_labels()
        return self._registrar(
            self._buscar_vivos([l for l in labels if l not in conocidas], source, adivinados, tope_s), source)

    # ------------------------------------------------------------
    # SEGUNDA PASADA (solo DNS). Cada paso devuelve (candidatos, nuevos).
    # ------------------------------------------------------------
    @staticmethod
    def _activo(var: str) -> bool:
        return os.getenv(var, "1").strip().lower() not in ("0", "false", "no")

    @staticmethod
    def _avisar_tope(paso: str, generados: int, limite: int, variable: str) -> None:
        if generados >= limite:
            log.info(f"    [i] {paso}: se prueban los {limite} candidatos más probables; "
                     f"los demás se quedan fuera (sube {variable})")

    def _labels_de(self, fqdns: List[str], dominio: str) -> List[str]:
        cola = "." + dominio.lower()
        return [f.lower().rstrip(".")[: -len(cola)] for f in fqdns
                if f and f.lower().rstrip(".").endswith(cola)]

    def query_historico(self):
        """Nombres de escaneos anteriores que siguen resolviendo.

        Las fuentes pasivas no son deterministas (crt.sh cae, urlscan olvida…):
        sin esto, un activo podía "desaparecer" una semana solo porque la fuente
        que lo conocía falló ese día.
        """
        labels = self._labels_de(self.historico, self.domain)
        return len(labels), self._resolve_labels(labels, "historico", adivinados=False)

    def query_codigo(self):
        """Nombres declarados en el código de la organización que resuelven."""
        labels = self._labels_de(self.codigo, self.domain)
        nuevos = self._resolve_labels(labels, "github_org", adivinados=False)
        # También se atribuyen a la fuente los que ya se conocían por otra vía.
        cola = "." + self.domain
        conocidos = self._conocidos()
        sin_resolver, sin_comprobar = [], []
        for label in dict.fromkeys(labels):
            fqdn = label + cola
            if fqdn in conocidos:
                with self._lock:
                    self.sources.setdefault(fqdn, set()).add("github_org")
            elif fqdn in self._sin_respuesta:
                # Nadie contestó: decir «declarado y no resuelve» sería inventarlo.
                sin_comprobar.append(fqdn)
            elif self._bajo_comodin(fqdn, Resolucion(NO_EXISTE)) is False:
                sin_resolver.append(fqdn)
        self.codigo_sin_resolver = sorted(sin_resolver)
        self.codigo_sin_comprobar = sorted(sin_comprobar)
        return len(labels), nuevos

    def _resolver_diccionario(self) -> Tuple[int, List[Tuple[str, Resolucion]], float]:
        t0 = time.monotonic()
        labels = self._load_wordlist()
        vivos = self._buscar_vivos(labels, "dns_bruteforce")
        return len(labels), vivos, time.monotonic() - t0

    def query_dns_bruteforce(self):
        """Resuelve el diccionario contra el dominio. Se desactiva con DNS_BRUTEFORCE=0.

        No depende de lo que digan las demás fuentes, así que normalmente ya se
        lanzó a la vez que ellas y aquí solo se recoge.
        """
        if not self._activo("DNS_BRUTEFORCE"):
            return 0, 0
        futuro, self._futuro_diccionario = self._futuro_diccionario, None
        candidatos, vivos, segundos = futuro.result() if futuro else self._resolver_diccionario()
        if futuro:
            log.debug(f"    [i] diccionario: {segundos:.0f} s, a la vez que las fuentes externas")
        return candidatos, self._registrar(vivos, "dns_bruteforce")

    def query_cruce(self):
        """Prueba en este dominio las etiquetas de los dominios hermanos.

        La organización despliega lo mismo bajo varios dominios
        (`blog.ejemplo.com` ↔ `blog.ejemplo.net`), y lo que una fuente
        conoce de uno suele faltar en el otro. Se desactiva con DNS_CRUCE=0.
        """
        if not self._activo("DNS_CRUCE"):
            return 0, 0
        labels: List[str] = []
        for hermano, fqdns in sorted(self.hermanos.items()):
            labels += self._labels_de(fqdns, hermano)
        labels = sorted(set(labels))
        return len(labels), self._resolve_labels(labels, "cruce_dominios")

    def query_plantillas(self):
        """Piezas propias (clientes, proyectos…) × plantillas de nombres de la casa.

        Las piezas salen de TODO lo conocido, hermanos incluidos. Se desactiva
        con DNS_PLANTILLAS=0; el volumen se limita con DNS_PLANTILLAS_MAX.
        """
        if not self._activo("DNS_PLANTILLAS"):
            return 0, 0
        labels = set(self._known_labels())
        for hermano, fqdns in self.hermanos.items():
            labels |= set(self._labels_de(fqdns, hermano))
        limite = int(os.getenv("DNS_PLANTILLAS_MAX", "15000") or 15000)
        candidatos = generate_house_candidates(sorted(labels), limit=limite)
        self._avisar_tope("plantillas", len(candidatos), limite, "DNS_PLANTILLAS_MAX")
        return len(candidatos), self._resolve_labels(candidatos, "plantillas")

    def query_permutations(self):
        """Combina las etiquetas base con marcadores de entorno (apidev, dev-api…).

        Bases: las etiquetas que reportan las fuentes externas (las internas ya
        las cubren las plantillas), las piezas de servicio vistas en cualquier
        nombre (app, api, k8s…) y el catálogo fijo CORE_PERMUTATION_BASES.

        Se llama dos veces: antes de esperar al código de la organización y, ya con
        los nombres que él y los dominios hermanos hayan aportado, solo para las
        combinaciones que falten.

        Se desactiva con DNS_PERMUTATIONS=0; tope DNS_PERMUTATIONS_MAX (12000).
        """
        if not self._activo("DNS_PERMUTATIONS"):
            return 0, 0
        cola = "." + self.domain
        frecuencia: Dict[str, int] = {}
        for sub in self._conocidos():
            if not sub.endswith(cola):
                continue
            partes = [x for x in sub[: -len(cola)].lower().split(".") if x]
            externa = not self.sources.get(sub, set()) <= self.FUENTES_INTERNAS
            for parte in partes:
                if externa and parte not in ENV_MARKERS and len(parte) <= 20:
                    frecuencia[parte] = frecuencia.get(parte, 0) + 1
                for pieza in re.split(r"[-.]", parte):
                    if pieza in HOUSE_STRUCT_TOKENS and pieza not in ENV_MARKERS:
                        frecuencia[pieza] = frecuencia.get(pieza, 0) + 1
        # Desempate alfabético: mismo resultado en cada ejecución.
        bases = [e for e, _ in sorted(frecuencia.items(), key=lambda kv: (-kv[1], kv[0]))]
        bases = list(dict.fromkeys(CORE_PERMUTATION_BASES + bases))
        limite = int(os.getenv("DNS_PERMUTATIONS_MAX", "12000") or 12000)
        candidatos = generate_permutations(bases, limit=limite)
        if not self._permutados:
            self._avisar_tope("permutaciones", len(candidatos), limite, "DNS_PERMUTATIONS_MAX")
        candidatos = [c for c in candidatos if c not in self._permutados]
        self._permutados.update(candidatos)
        return len(candidatos), self._resolve_labels(candidatos, "permutaciones")

    def query_segundo_nivel(self):
        """Etiquetas habituales bajo los subdominios que ya tienen hijos.

        Si existe `app.cliente.dominio`, se prueba `api.cliente`,
        `www.cliente`… El resto de pasos solo mira el primer nivel. Los
        padres con comodín propio se saltan. Se desactiva con DNS_SEGUNDO_NIVEL=0.

        Es un complemento, así que tiene su propio tope (DNS_SEGUNDO_NIVEL_MAX_S): con
        muchas zonas mudas tardaba un minuto. Lo que no da tiempo a mirar se dice.
        """
        if not self._activo("DNS_SEGUNDO_NIVEL"):
            return 0, 0
        padres: Dict[str, Set[str]] = {}
        for label in self._known_labels():
            if "." in label:
                hijo, padre = label.split(".", 1)
                padres.setdefault(padre, set()).add(hijo)
        if not padres:
            return 0, 0
        hijos_vistos = sorted({h for hs in padres.values() for h in hs if len(h) <= 20})
        etiquetas = list(dict.fromkeys(SECOND_LEVEL_LABELS + hijos_vistos))
        tope = int(os.getenv("DNS_SEGUNDO_NIVEL_PADRES", "60") or 60)
        elegidos = sorted(padres, key=lambda p: (-len(padres[p]), p))[:tope]
        if len(padres) > tope:
            log.info(f"    [i] segundo nivel: {len(padres) - tope} subdominios con hijos se quedan fuera "
                     "(sube DNS_SEGUNDO_NIVEL_PADRES)")
        max_s = float(os.getenv("DNS_SEGUNDO_NIVEL_MAX_S", "30") or 30)
        fin = time.monotonic() + max_s
        # En paralelo: de uno en uno, cada zona que no contesta costaba 20 s. Se guarda
        # parte del tiempo para preguntar por los nombres de las que sí contestan.
        comodines = dict(run_parallel(lambda p: self._wildcard_de(f"{p}.{self.domain}"),
                                      elegidos, max_workers=20, label="segundo_nivel", timeout=max_s * 0.7))
        mudos = [p for p in elegidos if p in comodines
                 and (comodines[p] == COMODIN_DESCONOCIDO or isinstance(comodines[p], Exception))]
        sin_tiempo = [p for p in elegidos if p not in comodines]
        candidatos = [f"{e}.{padre}" for padre in elegidos if comodines.get(padre, "") is None
                      for e in etiquetas]
        nuevos = self._resolve_labels(candidatos, "segundo_nivel", tope_s=max(1.0, fin - time.monotonic()))
        motivos = [f"{len(zonas)} de {len(elegidos)} zonas {que}: "
                   + ", ".join(f"{p}.{self.domain}" for p in zonas[:5]) + ("…" if len(zonas) > 5 else "")
                   for zonas, que in ((mudos, "no contestan y no se exploran"),
                                      (sin_tiempo, f"sin mirar al agotarse los {max_s:.0f} s del paso")) if zonas]
        if motivos:
            log.info(f"    [!] segundo nivel: {'; '.join(motivos)}")
            previo = self.source_status.get("segundo_nivel")
            self.source_status["segundo_nivel"] = "; ".join([previo] * bool(previo) + motivos)
            self.consulta_pasos["segundo_nivel"] = estado.por_cobertura(
                len(elegidos) - len(mudos) - len(sin_tiempo), len(elegidos), self.source_status["segundo_nivel"])
        return len(candidatos), nuevos

    def _sumar_tanda(self, paso: str, antes: Optional[Dict], motivo_antes: str) -> None:
        """Junta la cobertura de un paso que va en dos tandas: que la segunda salga bien no
        borra lo que se quedó sin mirar en la primera."""
        if not antes or antes["estado"] == estado.OMITIDO:
            return
        ahora = self.consulta_pasos[paso]
        if ahora["estado"] == estado.OMITIDO:
            self.consulta_pasos[paso] = antes
        else:
            hechas, previstas = (int(antes.get(k) or 0) + int(ahora.get(k) or 0) for k in ("hechas", "previstas"))
            if antes["estado"] == ahora["estado"] == estado.OK:
                self.consulta_pasos[paso] = {**ahora, "hechas": hechas, "previstas": previstas}
            else:
                motivo = "; ".join(dict.fromkeys(c["motivo"] for c in (antes, ahora) if c.get("motivo")))
                junto = estado.NO_COMPROBADO if antes["estado"] == ahora["estado"] == estado.NO_COMPROBADO else estado.PARCIAL
                self.consulta_pasos[paso] = estado.consulta(junto, motivo, hechas, previstas)
        motivos = list(dict.fromkeys(m for m in (motivo_antes, self.source_status.get(paso, "")) if m))
        if motivos:
            self.source_status[paso] = "; ".join(motivos)

    # ------------------------------------------------------------
    # Ejecutar todas las fuentes de subdominios
    # ------------------------------------------------------------
    def discover_subdomains(self) -> None:
        # Fuentes internas (zona DNS, listas): entran antes que nada para que
        # sirvan de semilla a la segunda pasada y pasen la comprobación de actividad.
        for fuente, nombres in self.semillas.items():
            antes = len(self.subdomains)
            self.add_subdomains_from_list(nombres, source=fuente)
            self.source_counts[fuente] = len(self.subdomains) - antes

        sources = {
            "crt.sh": self.query_crtsh,
            "certspotter": self.query_certspotter,
            "hackertarget": self.query_hackertarget,
            "rapiddns": self.query_rapiddns,
            "thc": self.query_thc,
            "otx": self.query_otx,
            "wayback": self.query_wayback,
            "commoncrawl": self.query_commoncrawl,
            "dnsdumpster": self.query_dnsdumpster,
            "subfinder": self.query_subfinder,
            "netlas": self.query_netlas,
            "bevigil": self.query_bevigil,
            "urlscan": self.query_urlscan_search,
            "subdomain.center": self.query_subdomain_center,
            "tls_san": self.query_tls_san,
        }
        # Presupuesto GLOBAL de la primera pasada: una fuente colgada no debe
        # bloquear el descubrimiento. Solo se agota si algo se cuelga (las fuentes
        # rápidas no esperan a nadie), así que puede ser holgado: crt.sh necesita
        # hasta 2 × CRTSH_TIMEOUT. Ajustable con DISCOVERY_BUDGET_S.
        budget = float(os.getenv("DISCOVERY_BUDGET_S", "120"))
        log.info(f"[*] Consultando {len(sources)} fuentes de subdominios en paralelo...")
        # El diccionario no necesita semillas: se resuelve mientras tanto.
        if self._activo("DNS_BRUTEFORCE"):
            aparte = ThreadPoolExecutor(max_workers=1)
            self._futuro_diccionario = aparte.submit(self._resolver_diccionario)
            aparte.shutdown(wait=False)
        counts = run_named_parallel(
            {name: self._con_fuente(name, fn) for name, fn in sources.items()},
            max_workers=len(sources), timeout=budget,
        )
        caidas = 0
        for name in sources:
            count = counts.get(name)
            motivo = self.source_status.get(name)
            if isinstance(count, dict):  # excepción o presupuesto agotado
                motivo = (f"no terminó en {budget:.0f} s" if count.get("status") == "timeout"
                          else count.get("message", "error"))
                self.source_status[name] = motivo
                if count.get("status") == "timeout":
                    self._fuera_de_plazo.add(name)
            # Se cuenta lo que la fuente REPORTA, no lo que aporta de nuevo: con
            # las listas internas cargadas antes, casi nada es "nuevo" y todas
            # las fuentes parecían vacías.
            with self._lock:
                count = sum(1 for fuentes in self.sources.values() if name in fuentes)
            self.source_counts[name] = count
            parcial = self.source_partial.get(name) or motivo
            if motivo and not count:
                caidas += 1
                log.info(f"    [!] {name}: NO DISPONIBLE — {motivo}")
            elif parcial:
                log.info(f"    [+] {name}: {count} nombres (respuesta PARCIAL: {parcial})")
            else:
                log.info(f"    [+] {name}: {count} nombres")
        log.info(f"    [=] Subdominios únicos tras combinar fuentes: {len(self.subdomains)}"
                 + (f"  ({caidas} fuente(s) no disponibles)" if caidas else ""))

        # Segunda pasada: va aparte porque usa de semilla todo lo anterior. Primero lo que
        # no necesita GitHub: el código y los dominios hermanos esperan a que acabe su
        # búsqueda, que tarda minutos, y mientras tanto se va adelantando el resto.
        pasos = (
            ("historico", "histórico de escaneos", self.query_historico),
            ("dns_bruteforce", "fuerza bruta DNS", self.query_dns_bruteforce),
            ("permutaciones", "permutaciones de entorno", self.query_permutations),
            ("github_org", "código de la organización (GitHub)", self.query_codigo),
            ("cruce_dominios", "cruce con dominios hermanos", self.query_cruce),
            ("plantillas", "plantillas de la casa", self.query_plantillas),
            ("permutaciones", "permutaciones con lo recién encontrado", self.query_permutations),
            ("segundo_nivel", "segundo nivel", self.query_segundo_nivel),
        )
        log.info("[*] Segunda pasada (solo resolución DNS)...")
        for clave, titulo, fn in pasos:
            t0 = time.time()
            previa = self.consulta_pasos.pop(clave, None), self.source_status.pop(clave, "")
            try:
                candidatos, nuevos = fn()
            except Exception as e:  # noqa: BLE001
                motivo = motivo_de_red(e, 200)
                self.source_status[clave] = f"error: {motivo}"
                self.consulta_pasos[clave] = estado.consulta(estado.NO_COMPROBADO, f"error: {motivo}")
                self._sumar_tanda(clave, *previa)
                log.info(f"    [!] {titulo}: error — {motivo}")
                continue
            self.source_counts[clave] = self.source_counts.get(clave, 0) + nuevos
            self.consulta_pasos.setdefault(clave, estado.consulta(
                estado.OMITIDO, "todos los candidatos se conocían ya" if candidatos else "sin candidatos o desactivado"))
            self._sumar_tanda(clave, *previa)
            if candidatos:
                log.info(f"    [+] {titulo}: {nuevos} nuevos de {candidatos} candidatos "
                         f"({time.time() - t0:.0f} s)")
        for zona, ips in sorted(self.wildcards.items()):
            log.info(f"    [!] Comodín DNS en *.{zona} → {', '.join(ips) or 'destino inexistente'} "
                     "(sus nombres no se cuentan como activos; revisar si el comodín hace falta)")
        # A partir de aquí otros módulos recorren los resultados: una fuente que
        # siga viva fuera de plazo ya no puede tocarlos.
        with self._lock:
            self._cerrado = True
        log.info(f"    [=] Subdominios únicos totales: {len(self.subdomains)}")

    # ------------------------------------------------------------
    # Consulta de registros DNS (tipos en paralelo)
    # ------------------------------------------------------------
    def query_dns_records(self) -> Dict:
        log.info(f"[*] Consultando registros DNS de {self.domain}")
        record_types = ["A", "AAAA", "MX", "TXT", "NS", "SOA", "CNAME"]

        def _resolve(rtype):
            motivo = "sin respuesta"
            for publico in (False, True):  # primero el DNS del sistema, luego DNS_SERVERS
                try:
                    # Resolver propio por hilo (dnspython no garantiza thread-safety al compartir)
                    resolver = self._make_resolver() if publico else dns.resolver.Resolver()
                    resolver.timeout = 5
                    resolver.lifetime = 5
                    return [str(r) for r in resolver.resolve(self.domain, rtype)], ""
                except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                    return [], ""
                except Exception as e:  # noqa: BLE001
                    motivo = type(e).__name__
            return [], motivo

        for rtype, res in run_parallel(_resolve, record_types, max_workers=7):
            values, fallo = res if isinstance(res, tuple) else ([], type(res).__name__)
            self.dns_records[rtype] = values
            if fallo:
                # Una lista vacía por un timeout no significa que no haya registros.
                self.dns_records_fallidos[rtype] = fallo
                log.info(f"    [!] {rtype}: SIN COMPROBAR ({fallo})")
            elif values:
                log.info(f"    [+] {rtype}: {len(values)} registros")
        return self.dns_records

    # ------------------------------------------------------------
    # WHOIS
    # ------------------------------------------------------------
    @staticmethod
    def _fechas_whois(valor) -> str:
        """Una fecha o varias (registro y registrador dan la suya, y no siempre a la misma hora)."""
        valores = valor if isinstance(valor, (list, tuple)) else [valor]
        return ", ".join(dict.fromkeys(v.strftime("%Y-%m-%d") if hasattr(v, "strftime") else str(v)
                                       for v in valores if v)) or "No disponible"

    def query_whois(self) -> Dict:
        log.info(f"[*] Consultando WHOIS de {self.domain}")
        try:
            import whois  # import local: librería opcional

            w = whois.whois(self.domain)
            servidores = w.name_servers or []
            if isinstance(servidores, str):  # con un solo servidor no viene en lista
                servidores = servidores.split()
            if not (w.registrar or w.creation_date or w.expiration_date or servidores):
                return self._registro_por_rdap("el servidor WHOIS no devolvió datos")
            return {
                "consulta": estado.consulta(estado.OK),
                "registrar": str(w.registrar) if w.registrar else "No disponible",
                "creation_date": self._fechas_whois(w.creation_date),
                "expiration_date": self._fechas_whois(w.expiration_date),
                "name_servers": sorted({str(n) for n in servidores}),
                "emails": w.emails if getattr(w, "emails", None) else [],
            }
        except Exception as e:  # noqa: BLE001
            log.debug(f"    [!] Error en WHOIS: {ocultar_secretos(e)}")
            return self._registro_por_rdap(motivo_de_red(e))

    def _registro_por_rdap(self, motivo: str) -> Dict:
        """El WHOIS usa el puerto 43, que muchas redes cierran. RDAP da lo mismo por HTTPS."""
        from . import rdap
        from .dominios_parecidos import separar
        try:
            return {"consulta": estado.consulta(estado.OK), "fuente": "RDAP", **rdap.consultar(".".join(separar(self.domain)))}
        except Exception as e:  # noqa: BLE001
            causa = f"WHOIS: {motivo}; RDAP: {motivo_de_red(e)}"
            log.debug(f"    [!] {causa}")
            return {"error": causa, "consulta": estado.consulta(estado.NO_COMPROBADO, causa)}

    # ------------------------------------------------------------
    # Añadir subdominios desde fuentes externas (ej. threat_intel)
    # ------------------------------------------------------------
    def add_subdomains_from_list(self, new_subdomains: list, source: str = "external") -> None:
        if not new_subdomains:
            return
        for sub in new_subdomains:
            self._add(sub, source)

    # ------------------------------------------------------------
    # Flujo completo de descubrimiento
    # ------------------------------------------------------------
    def _resumen_fuentes(self) -> Dict[str, Dict]:
        """Bloque «consulta» de cada fuente externa y de cada paso de resolución."""
        out: Dict[str, Dict] = {}
        for fuente, nombres in self.source_counts.items():
            if fuente in self.semillas:
                continue
            motivo = self.source_status.get(fuente, "")
            parcial = self.source_partial.get(fuente, "")
            if fuente in self.consulta_pasos:
                out[fuente] = self.consulta_pasos[fuente]
            elif motivo.startswith(("sin clave", "no instalado")):
                out[fuente] = estado.consulta(estado.NO_CONFIGURADO, motivo)
            elif motivo and not nombres:
                out[fuente] = estado.consulta(estado.NO_COMPROBADO, motivo)
            elif motivo or parcial:
                out[fuente] = estado.consulta(estado.PARCIAL, motivo or parcial)
            else:
                out[fuente] = estado.consulta(estado.OK)
        # Un paso que falló entero no llega a tener recuento.
        for paso, con in self.consulta_pasos.items():
            out.setdefault(paso, con)
        return out

    @staticmethod
    def _consulta_global(por_fuente: Dict[str, Dict]) -> Dict:
        previstas = {f: c for f, c in por_fuente.items()
                     if c["estado"] not in (estado.NO_CONFIGURADO, estado.OMITIDO)}
        bien = [f for f, c in previstas.items() if c["estado"] == estado.OK]
        mal = sorted(set(previstas) - set(bien))
        con = estado.por_cobertura(len(bien), len(previstas),
                                   "sin respuesta completa de: " + ", ".join(mal) if mal else "")
        if con["estado"] == estado.NO_COMPROBADO and any(
                c["estado"] == estado.PARCIAL for c in previstas.values()):
            con["estado"] = estado.PARCIAL
        return con

    def _fuentes_a_cero(self) -> List[Dict]:
        """Fuentes que llevan varios escaneos seguidos sin aportar un nombre.

        Una fuente rota que contesta «bien» y vacía no deja ningún error: lo
        único que la delata es que nunca trae nada. Puede ser normal en un
        dominio pequeño, por eso se menciona y no se da por avería.
        """
        ruta = self._ruta_estado("fuentes")
        if not ruta:
            return []
        memoria = self._leer_estado(ruta)
        hoy = time.strftime("%Y-%m-%d")
        for fuente, nombres in self.source_counts.items():
            if fuente in self.semillas or fuente in self.consulta_pasos:
                continue
            if self.source_status.get(fuente, "").startswith(("sin clave", "no instalado")):
                memoria.pop(fuente, None)
                continue
            ficha = memoria.get(fuente) if isinstance(memoria.get(fuente), dict) else {}
            if nombres:
                memoria[fuente] = {"a_cero": 0, "ultima_con_datos": hoy}
            else:
                memoria[fuente] = {"a_cero": int(ficha.get("a_cero") or 0) + 1,
                                   "ultima_con_datos": ficha.get("ultima_con_datos", "")}
        self._guardar_estado(ruta, memoria)
        lista = [{"fuente": f, "escaneos": d["a_cero"], "ultima_con_datos": d.get("ultima_con_datos", "")}
                 for f, d in sorted(memoria.items())
                 if isinstance(d, dict) and f in self.source_counts and d.get("a_cero", 0) >= _ESCANEOS_A_CERO]
        if lista:
            log.info("    [i] Fuentes que no aportan nada desde hace varios escaneos (¿averiadas?): "
                     + ", ".join(f"{x['fuente']} ({x['escaneos']})" for x in lista))
        return lista

    def _correo_dns(self) -> Dict:
        if not self._activo("CORREO_DNS"):
            return {"consulta": estado.consulta(estado.OMITIDO, "CORREO_DNS=0")}
        from .correo_dns import analizar_correo_dns
        return analizar_correo_dns(self.domain)

    def run_ligero(self, motivo: str) -> Dict:
        """Modo ligero: confirma en el DNS los nombres que ya se conocen (zona, listas,
        histórico y código) y nada más. Ni fuentes externas ni diccionario: aquí no puede
        salir un nombre que nadie conociera, y `motivo` lo deja dicho en la «consulta»: el
        número de subdominios sale como un mínimo.
        """
        for fuente, nombres in self.semillas.items():
            antes = len(self.subdomains)
            self.add_subdomains_from_list(nombres, source=fuente)
            self.source_counts[fuente] = len(self.subdomains) - antes
        for clave, fn in (("historico", self.query_historico), ("github_org", self.query_codigo)):
            try:
                self.source_counts[clave] = fn()[1]
                self.consulta_pasos.setdefault(clave, estado.consulta(estado.OMITIDO, "sin candidatos"))
            except Exception as e:  # noqa: BLE001
                self.source_status[clave] = f"error: {motivo_de_red(e, 200)}"
                self.consulta_pasos[clave] = estado.consulta(estado.NO_COMPROBADO, self.source_status[clave])
        omitido = estado.consulta(estado.OMITIDO, "modo ligero")
        por_fuente = self._resumen_fuentes()
        self.query_dns_records()
        # Un nombre conocido que hoy no sale pero cuya zona tiene comodín no se ha dado de
        # baja: contesta igual que cualquier inventado y no se puede distinguir.
        dudosos = self._historicos_bajo_comodin()
        return {
            "consulta": estado.consulta(estado.PARCIAL, "; ".join(
                [motivo, *(f"{f}: {m}" for f, m in sorted(self.source_status.items()))])),
            "consulta_fuentes": por_fuente,
            "domain": self.domain,
            "subdomains": sorted(self.subdomains),
            "total_subdomains": len(self.subdomains),
            "subdomain_sources": {k: sorted(v) for k, v in self.sources.items()},
            "resolved_ips": {k: sorted(set(v)) for k, v in self.resolved_ips.items()},
            "source_status": dict(self.source_status),
            "source_counts": dict(self.source_counts),
            "source_partial": {},
            "dns_wildcards": dict(self.wildcards),
            "github_org_sin_resolver": list(self.codigo_sin_resolver),
            "github_org_sin_comprobar": list(self.codigo_sin_comprobar),
            "historico_sin_comprobar": sorted(((set(self.historico) & self._sin_respuesta) | dudosos) - self.subdomains),
            "dns_records": self.dns_records,
            "dns_records_fallidos": dict(self.dns_records_fallidos),
            "whois": {"consulta": omitido},
            "correo_dns": {"consulta": omitido},
            "certificados_ct": {"consulta": omitido},
            "activos": {},
        }

    def run_all(self, verificar_actividad: bool = True, active_ports=(80, 443)) -> Dict:
        # Subdominios (paralelo) y, a la vez, DNS + WHOIS
        meta = run_named_parallel(
            {
                "subdomains": self.discover_subdomains,
                "dns": self.query_dns_records,
                "whois": self.query_whois,
                "correo": self._correo_dns,
            },
            max_workers=4,
        )
        roto = meta.get("subdomains")
        if isinstance(roto, dict) and roto.get("status") == "error":
            # Antes se perdía en silencio y el informe salía con 0 subdominios.
            log.warning(f"[!] El descubrimiento de subdominios falló a medias: {roto.get('message')}")
            self.consulta_pasos["descubrimiento"] = estado.consulta(
                estado.NO_COMPROBADO, f"error: {roto.get('message')}")
        correo = meta.get("correo") or {}
        if correo.get("status") == "error":
            correo = {"consulta": estado.consulta(estado.NO_COMPROBADO, str(correo.get("message")))}
        whois_data = meta.get("whois", {})
        if isinstance(whois_data, dict) and whois_data.get("status") == "error":
            whois_data = {"error": whois_data.get("message", "desconocido"),
                          "consulta": estado.consulta(estado.NO_COMPROBADO, "error en WHOIS")}

        # Verificación de actividad (ICMP + TCP) concurrente
        activos_info = {}
        if verificar_actividad and self.subdomains:
            checker = ActiveChecker(threads=self.threads)
            hosts = sorted(self.subdomains) + [self.domain]
            resultados = checker.check_multiple_hosts(hosts, ports=active_ports)
            resumen = checker.generar_resumen(resultados)

            log.info(
                f"    [=] Activos: {resumen['activos']}/{resumen['total_hosts']} "
                f"(ICMP: {resumen['detectados_por_icmp']}, TCP: {resumen['detectados_por_tcp']})"
            )
            activos_info = {"resumen": resumen, "resultados_detallados": resultados}

        por_fuente = self._resumen_fuentes()
        n_reg = len(self.dns_records)
        return {
            "consulta": self._consulta_global(por_fuente),
            "consulta_fuentes": por_fuente,
            "domain": self.domain,
            "subdomains": sorted(self.subdomains),
            "total_subdomains": len(self.subdomains),
            "subdomain_sources": {k: sorted(v) for k, v in self.sources.items()},
            "resolved_ips": {k: sorted(set(v)) for k, v in self.resolved_ips.items()},
            # Estado de las fuentes: {fuente: motivo} de las que NO respondieron
            # y nombres nuevos que aportó cada una (claves aditivas).
            "source_status": dict(self.source_status),
            "source_counts": dict(self.source_counts),
            # Fuentes que respondieron solo en parte y las que nunca traen nada.
            "source_partial": dict(self.source_partial),
            "fuentes_a_cero": self._fuentes_a_cero(),
            # Comodines del dominio y de sus subzonas: {zona: [ips]}.
            "dns_wildcards": dict(self.wildcards),
            # Declarados en el código de la organización pero sin resolución DNS.
            "github_org_sin_resolver": list(self.codigo_sin_resolver),
            "github_org_sin_comprobar": list(self.codigo_sin_comprobar),
            # Vistos en otros escaneos y sin respuesta del DNS hoy: no son bajas.
            "historico_sin_comprobar": sorted(((set(self.historico) & self._sin_respuesta)
                                               | self._historicos_bajo_comodin()) - self.subdomains),
            "certificados_ct": self.certificados_ct,
            "correo_dns": correo,
            "dns_records": self.dns_records,
            "dns_records_fallidos": dict(self.dns_records_fallidos),
            "consulta_dns_records": estado.por_cobertura(
                n_reg - len(self.dns_records_fallidos), n_reg,
                "sin respuesta en: " + ", ".join(sorted(self.dns_records_fallidos))
                if self.dns_records_fallidos else ""),
            "whois": whois_data,
            "activos": activos_info,
        }
