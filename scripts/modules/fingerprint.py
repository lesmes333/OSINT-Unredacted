#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Módulo de fingerprinting tecnológico usando wappalyzer-next dentro de Docker.

Cómo trabaja:
- Detecta el directorio wappalyzer-next y comprueba que Docker responda.
- Sondea cada URL con una petición HTTP: descarta las que no contestan y AGRUPA
  los nombres que sirven exactamente la misma aplicación (misma IP, cabeceras y
  cuerpo). Se analiza un representante y el resultado se copia al resto con la
  marca «igual_que».
- Analiza los representantes en LOTES pequeños, cada uno con su tiempo. Lo que
  termina se conserva aunque el resto se atasque, y lo que no se pudo analizar se
  devuelve con su motivo: nunca se presenta como «0 tecnologías».
- Separa lo que se deduce del DNS del dominio (correo, nube) de lo que sirve
  cada host.
"""

import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import time
import uuid
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from . import ajustes_locales, estado, hosting
from .dominios_parecidos import separar
from .utils import get_logger, ocultar_secretos, run_parallel, trozos

log = get_logger()

# ---------------------------------------------------------------------------
# Rendimiento (medido con 2 CPU):
#
#   · «fast» y «balanced» NO abren navegador: piden la página con requests y pasan
#     unas 7.000 reglas en Python («balanced» descarga además los .js, el DNS y
#     robots.txt). Es cálculo en un solo núcleo: subir los hilos no lo acelera, y
#     la memoria no es el límite. El tiempo depende del tamaño del JavaScript.
#     Solo «full» abre Chromium.
#   · Un host tarda de media unos 12 s. Un contenedor tarda unos 3 s en arrancar.
#   · wappalyzer-next pide las páginas SIN límite de tiempo y entrega el JSON al
#     final: una sola web que no cierra la conexión dejaba el lote entero sin
#     resultado. De ahí los lotes pequeños y el lanzador propio (_LANZADOR).
#
# Todo ajustable por variable de entorno sin tocar código.
# ---------------------------------------------------------------------------
def _int_env(name: str, default: int, minimum: int = 1) -> int:
    try:
        return max(minimum, int(os.getenv(name, str(default))))
    except (ValueError, TypeError):
        return default

# Tiempo de un lote: arranque + margen por URL.
FP_BATCH_BASE_S = _int_env("FP_BATCH_BASE_S", 30, 10)
FP_BATCH_PER_URL_S = _int_env("FP_BATCH_PER_URL_S", 16, 2)
# Tope de TODA la fase, sumando lotes y reintentos.
FP_BATCH_MAX_S = _int_env("FP_BATCH_MAX_S", 600, 60)
# URLs por contenedor.
FP_BATCH_SIZE = _int_env("FP_BATCH_SIZE", 4, 1)
# Margen para el reintento en solitario de una URL que no terminó en su lote.
FP_RETRY_URL_S = _int_env("FP_RETRY_URL_S", 180, 30)
# Hilos dentro del contenedor. Sirven para no esperar a la red de uno en uno, no
# para ir más rápido calculando. En modo «full» son navegadores (~0,5 GB cada uno).
FP_WORKERS = _int_env("FP_WORKERS", 4, 1)
# fast (solo la portada) | balanced (portada + .js + DNS + robots) | full (Chromium).
FP_SCAN_TYPE = os.getenv("FP_SCAN_TYPE", "balanced").strip().lower()
if FP_SCAN_TYPE not in ("fast", "balanced", "full"):
    FP_SCAN_TYPE = "balanced"
# Tiempo del sondeo HTTP por host (segundos), cuántos hosts se sondean como mucho
# y presupuesto de todo el sondeo.
FP_PROBE_TIMEOUT_S = _int_env("FP_PROBE_TIMEOUT_S", 4, 1)
FP_PROBE_MAX = _int_env("FP_PROBE_MAX", 400, 1)
FP_PROBE_BUDGET_S = _int_env("FP_PROBE_BUDGET_S", 120, 10)
# Compatibilidad: suelo del tiempo de un lote si alguien lo fijó en su .env.
FP_URL_TIMEOUT_S = _int_env("FP_URL_TIMEOUT_S", 25, 5)
# Por debajo de esto no compensa arrancar otro contenedor.
_MINIMO_LOTE_S = 20
_BYTES_SONDEO = 1_000_000

# Códigos con los que contesta un WAF o un límite de peticiones en lugar de la web: lo que
# llega es su página de bloqueo, no la aplicación.
_HTTP_BLOQUEO = {403, 406, 429, 451, 503}
# A partir de cuántas tecnologías extraña que el dominio pase a no tener ninguna.
_MUCHAS_TECNOLOGIAS = 20

# Patrones de subdominios poco interesantes para fingerprinting (CDNs, assets, etc.).
# Los que acaban en punto se comparan con una etiqueta entera del nombre.
DEFAULT_EXCLUDE = [
    "cdn.", "static.", "assets.", "img.", "media.",
    *ajustes_locales.lista("excluir_de_tecnologias"),
]

# ---------------------------------------------------------------------------
# Lanzador que se ejecuta DENTRO del contenedor (python -c). Usa las mismas
# funciones de wappalyzer-next, sin modificar su código, y añade lo que le falta:
#   · emite cada URL en cuanto termina, así que lo hecho no se pierde;
#   · pone tiempo a cada petición y se apaga solo al cumplir el plazo, aunque
#     quien lo lanzó haya muerto (no quedan contenedores huérfanos);
#   · distingue «no contestó» de «no se detectó nada»;
#   · mira el DNS del dominio UNA vez y aparte, diciendo qué registro coincidió;
#   · no descarga dos veces cada .js y evita recompilar las reglas.
# ---------------------------------------------------------------------------
_MARCA = "@@FP@@"
_LANZADOR = r"""
import json, os, sys, threading
P = json.loads(sys.argv[1])
cerrojo = threading.Lock()

def emite(**d):
    with cerrojo:
        sys.stdout.write("\n@@FP@@" + json.dumps(d) + "\n")
        sys.stdout.flush()

def plazo():
    emite(tipo="plazo")
    os._exit(0)

reloj = threading.Timer(P["plazo"], plazo)
reloj.daemon = True
reloj.start()
try:
    import concurrent.futures, re
    import tldextract
    import wappalyzer.core.analyzer as an
    import wappalyzer.core.matcher as ma
    import wappalyzer.core.requester as rq
    import wappalyzer.parsers.robots as ro
    from wappalyzer.core.config import tech_db
    pedir, consultar_dns, coincide = rq.get_response, an.get_dns, ma.match
    an.analyze_from_response, an.get_response, ro.get_response
except Exception as e:
    emite(tipo="incompatible", error=repr(e)[:300])
    os._exit(97)

re._MAXCACHE = 50000
guardados = {}

def pide(url, cookie=None, **kw):
    kw.setdefault("timeout", (10, P["http"]))
    if not (url.endswith(".js") or ".js?" in url):
        return pedir(url, cookie, **kw)
    with cerrojo:
        hueco = guardados.setdefault(url, {"c": threading.Lock()})
    with hueco["c"]:
        if "r" not in hueco:
            r = pedir(url, cookie, **kw)
            if r is not None:
                r.encoding = r.encoding or "utf-8"
                if r.headers.get("Content-Type", "").lower().startswith(("text/javascript", "application/x-javascript")):
                    r.headers["Content-Type"] = "application/javascript"
            hueco["r"] = r
    return hueco["r"]

rq.get_response = an.get_response = ro.get_response = pide
an.get_dns = lambda dominio: {}

def servicios(dominio):
    try:
        registros = consultar_dns(dominio)
        if not any(registros.values()):
            return emite(tipo="dns", dominio=dominio, error="sin respuesta DNS")
        vistos = []
        for nombre, regla in tech_db.items():
            for clase, patron in (regla.get("dns") or {}).items():
                for valor in registros.get(clase) or []:
                    if patron == "" or coincide(patron, valor)[0]:
                        vistos.append({"tecnologia": nombre, "registro": clase, "valor": valor[:120]})
        emite(tipo="dns", dominio=dominio, coincidencias=vistos)
    except Exception as e:
        emite(tipo="dns", dominio=dominio, error=repr(e)[:200])

def analiza(url):
    try:
        r = pide(url)
        if r is None:
            return emite(tipo="fallo", url=url, error="no contestó dentro del contenedor")
        t = an.analyze_from_response(r, P["modo"])
        emite(tipo="url", url=url, final=r.url, http=r.status_code, tecnologias={
            k: {"version": v.get("version", ""), "confidence": v.get("confidence", 100)} for k, v in t.items()})
    except Exception as e:
        emite(tipo="fallo", url=url, error=repr(e)[:200])

if P["modo"] != "fast":
    dominios = set()
    for u in P["urls"]:
        x = tldextract.extract(u)
        if x.domain and x.suffix:
            dominios.add(x.domain + "." + x.suffix)
    for d in sorted(dominios):
        servicios(d)
with concurrent.futures.ThreadPoolExecutor(max_workers=P["hilos"]) as ex:
    list(ex.map(analiza, P["urls"]))
emite(tipo="fin")
os._exit(0)
"""


# ---------------------------------------------------------------------------
# Selección y agrupación de hosts
# ---------------------------------------------------------------------------
def _host(url: str) -> str:
    return (urlsplit(url if "//" in url else f"//{url}").hostname or "").lower()


def huella_inventario(activo: Dict) -> Optional[Tuple]:
    """Lo que el inventario sabe de la portada de un host, o None si no la sondeó.

    Dos hosts con la misma huella PARECEN la misma aplicación. Sirve para ordenar;
    para copiar resultados se exige además que el cuerpo sea idéntico.
    """
    sondas = {}
    for h in activo.get("http") or []:
        if isinstance(h, dict):
            m = re.search(r":(\d+)/?$", str(h.get("url") or ""))
            sondas[int(m.group(1)) if m else 0] = h
    h = sondas.get(443) or sondas.get(80)
    if not h:
        return None
    host = str(activo.get("host") or "")
    return (tuple(sorted(activo.get("ips") or [])), h.get("status"), h.get("titulo") or "",
            h.get("server") or "", h.get("powered_by") or "", h.get("longitud"),
            str(h.get("redirect") or "").replace(host, "{host}"))


def ordenar_hosts(domain: str, subdomains: List[str], inventario: Dict = None) -> List[str]:
    """Hosts a analizar, por orden de interés.

    El apex va primero (suele ser el sitio más rico en tecnologías). Con el
    inventario delante se eligen los hosts que SÍ sirven web: antes se cogían
    los primeros por orden alfabético y, con listas internas llenas de nombres
    que ya no resuelven, llegó a analizarse 1 solo host. Una IP con cien nombres
    suele servir la misma aplicación: primero un host por IP, luego los que
    muestran una portada distinta y al final los que repiten.
    """
    hosts = list(dict.fromkeys([domain] + [s for s in subdomains if not s.startswith("*.")]))
    activos = [a for a in ((inventario or {}).get("activos") or [])
               if isinstance(a, dict) and not a.get("es_tercero")]
    if not activos:
        return hosts
    estados = {a.get("host"): a.get("estado_web") for a in activos}
    orden = {"ok": 0, "restringido": 1, "redirige": 2, "solo_http": 3, "sin_contenido": 4, "caido": 5}
    vivos = [h for h in hosts if h == domain or estados.get(h) in orden]
    vivos.sort(key=lambda h: (h != domain, orden.get(estados.get(h), 9)))
    ips = {a.get("host"): tuple(sorted(a.get("ips") or [])) for a in activos}
    huellas = {a.get("host"): huella_inventario(a) for a in activos}
    vistos_ip, vistas, primeros, distintos, resto = set(), set(), [], [], []
    for h in vivos:
        clave, huella = ips.get(h) or (h,), huellas.get(h)
        if clave not in vistos_ip:
            primeros.append(h)
        elif huella is not None and huella not in vistas:
            distintos.append(h)       # otra aplicación en una IP ya elegida
        else:
            resto.append(h)
        vistos_ip.add(clave)
        vistas.add(huella)
    return primeros + distintos + resto


def _agrupar(sondas: Dict[str, Dict]) -> List[List[str]]:
    """Agrupa las URLs que sirven la misma aplicación, respetando el orden.

    Criterio conservador: si algo difiere (IP, código, cabeceras, ruta final o un
    solo byte del cuerpo) se analizan aparte. Dos nombres que redirigen a la MISMA
    dirección final son la misma web aunque sus IP no coincidan.
    """
    grupos: Dict[Tuple, List[str]] = {}
    for url, s in sondas.items():
        comun = (s["status"], s["cuerpo"], s["cabeceras"])
        if _host(s["final"]) != _host(url):
            clave = ("destino", s["final"]) + comun
        elif s["ips"]:
            clave = ("ip", s["ips"], urlsplit(s["final"]).scheme, urlsplit(s["final"]).path or "/") + comun
        else:
            clave = ("sola", url)
        grupos.setdefault(clave, []).append(url)
    return list(grupos.values())


# Cabeceras que cambian entre dos peticiones a la misma aplicación.
_CABECERAS_VARIABLES = {
    "date", "age", "etag", "expires", "last-modified", "content-length", "content-encoding", "connection",
    "keep-alive", "transfer-encoding", "via", "alt-svc", "vary", "cf-ray", "x-cache", "x-cache-hits",
    "x-served-by", "x-timer", "x-request-id", "x-amz-cf-id", "x-amz-cf-pop",
}


# Un registro TXT de verificación prueba que el dominio se dio de alta en un
# servicio, no que su correo esté allí: hace falta el MX (o el SPF redirigido).
def _servicio_dns_valido(tecnologia: str, evidencias: List[Dict]) -> bool:
    if tecnologia == "Apple iCloud Mail":
        return any(e.get("registro") == "MX" or "icloud.com" in str(e.get("valor") or "").lower()
                   for e in evidencias)
    return True


def revisar_caida(threat: Dict, anteriores: List[Dict]) -> Dict:
    """¿El dominio ha pasado de muchas tecnologías a ninguna? Devuelve {antes, fecha} o {}.

    Las webs contestaron, pero un cero así casi siempre es una página de bloqueo servida
    con un 200. En ese caso se quita el «comprobado» a las tecnologías y a sus CVE, para
    que nadie lea ese cero como una buena noticia. `anteriores`: informes previos, del más
    reciente al más antiguo; cuenta el último que detectó algo.
    """
    fp = threat.get("fingerprinting") or {}
    if fp.get("results") or not fp.get("urls_scanned") or not estado.comprobado(fp):
        return {}
    for d in anteriores:
        antes = len(((d.get("threat_intel") or {}).get("fingerprinting") or {}).get("results") or [])
        if not antes:
            continue
        if antes < _MUCHAS_TECNOLOGIAS:
            break
        fecha = str(d.get("timestamp") or "")[:10]
        motivo = f"0 tecnologías donde el {fecha} había {antes}: puede ser una página de bloqueo"
        fp["consulta"] = estado.consulta(estado.NO_COMPROBADO, motivo)
        vu = threat.get("vulnerabilities")
        if estado.comprobado(vu):
            vu["consulta"] = estado.consulta(estado.PARCIAL, "no se pudieron detectar las tecnologías de las webs")
        return {"antes": antes, "fecha": fecha}
    return {}


def _en_red_local(host: str) -> bool:
    try:
        return any(not hosting.ip_publica(i[4][0]) for i in socket.getaddrinfo(host, None))
    except (OSError, UnicodeError):
        return False


def _sin_red_local(resp, **_kw) -> None:
    """Corta la redirección que lleva de una web de Internet a la red de quien lanza el análisis:
    una web ajena no puede hacer peticiones ahí dentro. requests la llama antes de seguir cada salto."""
    if not resp.is_redirect:
        return
    de = urlsplit(resp.url).hostname or ""
    a = urlsplit(urljoin(resp.url, resp.headers["Location"])).hostname or ""
    if a != de and _en_red_local(a) and not _en_red_local(de):
        del resp.headers["Location"]


class Fingerprinter:
    def __init__(self, wappalyzer_dir: str = None, threads: int = 4):
        self.threads = threads
        # Hilos dentro del contenedor (navegadores solo en modo «full»).
        # No confundir con args.threads (concurrencia del resto del pipeline).
        self.workers = FP_WORKERS
        self.docker_ok = self._docker_available()

        if wappalyzer_dir is None:
            base = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            posibles = [
                os.path.join(base, "scripts", "wappalyzer-next"),
                os.path.join(base, "wappalyzer-next"),
            ]
            self.wappalyzer_dir = next((p for p in posibles if os.path.isdir(p)), None)
        else:
            self.wappalyzer_dir = wappalyzer_dir if os.path.isdir(wappalyzer_dir) else None

    @staticmethod
    def _docker_available() -> bool:
        if shutil.which("docker") is None:
            return False
        try:
            r = subprocess.run(["docker", "info"], capture_output=True, text=True, timeout=10)
            return r.returncode == 0
        except Exception:  # noqa: BLE001
            return False

    def is_ready(self) -> bool:
        return self.docker_ok and self.wappalyzer_dir is not None

    # ------------------------------------------------------------------
    # Sondeo previo
    # ------------------------------------------------------------------
    @staticmethod
    def _sondear_url(url: str, ips: Tuple = (), timeout: float = FP_PROBE_TIMEOUT_S) -> Optional[Dict]:
        """Pide la portada y devuelve lo necesario para reconocer la aplicación.

        Vale cualquier respuesta, también 403 o 503: el servidor existe. Si el
        443 no contesta se prueba el 80, porque hay hosts que solo sirven HTTP.
        """
        import requests
        import urllib3
        urllib3.disable_warnings()

        host = _host(url)
        candidatas = [url] + (["http://" + url[len("https://"):]] if url.startswith("https://") else [])
        for u in candidatas:
            try:
                with requests.get(u, timeout=timeout, allow_redirects=True, stream=True, verify=False,
                                  headers={"User-Agent": "Mozilla/5.0"}, hooks={"response": _sin_red_local}) as r:
                    cuerpo, tope = b"", time.monotonic() + timeout * 3
                    for trozo in trozos(r):
                        cuerpo += trozo
                        if len(cuerpo) >= _BYTES_SONDEO or time.monotonic() > tope:
                            break
                    cab = {k.lower(): v for k, v in r.headers.items()}
                    final, status = r.url, r.status_code
                    cookies = tuple(sorted(c.name for c in r.cookies))
            except Exception:  # noqa: BLE001
                continue
            if not ips:
                try:
                    ips = tuple(sorted({i[4][0] for i in socket.getaddrinfo(host, None)}))
                except OSError:
                    ips = ()
            texto = cuerpo.decode("latin-1").replace(host, "{host}")
            texto = re.sub(r"""nonce=(["'])[^"']*\1""", "nonce", texto)
            return {
                "url": u, "final": final, "status": status, "ips": tuple(ips),
                "cuerpo": hashlib.sha256(texto.encode("latin-1")).hexdigest(),
                "cabeceras": (cab.get("server", ""), cab.get("x-powered-by", ""), cookies,
                              tuple(sorted(set(cab) - _CABECERAS_VARIABLES))),
            }
        return None

    def _sondear(self, urls: List[str], ips: Dict[str, Tuple]) -> Dict[str, Dict]:
        """Sondea en paralelo; a los que no contestan se les da otra oportunidad con más tiempo."""
        fin = time.monotonic() + FP_PROBE_BUDGET_S
        hechas: Dict[str, Dict] = {}
        for margen in (FP_PROBE_TIMEOUT_S, FP_PROBE_TIMEOUT_S * 2):
            faltan = [u for u in urls if u not in hechas]
            resta = fin - time.monotonic()
            if not faltan or resta <= 1:
                break
            for u, r in run_parallel(lambda x: self._sondear_url(x, ips.get(_host(x), ()), margen), faltan,
                                     max_workers=25, label="http-probe", timeout=resta):
                if isinstance(r, dict):
                    hechas[u] = r
        return {u: hechas[u] for u in urls if u in hechas}

    # ------------------------------------------------------------------
    # Contenedor
    # ------------------------------------------------------------------
    @staticmethod
    def _eliminar_contenedor(nombre: str) -> None:
        """Detiene y borra UN contenedor creado por esta herramienta, por su nombre."""
        try:
            subprocess.run(["docker", "rm", "-f", nombre], capture_output=True, timeout=30)
        except Exception as e:  # noqa: BLE001
            log.warning(f"   [!] No se pudo eliminar el contenedor {nombre}: {ocultar_secretos(e)}")

    def _ejecutar(self, opciones: List[str], argumentos: List[str], plazo: float) -> Dict:
        """Lanza un contenedor con nombre propio y recoge su salida, también si se agota el plazo.

        Matar el cliente «docker» no detiene el contenedor: seguía gastando CPU
        hasta acabar. Aquí se elimina por su nombre y, al morir él, el cliente
        termina y entrega lo que ya había escrito.
        """
        nombre = f"osint-fp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        cmd = ["docker", "compose", "run", "--rm", "--name", nombre, *opciones, "wappalyzer", *argumentos]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                errors="replace", cwd=self.wappalyzer_dir, start_new_session=True)
        agotado, out, err = False, "", ""
        try:
            out, err = proc.communicate(timeout=plazo)
        except subprocess.TimeoutExpired:
            agotado = True
            self._eliminar_contenedor(nombre)
            try:
                out, err = proc.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                self._matar(proc)
                try:
                    out, err = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        except BaseException:
            self._eliminar_contenedor(nombre)
            self._matar(proc)
            raise
        return {"rc": proc.returncode, "out": out or "", "err": err or "", "agotado": agotado}

    @staticmethod
    def _matar(proc) -> None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()

    @staticmethod
    def _motivo(r: Dict) -> str:
        if r["agotado"]:
            return "tiempo agotado"
        ultima = next((ln.strip() for ln in reversed(r["err"].splitlines()) if ln.strip()), "")
        return f"el contenedor terminó con código {r['rc']}" + (
            f": {ocultar_secretos(ultima)[-200:]}" if ultima else "")

    def _lote_lanzador(self, urls: List[str], plazo: float) -> Dict:
        """Analiza un lote con el lanzador propio. «usable»=False si no sirve en esta instalación."""
        # El contenedor se apaga solo algo antes de que venza el plazo de fuera.
        interno = max(10, plazo - 12)
        orden = {"plazo": interno, "http": min(30, interno), "modo": FP_SCAN_TYPE, "hilos": self.workers, "urls": urls}
        r = self._ejecutar(["--entrypoint", "python"], ["-I", "-c", _LANZADOR, json.dumps(orden)], plazo)
        lote = {"hechas": {}, "fallos": {}, "dns": {}, "usable": False}
        for ln in r["out"].splitlines():
            if not ln.startswith(_MARCA):
                continue
            try:
                d = json.loads(ln[len(_MARCA):])
            except ValueError:
                continue              # línea cortada al detener el contenedor
            tipo = d.get("tipo")
            if tipo == "incompatible":
                log.debug(f"    [!] Lanzador de wappalyzer no compatible: {d.get('error')}")
                return lote
            lote["usable"] = True
            if tipo == "url":
                lote["hechas"][d["url"]] = {"tecnologias": d.get("tecnologias") or {}, "final": d.get("final") or "",
                                             "http": d.get("http")}
            elif tipo == "fallo":
                lote["fallos"][d["url"]] = ocultar_secretos(d.get("error") or "error")
            elif tipo == "dns":
                lote["dns"][d["dominio"]] = d
            elif tipo == "plazo":
                r["agotado"] = True
        lote["usable"] = lote["usable"] or r["agotado"]
        for u in urls:
            if u not in lote["hechas"]:
                lote["fallos"].setdefault(u, self._motivo(r))
        return lote

    def _lote_clasico(self, urls: List[str], plazo: float) -> Dict:
        """Analiza un lote con la orden propia de wappalyzer-next (modo «full» o respaldo).

        Entrega el JSON al final: si se agota el plazo se pierde el lote, no más.
        """
        lote = {"hechas": {}, "fallos": {}, "dns": {}, "usable": True}
        # El compose monta .:/app → el fichero de URLs va dentro de su carpeta.
        fname = f".fp_targets_{os.getpid()}_{uuid.uuid4().hex[:8]}.txt"
        fpath = os.path.join(self.wappalyzer_dir, fname)
        try:
            with open(fpath, "w", encoding="utf-8") as fh:
                fh.write("\n".join(urls) + "\n")
            r = self._ejecutar([], ["-i", f"/app/{fname}", "--scan-type", FP_SCAN_TYPE,
                                    "-w", str(self.workers), "-oJ"], plazo)
        finally:
            try:
                os.remove(fpath)
            except OSError:
                pass
        # El progreso ("Processed X/Y") va a stderr; el JSON, a stdout (última línea {...}).
        json_line = next((ln.strip() for ln in reversed(r["out"].splitlines()) if ln.strip().startswith("{")), "")
        try:
            data = json.loads(json_line) if json_line else {}
        except ValueError:
            data = {}
        for url, tech in data.items():
            # Una URL que no contestó sale como {} y su error, en stderr.
            fallida = not tech and (f"host='{_host(url)}'" in r["err"] or f"Error processing: {url}:" in r["err"])
            if isinstance(tech, dict) and not fallida:
                lote["hechas"][url] = {"tecnologias": tech, "final": ""}
        for u in urls:
            if u not in lote["hechas"]:
                lote["fallos"][u] = "no contestó dentro del contenedor" if u in data else self._motivo(r)
        return lote

    def _analizar(self, urls: List[str]) -> Dict:
        """Reparte las URLs en lotes, conserva lo que termina y reintenta lo que no, dentro del tope."""
        fin = time.monotonic() + FP_BATCH_MAX_S
        total = {"hechas": {}, "fallos": {}, "dns": {}, "clasico": FP_SCAN_TYPE == "full"}

        def lanzar(lote: List[str], plazo: float) -> Dict:
            r = {"usable": False}
            if not total["clasico"]:
                r = self._lote_lanzador(lote, plazo)
            if not r["usable"]:
                r = self._lote_clasico(lote, max(_MINIMO_LOTE_S, min(plazo, fin - time.monotonic())))
                total["clasico"] = total["clasico"] or bool(r["hechas"])
            for u in r["hechas"]:
                total["fallos"].pop(u, None)
            total["hechas"].update(r["hechas"])
            total["fallos"].update(r["fallos"])
            for d, v in r["dns"].items():
                if "error" in total["dns"].get(d, {"error": ""}):
                    total["dns"][d] = v
            return r

        for i in range(0, len(urls), FP_BATCH_SIZE):
            lote = urls[i:i + FP_BATCH_SIZE]
            resta = fin - time.monotonic()
            if resta < _MINIMO_LOTE_S:
                for u in urls[i:]:
                    total["fallos"][u] = f"sin tiempo: se agotó el tope de la fase ({FP_BATCH_MAX_S} s)"
                break
            r = lanzar(lote, min(resta, max(FP_URL_TIMEOUT_S, FP_BATCH_BASE_S + len(lote) * FP_BATCH_PER_URL_S)))
            if r["fallos"]:
                log.warning(f"   [!] Fingerprint: {len(r['fallos'])} de {len(lote)} URL(s) sin analizar en el "
                            f"lote {i // FP_BATCH_SIZE + 1} ({next(iter(r['fallos'].values()))}).")
            if i == 0 and not r["hechas"] and all(m.startswith("el contenedor terminó") for m in r["fallos"].values()):
                # Docker o la imagen no funcionan: insistir no cambiaría nada.
                for u in urls[len(lote):]:
                    total["fallos"][u] = next(iter(r["fallos"].values()))
                return total

        # Segunda vuelta, de una en una: así la web que se atasca no arrastra a las demás.
        for u in [x for x in urls if x in total["fallos"]]:
            resta = fin - time.monotonic()
            if resta < _MINIMO_LOTE_S:
                break
            lanzar([u], min(resta, FP_RETRY_URL_S))
        return total

    # ------------------------------------------------------------------
    # Servicios del dominio (DNS)
    # ------------------------------------------------------------------
    def _reglas_dns(self) -> Tuple[set, set]:
        """(tecnologías que SOLO se reconocen por DNS, las que además tienen otras reglas)."""
        try:
            with open(os.path.join(self.wappalyzer_dir, "wappalyzer", "data", "technologies.json"),
                      encoding="utf-8") as fh:
                db = json.load(fh)
        except (OSError, ValueError):
            return set(), set()
        otras = ("headers", "html", "js", "scriptSrc", "meta", "cookies", "dom", "url", "xhr", "robots", "certIssuer")
        con_dns = {n for n, t in db.items() if isinstance(t, dict) and t.get("dns")}
        solo = {n for n in con_dns if not any(db[n].get(c) for c in otras)}
        return solo, con_dns - solo

    def _servicios_dominio(self, analisis: Dict) -> List[Dict]:
        """Saca de los hosts lo que se dedujo del DNS y lo devuelve una vez por dominio."""
        servicios = []
        for dominio, d in sorted(analisis["dns"].items()):
            por_tec: Dict[str, List[Dict]] = {}
            for c in d.get("coincidencias") or []:
                por_tec.setdefault(c["tecnologia"], []).append(c)
            for tec, ev in sorted(por_tec.items()):
                if _servicio_dns_valido(tec, ev):
                    servicios.append({"dominio": dominio, "technology": tec, "confirmado": True,
                                      "evidencia": sorted({f"{e['registro']}: {e['valor']}" for e in ev})})
        if not analisis["clasico"] or FP_SCAN_TYPE == "fast":
            return servicios
        # Con la orden clásica el DNS viene mezclado con lo del host. Se separa lo
        # que solo se reconoce por DNS y lo ambiguo que sale en TODOS los hosts.
        solo, ambiguas = self._reglas_dns()
        por_dominio: Dict[str, List[Dict]] = {}
        for url, a in analisis["hechas"].items():
            por_dominio.setdefault(".".join(separar(_host(url))), []).append(a["tecnologias"])
        for dominio, lista in sorted(por_dominio.items()):
            vistas = {n for t in lista for n in t}
            fuera = (vistas & solo) | {n for n in vistas & ambiguas if len(lista) >= 3 and all(n in t for t in lista)}
            for t in lista:
                for n in fuera:
                    t.pop(n, None)
            servicios += [{"dominio": dominio, "technology": n, "confirmado": False,
                           "evidencia": ["DNS del dominio (registro sin determinar)"]}
                          for n in sorted(fuera) if n != "Apple iCloud Mail"]
        return servicios

    # ------------------------------------------------------------------
    @staticmethod
    def _excluida(url: str, exclude: List[str]) -> bool:
        """¿El nombre lleva una etiqueta de la lista? El dominio en sí no cuenta: con
        «media.» en la lista, «ejemplomedia.com» se quedaba sin analizar entero."""
        host = _host(url)
        etiquetas = host[: -len(".".join(separar(host)))].rstrip(".").split(".")
        return any(p[:-1] in etiquetas if p.endswith(".") else any(p in e for e in etiquetas) for p in exclude)

    def scan(self, urls: List[str], exclude=None, inventario: Dict = None, max_urls: int = None) -> Dict:
        """Tecnologías de cada URL.

        :param inventario: inventario de activos; aporta las IP ya resueltas y permite
                           saber qué hosts deberían contestar.
        :param max_urls: máximo de aplicaciones DISTINTAS a analizar. Con él se pueden
                         pasar todos los hosts: los repetidos no gastan cupo.
        """
        def fallo(mensaje: str) -> Dict:
            return {"status": "error", "message": mensaje, "results": [], "total_technologies": 0,
                    "consulta": estado.consulta(estado.NO_COMPROBADO, mensaje)}

        if not self.docker_ok:
            return fallo("Docker no disponible o no en ejecución. El fingerprinting requiere Docker.")
        if not self.wappalyzer_dir:
            return fallo("No se encontró 'wappalyzer-next'. Clónalo en scripts/wappalyzer-next y ejecuta "
                         "'docker compose build'.")

        exclude = exclude if exclude is not None else DEFAULT_EXCLUDE
        excluidas = [u for u in urls if self._excluida(u, exclude)]
        candidatas = [u for u in dict.fromkeys(urls) if u not in set(excluidas)]
        no_analizadas = [{"url": u, "motivo": f"fuera del máximo de {FP_PROBE_MAX} hosts sondeados"}
                         for u in candidatas[FP_PROBE_MAX:]]
        candidatas = candidatas[:FP_PROBE_MAX]
        activos = {a.get("host"): a for a in ((inventario or {}).get("activos") or []) if isinstance(a, dict)}
        ips = {h: tuple(sorted(a.get("ips") or [])) for h, a in activos.items()}

        # 1) Sondeo: descarta lo que no contesta y agrupa lo que es la misma web.
        sondas = self._sondear(candidatas, ips)
        mudas = [u for u in candidatas if u not in sondas]
        for u in mudas:
            if (activos.get(_host(u)) or {}).get("estado_web") in ("ok", "restringido", "redirige", "solo_http"):
                no_analizadas.append({"url": u, "motivo": "el inventario la vio viva y ahora no contesta"})
        grupos = _agrupar(sondas)
        if max_urls:
            no_analizadas += [{"url": g[0], "motivo": f"fuera del máximo de {max_urls} aplicaciones"}
                              for g in grupos[max_urls:]]
            grupos = grupos[:max_urls]
        base = {"results": [], "total_technologies": 0, "urls_scanned": 0, "urls_copiadas": 0,
                "urls_sin_respuesta": mudas, "urls_excluidas": excluidas, "servicios_dominio": [], "grupos": []}
        if not grupos:
            log.info(f"   [*] Fingerprinting: 0 hosts vivos de {len(candidatas)} (nada que escanear).")
            motivo = (f"ninguno de los {len(candidatas)} hosts contestó" if candidatas
                      else "todas las URLs están excluidas o no hay ninguna")
            return {"status": "success", **base, "urls_no_analizadas": no_analizadas,
                    "consulta": estado.consulta(estado.NO_COMPROBADO if candidatas else estado.OMITIDO, motivo)}

        log.info(f"   [*] Fingerprinting: {len(grupos)} aplicación(es) distintas en "
                 f"{sum(map(len, grupos))} hosts vivos ({len(mudas)} sin HTTP, {len(excluidas)} excluidos; "
                 f"modo={FP_SCAN_TYPE}, lotes de {FP_BATCH_SIZE})...")

        # 2) Análisis de un representante por grupo, por la dirección que contestó.
        representante = {sondas[g[0]]["url"]: g for g in grupos}
        analisis = self._analizar(list(representante))
        servicios = self._servicios_dominio(analisis)
        results, copiadas, bloqueadas = [], 0, 0
        for url, g in representante.items():
            hecho = analisis["hechas"].get(url)
            if hecho is None:
                no_analizadas.append({"url": url, "motivo": analisis["fallos"].get(url, "sin resultado"),
                                      "hosts": len(g)})
                continue
            codigo = hecho.get("http") or sondas[g[0]]["status"]
            if codigo in _HTTP_BLOQUEO:
                # Lo que se vea en esa página (el servidor, el CDN) vale; la aplicación no se ha visto.
                bloqueadas += 1
                no_analizadas.append({"url": url, "motivo": f"contestó con una página de bloqueo o de error (HTTP {codigo})",
                                      "hosts": len(g)})
            for n, miembro in enumerate(g):
                copiadas += n > 0
                final = hecho["final"] or sondas[miembro]["final"]
                for nombre, info in hecho["tecnologias"].items():
                    version = info.get("version", "N/A")
                    if isinstance(version, list):
                        version = version[0] if version else "N/A"
                    fila = {"url": sondas[miembro]["url"], "technology": nombre, "version": version,
                            "confidence": info.get("confidence", 100)}
                    # Quien sirve de verdad la web es el destino de la redirección.
                    if _host(final) not in (_host(url), _host(miembro)):
                        fila["url_final"] = final
                    if n:
                        fila["igual_que"] = _host(url)
                    results.append(fila)

        hechas = len(analisis["hechas"]) - bloqueadas
        previstas = hechas + len(no_analizadas)
        motivos = sorted({x["motivo"] for x in no_analizadas})
        consulta = estado.por_cobertura(hechas, previstas, "; ".join(motivos)[:300])
        salida = {
            "status": {estado.OK: "success", estado.PARCIAL: "partial"}.get(consulta["estado"], "error"),
            **base,
            "results": results,
            # Solo lo analizado de verdad: las filas copiadas no inflan el total.
            "total_technologies": sum("igual_que" not in f for f in results),
            "urls_scanned": hechas,
            "urls_copiadas": copiadas,
            "urls_no_analizadas": no_analizadas,
            "servicios_dominio": servicios,
            "grupos": [{"representante": _host(u), "hosts": [_host(m) for m in g[1:]]}
                       for u, g in representante.items() if len(g) > 1],
            "consulta": consulta,
        }
        if consulta["estado"] != estado.OK:
            salida["message"] = f"{len(no_analizadas)} web(s) sin analizar: {'; '.join(motivos)[:300]}"
            log.warning(f"   [!] Fingerprinting incompleto: {hechas} de {previstas} aplicaciones analizadas "
                        f"({'; '.join(motivos)[:200]}).")
        return salida
