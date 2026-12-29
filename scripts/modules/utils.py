#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Utilidades compartidas por todos los módulos OSINT.

Incluye:
- Un logger central configurable (verbosidad ajustable, sin ruido de "DEBUG" suelto).
- Una sesión HTTP reutilizable con reintentos automáticos y User-Agent realista.
- Helpers de concurrencia (run_parallel) para acelerar fases que hacen muchas
  llamadas independientes (descubrimiento, threat intel, verificación de hosts...).
- Validación de dominios y normalización de subdominios.
"""

import json
import logging
import os
import re
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as FuturesTimeout
from typing import Any, Callable, Iterable, List, Optional, Tuple

import requests
from requests.adapters import HTTPAdapter
from urllib3.exceptions import HTTPError
from urllib3.response import HTTPResponse

try:
    from urllib3.util.retry import Retry
    _RETRY_AVAILABLE = True
except Exception:  # pragma: no cover
    _RETRY_AVAILABLE = False


# ============================================================
# LOGGING
# ============================================================
_LOGGER_NAME = "osint"
_DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)


def get_logger() -> logging.Logger:
    """Devuelve el logger central del proyecto (configúralo con setup_logging)."""
    return logging.getLogger(_LOGGER_NAME)


# Lo que una web pone en su título puede borrar la pantalla o cambiar el título de la ventana.
_RE_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def sin_control(texto: str) -> str:
    """Quita los caracteres de control (deja el salto de línea y el tabulador)."""
    return _RE_CONTROL.sub("", texto)


class _SinControl(logging.Formatter):
    """Limpia el mensaje ya montado: vale para todo lo que se registre, venga de donde venga."""
    def format(self, record):
        return sin_control(super().format(record))


def setup_logging(verbose: bool = False, quiet: bool = False) -> logging.Logger:
    """
    Configura el logger global.
    :param verbose: muestra mensajes DEBUG (detalle interno).
    :param quiet: solo muestra WARNING y errores.

    Si la salida va a un fichero o a cron, cada línea lleva la hora: sin ella no hay
    forma de saber después en qué se fue el tiempo.
    """
    logger = logging.getLogger(_LOGGER_NAME)
    logger.handlers.clear()

    if quiet:
        level = logging.WARNING
    elif verbose:
        level = logging.DEBUG
    else:
        level = logging.INFO

    handler = logging.StreamHandler(sys.stdout)
    terminal = bool(getattr(sys.stdout, "isatty", lambda: False)())
    handler.setFormatter(_SinControl("%(message)s") if terminal
                         else _SinControl("%(asctime)s %(message)s", "%H:%M:%S"))
    handler.setLevel(level)
    logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False
    return logger


# ============================================================
# SESIÓN HTTP CON REINTENTOS
# ============================================================
def make_session(
    retries: int = 2,
    backoff: float = 0.5,
    user_agent: str = _DEFAULT_UA,
    pool_size: int = 32,
) -> requests.Session:
    """
    Crea una sesión requests con reintentos automáticos ante errores transitorios
    (timeouts, 429, 5xx) y un pool de conexiones amplio para uso concurrente.

    No se obedece la cabecera Retry-After: urllib3 dormiría el hilo lo que diga el
    servidor (hasta horas) sin que ningún presupuesto de la fase pueda cortarlo. Tras
    los reintentos cortos llega el 429 y es la fuente quien decide si esperar.
    """
    session = requests.Session()
    session.headers.update({"User-Agent": user_agent, "Accept": "*/*"})

    if _RETRY_AVAILABLE:
        retry = Retry(
            total=retries,
            connect=retries,
            read=retries,
            backoff_factor=backoff,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset(["GET", "POST"]),
            raise_on_status=False,
            respect_retry_after_header=False,
        )
        adapter = HTTPAdapter(
            max_retries=retry, pool_connections=pool_size, pool_maxsize=pool_size
        )
    else:  # pragma: no cover
        adapter = HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size)

    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


def trozos(r, tam: int = 65536):
    """El cuerpo de una respuesta abierta con stream=True, según va llegando.

    `iter_content` no devuelve nada hasta llenar el trozo: con una web que suelta un
    byte de vez en cuando, quien lee no llegaba a mirar su reloj.
    """
    crudo = getattr(r, "raw", None)
    if not isinstance(crudo, HTTPResponse):
        yield from r.iter_content(tam)
        return
    try:
        while trozo := crudo.read1(tam, decode_content=True):
            yield trozo
    except HTTPError as e:      # quien llama espera los errores de requests, como los da iter_content
        raise requests.exceptions.ConnectionError(e) from e


# ============================================================
# CONCURRENCIA
# ============================================================
CADA_CUANTO_AVISAR = 30.0       # segundos entre avisos de por dónde va un paso largo


def run_parallel(
    func: Callable,
    items: Iterable,
    max_workers: int = 10,
    label: Optional[str] = None,
    timeout: Optional[float] = None,
) -> List[Tuple[Any, Any]]:
    """
    Ejecuta `func(item)` en paralelo sobre cada elemento de `items`.

    Devuelve una lista de tuplas (item, resultado). Si una tarea lanza una
    excepción, el resultado será la propia excepción (no detiene al resto).

    :param max_workers: número de hilos concurrentes.
    :param label: texto opcional para depuración.
    :param timeout: presupuesto GLOBAL en segundos. Si se agota, se devuelven los
                    resultados ya disponibles y NO se espera a los hilos colgados
                    (se cancelan los pendientes). Garantiza que la fase no se cuelga.
    """
    items = list(items)
    if not items:
        return []

    logger = get_logger()
    workers = max(1, min(max_workers, len(items)))
    results: List[Tuple[Any, Any]] = []

    executor = ThreadPoolExecutor(max_workers=workers)
    future_to_item = {executor.submit(func, item): item for item in items}
    avisado = time.monotonic()
    try:
        for future in as_completed(future_to_item, timeout=timeout):
            item = future_to_item[future]
            if time.monotonic() - avisado >= CADA_CUANTO_AVISAR:     # con miles de nombres parecería colgado
                avisado = time.monotonic()
                logger.info(f"    [i] sigue en marcha: {len(results)} de {len(items)}")
            try:
                results.append((item, future.result()))
            except Exception as exc:  # noqa: BLE001
                if label:
                    logger.debug(f"    [!] Error en {label} para {item}: {ocultar_secretos(exc)}")
                results.append((item, exc))
    except FuturesTimeout:
        done = {id(f) for f in future_to_item if f.done()}
        pendientes = sum(1 for f in future_to_item if id(f) not in done)
        logger.debug(f"    [!] {label or 'run_parallel'}: timeout global {timeout}s, "
                     f"{pendientes} tarea(s) sin terminar abandonada(s)")
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    return results


def run_named_parallel(tasks: dict, max_workers: int = 13,
                       timeout: Optional[float] = None) -> dict:
    """
    Ejecuta un diccionario {nombre: callable_sin_argumentos} en paralelo.
    Devuelve {nombre: resultado}. Las excepciones se capturan por tarea.
    Ideal para lanzar varias APIs a la vez.

    :param timeout: presupuesto GLOBAL en segundos. Si se agota, las tareas no
                    terminadas se marcan como {"status": "timeout"} y NO se espera
                    a los hilos colgados (se cancelan los pendientes). Evita que
                    una fuente lenta (p. ej. un .onion caído) bloquee toda la fase.
    """
    if not tasks:
        return {}

    logger = get_logger()
    results: dict = {}
    workers = max(1, min(max_workers, len(tasks)))

    executor = ThreadPoolExecutor(max_workers=workers)
    future_to_name = {executor.submit(fn): name for name, fn in tasks.items()}
    try:
        for future in as_completed(future_to_name, timeout=timeout):
            name = future_to_name[future]
            try:
                results[name] = future.result()
            except Exception as exc:  # noqa: BLE001
                # El mensaje acaba en el informe, y `requests` mete la URL (con su clave).
                motivo = ocultar_secretos(exc)
                logger.debug(f"    [!] Tarea '{name}' falló: {motivo}")
                results[name] = {"status": "error", "message": motivo}
    except FuturesTimeout:
        completadas = len(results)
        for name in tasks:
            results.setdefault(name, {"status": "timeout",
                                      "message": f"excedió el presupuesto de {timeout}s"})
        logger.debug(f"    [!] run_named_parallel: timeout global {timeout}s, "
                     f"{completadas}/{len(tasks)} tarea(s) completada(s)")
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    return results


# ============================================================
# VALIDACIÓN / NORMALIZACIÓN DE DOMINIOS
# ============================================================
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,}|xn--[a-zA-Z0-9-]{2,59})$")


def is_valid_domain(domain: str) -> bool:
    """Valida que el string tenga forma de dominio (FQDN)."""
    if not domain or len(domain) > 253:
        return False
    return _DOMAIN_RE.match(domain) is not None


def celda_csv(valor):
    """Un texto que empiece por =, +, - o @ se convierte en fórmula al abrir el CSV en Excel, y parte de
    lo que sale en los informes (rDNS, títulos, versiones) lo escribe quien administra la otra máquina."""
    if isinstance(valor, str) and re.match(r"[=+@\t\r]|-(?=\S)", valor) and not re.fullmatch(r"[+-]?\d+(?:[.,]\d+)?", valor):
        return "'" + valor
    return valor


def leer_dominio(texto: str) -> str:
    """El dominio de lo que alguien escribe o pega: «https://Ejemplo.com/ruta», «ejemplo.com.»,
    «*.ejemplo.com» o «ñandú.es» (que en el DNS es xn--…). Si no lo entiende, lo deja como estaba."""
    t = str(texto or "").strip().strip("\ufeff\"'<>").strip().lower()
    esquema = re.match(r"^[a-z][a-z0-9+.-]*://", t)
    if esquema:
        t = re.split(r"[/?#]", t[esquema.end():], maxsplit=1)[0].rsplit("@", 1)[-1]
    t = re.sub(r":\d+$", "", t.split("/", 1)[0])
    t = t.removeprefix("*.").rstrip(".")
    if not t.isascii():
        try:
            import idna
            t = idna.encode(t, uts46=True).decode("ascii")
        except (ImportError, UnicodeError):       # IDNAError es un UnicodeError
            pass
    return t


def dominio_a_analizar(dominio: str) -> Tuple[str, str]:
    """(dominio, aviso): qué se analiza cuando alguien pide `dominio` y qué hay que decirle ("" = nada).

    Lo que se copia del navegador suele llevar www, y con él se quedaba fuera el resto del dominio.
    Con otro subdominio puede ser a propósito: no se amplía el alcance, solo se avisa.
    """
    from .rdap import es_terminacion, registrable
    avisos = []
    sin_www = dominio.removeprefix("www.")
    if sin_www != dominio and not es_terminacion(sin_www) and is_valid_domain(sin_www):      # www.gob.es no es gob.es
        avisos.append(f"Se analiza {sin_www} en vez de {dominio}, para no dejar fuera los demás nombres.")
        dominio = sin_www
    entero = registrable(dominio)
    if dominio != entero:
        avisos.append(f"Solo se mira lo que cuelga de {dominio}. Si también administras {entero}, analízalo para verlo entero.")
    return dominio, " ".join(avisos)


_RE_ETIQUETA = re.compile(r"\w(?:[\w-]{0,61}\w)?")


def clean_subdomain(sub: str, base_domain: str) -> Optional[str]:
    """
    Normaliza un subdominio: quita esquemas, puertos, wildcards y espacios.
    Devuelve None si no pertenece al dominio base o no es válido.
    """
    if not sub or not isinstance(sub, str):
        return None
    sub = sub.strip().lower()
    # Quitar esquema y ruta
    sub = re.sub(r"^[a-z]+://", "", sub)
    sub = sub.split("/")[0]
    # Quitar puerto y credenciales
    sub = sub.split(":")[0]
    sub = sub.split("@")[-1]
    # Un espacio codificado delante («%20www») es de quien pegó mal la dirección: el nombre vale.
    sub = re.sub(r"^(?:%20)+", "", sub)
    # Quitar wildcard y punto inicial
    sub = sub.lstrip("*.").strip(".")
    # Las fuentes traen de todo: «a..ejemplo.com», «<b>.ejemplo.com», «Ejemplo SL vpn.ejemplo.com».
    if not sub or not all(_RE_ETIQUETA.fullmatch(e) for e in sub.split(".")):
        return None
    if sub == base_domain or sub.endswith("." + base_domain):
        return sub
    return None


# Bloqueo para impresiones thread-safe si fuera necesario
print_lock = threading.Lock()


# ============================================================
# Ficheros: lectura de lo escrito a mano, escritura segura y ocultación de claves
# ============================================================
def leer_texto(ruta: str) -> str:
    """Lee un fichero de texto venga de donde venga.

    Windows añade una marca BOM (y PowerShell guarda en UTF-16 lo que se redirige
    con `>`): sin tratarla, el JSON no se reconocía y el primer nombre de una
    lista llevaba un carácter invisible pegado.
    """
    with open(ruta, "rb") as fh:
        crudo = fh.read()
    if crudo.startswith((b"\xff\xfe", b"\xfe\xff")):
        return crudo.decode("utf-16", "replace")
    return crudo.decode("utf-8-sig", "replace")


def leer_json(ruta: str):
    """Un JSON escrito a mano. Si está mal, el ValueError dice en qué línea mirar."""
    try:
        return json.loads(leer_texto(ruta))
    except json.JSONDecodeError as e:
        raise ValueError(f"no es un JSON válido, mira la línea {e.lineno} o la anterior") from None


def escribir_atomico(ruta: str, contenido, modo: int = 0o600) -> None:
    """Escribe un fichero entero o no lo toca.

    Se escribe en un temporal de la misma carpeta y se renombra: si el proceso
    muere a mitad, queda la versión anterior y no un JSON truncado. Permisos 600
    por defecto porque los informes llevan datos personales.
    """
    import tempfile
    carpeta = os.path.dirname(os.path.abspath(ruta))
    os.makedirs(carpeta, exist_ok=True)
    binario = isinstance(contenido, (bytes, bytearray))
    fd, tmp = tempfile.mkstemp(prefix=".tmp_", dir=carpeta)
    try:
        with os.fdopen(fd, "wb" if binario else "w", **({} if binario else {"encoding": "utf-8"})) as fh:
            fh.write(contenido)
        os.chmod(tmp, modo)
        os.replace(tmp, ruta)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


_RE_PARAM_SECRETO = re.compile(
    r"(?i)([?&](?:api[_-]?key|apikey|key|token|access[_-]?token|auth|secret|password|pass|sig)=)[^&\s'\"<>]+")
_RE_CABECERA_SECRETA = re.compile(
    r"(?i)\b((?:authorization|x-api-key|x-apikey|api-key|x-key)['\"]?\s*[:=]\s*['\"]?(?:bearer\s+|basic\s+|token\s+)?)[^\s'\",}]+")


def ocultar_secretos(texto) -> str:
    """Quita claves de un mensaje de error antes de registrarlo o mostrarlo.

    `requests` incluye la URL completa en sus excepciones, y varias APIs llevan la
    clave en la URL. Además de los patrones, se borra el valor literal de toda
    variable de entorno con nombre de credencial.
    """
    s = str(texto)
    s = _RE_PARAM_SECRETO.sub(r"\1***", s)
    s = _RE_CABECERA_SECRETA.sub(r"\1***", s)
    for nombre, valor in os.environ.items():
        if len(valor) >= 8 and re.search(r"(KEY|TOKEN|SECRET|PASSWORD|_PAT|API_HASH|WEBHOOK)$", nombre):
            s = s.replace(valor, "***")
    return s


def motivo_de_red(e: Exception, largo: int = 80) -> str:
    """Error de red en pocas palabras, sin la URL completa (puede llevar claves)."""
    texto = str(e).lower()
    if isinstance(e, requests.exceptions.Timeout) or (isinstance(e, TimeoutError) and (not texto or "timed out" in texto)):
        return "tiempo agotado"
    if isinstance(e, requests.exceptions.SSLError):
        return "certificado no válido (¿inspecciona el HTTPS tu red?)" if "certificate_verify" in texto else "fallo de cifrado (TLS)"
    if isinstance(e, (requests.exceptions.ConnectionError, ConnectionError, socket.gaierror)):
        return "tiempo agotado" if "timed out" in texto else "sin conexión"
    return ocultar_secretos(e)[:largo]
