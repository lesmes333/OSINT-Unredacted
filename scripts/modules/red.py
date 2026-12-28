"""¿Hay salida a internet y es de fiar lo que llega por ella?

Dos preguntas antes de creerse un resultado:

- Sin salida, todas las fuentes fallan y el escaneo solo gasta tiempo.
- Algunas empresas (y algunos antivirus) inspeccionan el HTTPS: abren la conexión y
  ponen SU certificado en lugar del de la web. Quien lo lea creerá que es el del dominio
  y avisará de caducidades que no existen.

Lo segundo se comprueba con webs públicas de control: si a ellas también les firma el
certificado alguien que ningún navegador conoce, es cosa de la red y no del dominio.
"""
import functools
import os
import socket
import ssl
import urllib.request
from typing import Dict, List, NamedTuple

import certifi

from .utils import get_logger, run_parallel

log = get_logger()

CONTROLES = ("www.iana.org", "www.wikipedia.org", "letsencrypt.org")


class Visto(NamedTuple):
    salida: bool          # se ha llegado a la web
    emisor: str = ""      # quién firma, solo si no es una autoridad pública


def contexto_publico() -> ssl.SSLContext:
    """Solo las autoridades públicas (las de Mozilla), sin las que se hayan añadido a este equipo."""
    return ssl.create_default_context(cafile=certifi.where())


def nombre_emisor(cert: Dict) -> str:
    emisor = {k: v for campo in cert.get("issuer", ()) for k, v in campo}
    return emisor.get("organizationName") or emisor.get("commonName") or ""


def emisor_servido(host: str, port: int = 443, timeout: float = 5.0) -> str:
    """Quién firma el certificado que llega, sin validarlo."""
    from .asset_inventory import _decode_cert_unverified
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as s, ctx.wrap_socket(s, server_hostname=host) as ss:
        return nombre_emisor(_decode_cert_unverified(ss.getpeercert(binary_form=True)))


def _mirar(host: str) -> Visto:
    try:
        with socket.create_connection((host, 443), timeout=5) as s, \
                contexto_publico().wrap_socket(s, server_hostname=host):
            return Visto(True)
    except ssl.SSLCertVerificationError as e:
        # Fecha mala (reloj del equipo) o nombre que no toca no demuestran inspección:
        # solo cuenta que la firme alguien desconocido (20 y 21: falta el emisor; 18 y 19: autofirmado).
        if e.verify_code not in (18, 19, 20, 21):
            return Visto(True)
        try:
            return Visto(True, emisor_servido(host) or "autoridad sin nombre")
        except Exception:  # noqa: BLE001
            return Visto(True)
    except ssl.SSLError:
        return Visto(True)
    except OSError:
        return Visto(False)


@functools.lru_cache(maxsize=1)
def _controles() -> tuple:
    return tuple(v if isinstance(v, Visto) else Visto(False)
                 for _, v in run_parallel(_mirar, list(CONTROLES), max_workers=len(CONTROLES), label="red", timeout=25))


def activada() -> bool:
    return os.getenv("COMPROBAR_RED", "1").strip().lower() not in ("0", "false", "no")


def hay_salida() -> bool:
    """False solo si no se llega a ninguna web de control. Con proxy no se puede saber
    conectando directamente, así que no se afirma nada."""
    if not activada() or any(urllib.request.getproxies().get(p) for p in ("https", "http", "all")):
        return True
    return any(v.salida for v in _controles())


def inspectores() -> List[str]:
    """Quién firma por su cuenta el HTTPS de esta red ([] si nadie)."""
    if not activada():
        return []
    return sorted({v.emisor for v in _controles() if v.emisor})


def inexistentes(dominios: List[str]) -> List[str]:
    """Los que el DNS asegura que no existen. Se pregunta tres veces (los servidores se reparten al azar):
    basta con que una conteste otra cosa, o no conteste, para no darlo por inexistente."""
    if not activada():
        return []
    from .correo_dns import consultar_dns
    malos = {d for d, r in run_parallel(lambda d: all(consultar_dns(d, t).inexistente for t in ("SOA", "NS", "A")),
                                        list(dominios), max_workers=8, label="red") if r is True}
    return [d for d in dominios if d in malos]


def dns_fiable() -> str:
    """"" si el DNS que usa la herramienta contesta bien; si no, qué le pasa."""
    if not activada():
        return ""
    from .correo_dns import SIN_RESPUESTA, consultar_dns
    r = consultar_dns("iana.org", "NS")
    if r.inexistente:
        return "el DNS de esta red dice que no existen dominios que sí existen"
    return "los servidores DNS de la herramienta no contestan" if r.estado == SIN_RESPUESTA else ""
