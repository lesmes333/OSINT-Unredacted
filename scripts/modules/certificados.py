"""El certificado que sirve cada nombre y qué problemas tiene."""
import datetime as _dt
import hashlib
import os
import socket
import ssl
import tempfile
from typing import Dict, List, Sequence

from .utils import sin_control


# ============================================================
# Certificados TLS
# ============================================================
def _cert_name_matches(host: str, names: Sequence[str]) -> bool:
    """¿Alguno de los nombres del certificado cubre `host`? (comodín de un nivel)."""
    host = host.lower()
    for n in names:
        n = n.lower()
        if n == host:
            return True
        if n.startswith("*."):
            base = n[2:]
            if host.endswith("." + base) and "." not in host[: -(len(base) + 1)]:
                return True
    return False


def _decode_cert_unverified(der: bytes) -> Dict:
    """Decodifica un certificado DER sin verificarlo (vía la utilidad interna de ssl).

    Python solo rellena getpeercert() cuando la verificación ha tenido éxito;
    para un certificado caducado o autofirmado hay que decodificarlo aparte.
    """
    pem = ssl.DER_cert_to_PEM_cert(der)
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
        fh.write(pem)
        ruta = fh.name
    try:
        return ssl._ssl._test_decode_cert(ruta)  # type: ignore[attr-defined]
    finally:
        try:
            os.unlink(ruta)
        except OSError:
            pass


def _fill_cert_fields(out: Dict, cert: Dict, host: str) -> None:
    names: List[str] = []
    for field in cert.get("subject", ()):
        for k, v in field:
            if k == "commonName":
                out["cn"] = sin_control(v)
                names.append(out["cn"])
    for typ, val in cert.get("subjectAltName", ()):
        if typ == "DNS":
            names.append(sin_control(val))
    out["nombres"] = sorted({n.lower() for n in names})
    out["wildcard"] = any(n.startswith("*.") for n in out["nombres"])
    out["cubre_nombre"] = _cert_name_matches(host, out["nombres"])
    emisor = {}
    for field in cert.get("issuer", ()):
        for k, v in field:
            emisor[k] = v
    out["emisor"] = sin_control(emisor.get("organizationName") or emisor.get("commonName") or "")
    out["autofirmado"] = cert.get("issuer") == cert.get("subject")
    try:
        caduca = _dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        out["caduca_el"] = caduca.strftime("%Y-%m-%d")
        ahora = _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None)
        # De fecha a fecha, como se cuenta en un calendario: restando horas, el mismo certificado llevaba
        # caducado 25 días por la mañana y 26 por la tarde. El que caducó hoy cuenta -1: ya no vale.
        dias = (caduca.date() - ahora.date()).days
        out["dias_restantes"] = min(dias, -1) if caduca <= ahora else dias
    except (KeyError, ValueError):
        pass


_TLS_VACIO = {"comprobado": False, "valido": False, "problema": "", "caduca_el": "",
              "dias_restantes": None, "emisor": "", "cn": "", "nombres": [],
              "cubre_nombre": None, "autofirmado": False, "wildcard": False,
              # Huella SHA-256 del certificado servido: permite saber si es EL MISMO
              # que aparece en otro sitio (p. ej. subido con su clave a un repositorio).
              "huella": ""}


def check_tls(host: str, port: int = 443, timeout: float = 6.0) -> Dict:
    """Estado del certificado TLS que sirve `host` (conectando con SNI = host).

    Es lo que ve un navegador: si el certificado caduca, no cubre el nombre o
    no es de confianza, el usuario recibe un aviso. Devuelve `problema` vacío
    si todo es correcto, o una explicación corta en caso contrario.
    """
    out = {**_TLS_VACIO, "nombres": []}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert()
                out["huella"] = hashlib.sha256(ss.getpeercert(binary_form=True) or b"").hexdigest()
        out["comprobado"], out["valido"] = True, True
        _fill_cert_fields(out, cert, host)
        if out["dias_restantes"] is not None and out["dias_restantes"] <= 15:
            out["problema"] = f"caduca en {out['dias_restantes']} {'día' if out['dias_restantes'] == 1 else 'días'} ({out['caduca_el']})"
        return out
    except ssl.SSLCertVerificationError as e:
        out["comprobado"] = True
        motivo = (getattr(e, "verify_message", "") or str(e)).lower()
    except ssl.SSLError as e:
        out["comprobado"] = True
        out["problema"] = f"fallo en la negociación TLS ({str(e)[:60]})"
        return out
    except (socket.timeout, TimeoutError):
        out["problema"] = f"sin respuesta en {port}"
        return out
    except OSError as e:
        out["problema"] = f"sin TLS en {port} ({type(e).__name__})"
        return out

    # La verificación ha fallado: segunda conexión SIN verificar para poder
    # explicar por qué (caducado, nombre no cubierto, autofirmado…).
    leido: Dict = {}
    ctx2 = ssl.create_default_context()
    ctx2.check_hostname = False
    ctx2.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            with ctx2.wrap_socket(s, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
        if der:
            out["huella"] = hashlib.sha256(der).hexdigest()
            leido = _decode_cert_unverified(der)
            _fill_cert_fields(out, leido, host)
    except Exception:  # noqa: BLE001
        pass

    if "expired" in motivo or (out["dias_restantes"] is not None and out["dias_restantes"] < 0):
        out["problema"] = f"CADUCADO el {out['caduca_el'] or '?'}"
    elif "hostname mismatch" in motivo or "doesn't match" in motivo or out["cubre_nombre"] is False:
        out["problema"] = ("no cubre el nombre (certificado para "
                           + (", ".join(out["nombres"][:3]) or "otro nombre") + ")")
    elif "self" in motivo and "signed" in motivo:
        out["autofirmado"] = True
        out["problema"] = "autofirmado"
    elif "unable to get local issuer" in motivo or "unable to get issuer" in motivo:
        # Una autoridad pública dice en el certificado de dónde bajar el intermedio; si no lo dice, es interna o desconocida.
        publica = any(str(u).startswith("http") for u in leido.get("caIssuers") or ())
        out["problema"] = ("cadena incompleta (falta el intermedio)" if publica or not leido else
                           f"autoridad no reconocida ({out['emisor'] or 'sin nombre'})")
    else:
        out["problema"] = f"no verificable ({motivo[:60]})"
    return out
