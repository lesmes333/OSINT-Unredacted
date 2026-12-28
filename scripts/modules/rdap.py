"""Datos de registro de un dominio por RDAP, el sucesor del WHOIS. Va por HTTPS, así que
funciona donde el puerto 43 del WHOIS está cerrado. No todas las terminaciones lo tienen."""
from typing import Dict

import requests

REGISTRO = "https://data.iana.org/rdap/dns.json"


def servidores() -> Dict[str, str]:
    """{terminación: URL} del registro oficial, según IANA."""
    r = requests.get(REGISTRO, timeout=20)
    r.raise_for_status()
    out = {}
    for tlds, urls in r.json().get("services") or []:
        seguras = [u for u in urls if u.startswith("https://")]
        if seguras:
            out.update({t.lower(): seguras[0].rstrip("/") for t in tlds})
    return out


def _nombre(entidad: Dict) -> str:
    """Nombre de una ficha vCard: [["fn", {}, "text", "Registrador, S. L."], …]."""
    tarjeta = entidad.get("vcardArray") or []
    for campo in (tarjeta[1] if len(tarjeta) > 1 else []):
        if len(campo) > 3 and campo[0] == "fn":
            return str(campo[3])
    return ""


def consultar(dominio: str) -> Dict:
    """Los mismos campos que el WHOIS. Lanza LookupError si esa terminación no publica RDAP
    o el dominio no consta, y las excepciones de `requests` si no contesta."""
    base = servidores().get(dominio.rsplit(".", 1)[-1].lower())
    if not base:
        raise LookupError("esa terminación no publica RDAP")
    r = requests.get(f"{base}/domain/{dominio}", timeout=15, headers={"Accept": "application/rdap+json"})
    if r.status_code == 404:
        raise LookupError("el registro no conoce ese dominio")
    r.raise_for_status()
    d = r.json()
    fechas = {e.get("eventAction"): str(e.get("eventDate") or "")[:10] for e in d.get("events") or []}
    return {
        "registrar": next((n for e in d.get("entities") or [] if "registrar" in (e.get("roles") or [])
                           for n in [_nombre(e)] if n), "No disponible"),
        "creation_date": fechas.get("registration") or "No disponible",
        "expiration_date": fechas.get("expiration") or "No disponible",
        "name_servers": sorted({str(n["ldhName"]).rstrip(".").lower() for n in d.get("nameservers") or []
                                if n.get("ldhName")}),
        "emails": [],
    }
