"""Datos de registro de un dominio por RDAP, el sucesor del WHOIS. Va por HTTPS, así que
funciona donde el puerto 43 del WHOIS está cerrado. No todas las terminaciones lo tienen."""
from typing import Dict

import requests

REGISTRO = "https://data.iana.org/rdap/dns.json"

# Terminaciones de dos etiquetas (com.uy, gob.pa, ac.uk). Las de la primera lista las usan casi
# todos los países; las demás solo cuentan donde existen, porque «web.es» o «go.es» son dominios normales.
_DE_CUALQUIER_PAIS = {"com", "org", "net", "edu", "gob", "gov", "gub", "gouv", "gv", "mil", "nom", "co", "ac"}
_DE_ALGUNOS = {"uk": "ltd plc me sch nhs police", "jp": "ne or go ad ed gr lg", "kr": "ne or go re pe",
               "id": "go or web sch my biz", "th": "go or in mi", "at": "or", "cr": "or go fi ed sa", "ke": "or ne go me sc",
               "tz": "or ne go", "ug": "or ne go sc", "ci": "or go", "tr": "web gen bel", "ve": "web info", "do": "web",
               "bo": "web", "pk": "web", "za": "web law", "br": "adv app art blog dev eco eng ind med tec tur", "pl": "info biz",
               "fr": "asso", "il": "muni", "nz": "gen geek school", "au": "id asn", "in": "firm gen ind res"}


def es_terminacion(nombre: str) -> bool:
    """¿Es «com.uy» o «ac.uk»? Debajo registra cada uno el suyo: no es el dominio de nadie."""
    segundo, _, pais = nombre.strip().lower().rstrip(".").partition(".")
    return len(pais) == 2 and (segundo in _DE_CUALQUIER_PAIS or segundo in _DE_ALGUNOS.get(pais, "").split())


def registrable(nombre: str) -> str:
    """El dominio que se registró: app.ejemplo.com.uy → ejemplo.com.uy; app.ejemplo.com → ejemplo.com."""
    partes = nombre.strip().lower().rstrip(".").split(".")
    return ".".join(partes[-3 if es_terminacion(".".join(partes[-2:])) else -2:])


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
    # Primero el nombre tal cual: no se conocen todas las terminaciones y, al recortar, se podría preguntar por
    # una de ellas. De un subdominio el registro no sabe nada (404, o 400 si no lo admite) y se pasa al suyo.
    for nombre in dict.fromkeys((dominio, registrable(dominio))):
        r = requests.get(f"{base}/domain/{nombre}", timeout=15, headers={"Accept": "application/rdap+json"})
        if r.status_code not in (400, 404):
            break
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
