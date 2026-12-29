#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Fuente de verdad interna: la zona DNS autoritativa y la infraestructura conocida.

Hasta ahora la herramienta solo miraba desde FUERA (Certificate Transparency,
DNS pasivo, fuerza bruta…). Eso descubre lo que Internet recuerda de nosotros,
pero no lo que de verdad hay configurado. Este módulo añade la vista desde
DENTRO, con dos ficheros que mantiene el propio equipo:

  1. La exportación de la zona DNS (Route 53, BIND, CSV…). Es la lista EXACTA
     de registros que existen. Con ella el inventario deja de ser una
     aproximación: cada registro se comprueba uno a uno y se puede decir
     "este DNS apunta a un balanceador que ya no lo conoce → bórralo".

  2. La infraestructura conocida (infra_conocida.json): qué IPs son nuestros
     balanceadores de producción y de desarrollo, por dominio. Permite saber
     si un nombre se sirve desde la infraestructura esperada, si un "demo."
     cuelga del balanceador de PRODUCCIÓN, o si un registro apunta a una IP
     que no es de nadie conocido (restos de servidores antiguos).

La zona se puede dejar a mano o, si está en Route 53, descargar en cada escaneo
con `actualizar_zona_route53` (opcional, apagado por defecto, solo lectura).

Ninguno de los dos ficheros se versiona en el repositorio (son datos internos
de la organización); hay ejemplos `.example` con el formato. Todo degrada con
elegancia: sin ficheros, la herramienta funciona exactamente como antes.
"""

import csv
import datetime as _dt
import glob
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import time
import xml.etree.ElementTree as ET
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import quote

from . import estado
from .utils import escribir_atomico, get_logger, leer_texto, make_session, ocultar_secretos

log = get_logger()

# Tipos de registro que representan un "host" con destino (IP o alias).
HOST_TYPES = ("A", "AAAA", "CNAME", "ALIAS")
# Tipos que son configuración del dominio, no activos: se guardan pero no se
# convierten en hosts del inventario.
CONFIG_TYPES = ("NS", "SOA", "TXT", "MX", "SRV", "CAA", "DS", "PTR", "NAPTR", "SPF")

DEFAULT_ZONE_DIR = "dns_zones"
DEFAULT_INFRA_FILE = "infra_conocida.json"


def _fqdn(name: str) -> str:
    """Normaliza un nombre DNS: minúsculas, sin punto final, sin espacios.

    Route 53 escribe el asterisco de los comodines como `\\052`; sin traducirlo,
    `\\052.ejemplo.com` entraba en el inventario como si fuera un host.
    """
    return (name or "").strip().lower().rstrip(".").replace("\\052", "*")


# ============================================================
# Zona DNS
# ============================================================
class DnsZone:
    """Registros de una zona DNS autoritativa, normalizados.

    Cada registro es un dict:
        {"name": fqdn, "type": "A"|"AAAA"|"CNAME"|"ALIAS"|…, "ttl": int|None,
         "values": [str, …], "alias": bool, "set_id": str,
         "absoluto": bool}      (el nombre venía con punto final: no es relativo)
    Un registro ALIAS (Route 53) se guarda con type="ALIAS" y el destino en
    values: a efectos de inventario se comporta como un CNAME en el apex.
    """

    def __init__(self, domain: str, records: List[Dict], path: str = ""):
        self.domain = _fqdn(domain)
        self.path = path
        self.formato = ""
        # Se sabe que faltan registros (listado cortado, líneas que no se leen…).
        self.incompleta = False
        self.falta = ""
        self.records = records
        self.wildcards: List[Dict] = [r for r in records if r["name"].startswith("*.")]

    # ---------- consultas ----------
    def host_records(self) -> Dict[str, List[Dict]]:
        """fqdn → registros con destino (A/AAAA/CNAME/ALIAS) que pertenecen al dominio.

        Excluye comodines (no son un host) y nombres de servicio (`_dmarc`,
        `_acme-challenge`…), que son configuración, no activos.
        """
        out: Dict[str, List[Dict]] = {}
        for r in self.records:
            n = r["name"]
            if r["type"] not in HOST_TYPES:
                continue
            if n.startswith("*.") or any(p.startswith("_") for p in n.split(".")):
                continue
            if n != self.domain and not n.endswith("." + self.domain):
                continue
            out.setdefault(n, []).append(r)
        return out

    def hosts(self) -> List[str]:
        return sorted(self.host_records())

    def expected(self, fqdn: str) -> Dict:
        """Qué dice la zona que debería resolver `fqdn`."""
        ips, cnames, aliases, types = [], [], [], []
        for r in self.host_records().get(_fqdn(fqdn), []):
            types.append(r["type"])
            if r["type"] in ("A", "AAAA"):
                ips += r["values"]
            elif r["type"] == "CNAME":
                cnames += [_fqdn(v) for v in r["values"]]
            elif r["type"] == "ALIAS":
                aliases += [_fqdn(v) for v in r["values"]]
        return {"ips": ips, "cnames": cnames, "alias": aliases, "tipos": types}

    def mail_hosts(self) -> List[str]:
        """Destinos MX dentro del dominio (servidores de correo propios)."""
        out = set()
        for r in self.records:
            if r["type"] != "MX":
                continue
            for v in r["values"]:
                partes = v.split()
                dest = _fqdn(partes[-1]) if partes else ""
                if dest and (dest == self.domain or dest.endswith("." + self.domain)):
                    out.add(dest)
        return sorted(out)

    def summary(self) -> Dict:
        por_tipo: Dict[str, int] = {}
        for r in self.records:
            por_tipo[r["type"]] = por_tipo.get(r["type"], 0) + 1
        return {
            "ruta": self.path,
            "formato": self.formato,
            "parcial": self.formato == "json-parcial" or self.incompleta,
            "falta": self.falta,
            "total_registros": len(self.records),
            "por_tipo": dict(sorted(por_tipo.items(), key=lambda kv: -kv[1])),
            "hosts": len(self.host_records()),
            "comodines": [w["name"] for w in self.wildcards],
        }


# ---------- parsers ----------
def _rec(name: str, rtype: str, values: Iterable[str], ttl=None, set_id: str = "") -> Optional[Dict]:
    name = str(name or "")
    absoluto = name.strip().endswith(".")
    name = _fqdn(name)
    rtype = str(rtype or "").strip().upper()
    vals = []
    for v in values:
        v = str(v or "").strip()
        if not v:
            continue
        # Exportación de la consola de Route 53: los alias llegan como
        # "ALIAS d123.cloudfront.net." en el valor de un registro A.
        if v.upper().startswith("ALIAS "):
            rtype = "ALIAS"
            v = v[6:].strip()
        vals.append(v)
    if not name or not rtype or not vals:
        return None
    try:
        ttl_i = int(str(ttl).strip()) if str(ttl).strip() else None
    except ValueError:
        ttl_i = None
    return {"name": name, "type": rtype, "ttl": ttl_i, "values": vals,
            "alias": rtype == "ALIAS", "set_id": (set_id or "").strip(), "absoluto": absoluto}


def _completar_relativos(records: List[Dict], domain: str) -> None:
    """Pone el dominio a los nombres que un panel exporta sin él («@», «www»).

    Un nombre sin puntos siempre es relativo. Con puntos («api.dev») solo se completa si
    hay alguno de esos y ninguno del dominio: si no, puede ser la zona de otro dominio.
    """
    dom = _fqdn(domain)

    def corto(nombre: str) -> bool:
        return "." not in nombre

    def poner(nombre: str) -> str:
        return dom if nombre == "@" else f"{nombre}.{dom}"

    relativa = (any(corto(r["name"]) and not r["absoluto"] for r in records)
                and not any(r["name"] == dom or r["name"].endswith("." + dom) for r in records))
    for r in records:
        if not r["absoluto"] and (corto(r["name"]) or relativa):
            r["name"] = poner(r["name"])
        if r["type"] in ("CNAME", "ALIAS", "MX", "NS", "SRV"):
            partes = [v.split() for v in r["values"]]
            r["values"] = [" ".join(p[:-1] + [poner(p[-1]) if corto(p[-1]) else p[-1]]) for p in partes]


def _parse_console_export(data: List[Dict]) -> List[Dict]:
    """Lista de {name,type,ttl,value,set_id} (exportación de la consola de Route 53)."""
    out = []
    for item in data:
        if not isinstance(item, dict):
            continue
        name = item.get("name") or item.get("Name") or item.get("record_name")
        rtype = item.get("type") or item.get("Type")
        value = item.get("value") or item.get("Value") or item.get("values") or ""
        values = value if isinstance(value, list) else str(value).splitlines()
        r = _rec(name, rtype, values, item.get("ttl") or item.get("TTL"), item.get("set_id", ""))
        if r:
            out.append(r)
    return out


def _parse_aws_cli(data: Dict) -> List[Dict]:
    """Salida de `aws route53 list-resource-record-sets`."""
    out = []
    for rrset in data.get("ResourceRecordSets") or []:
        if not isinstance(rrset, dict):
            continue
        name, rtype = rrset.get("Name", ""), rrset.get("Type", "")
        set_id = rrset.get("SetIdentifier", "")
        if rrset.get("AliasTarget"):
            r = _rec(name, "ALIAS", [rrset["AliasTarget"].get("DNSName", "")], None, set_id)
        else:
            vals = [x.get("Value", "") for x in rrset.get("ResourceRecords") or []]
            r = _rec(name, rtype, vals, rrset.get("TTL"), set_id)
        if r:
            out.append(r)
    return out


_BIND_TIPOS = set(HOST_TYPES + CONFIG_TYPES) | {"DNSKEY", "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "CDS",
                                                "CDNSKEY", "TLSA", "SSHFP", "HTTPS", "SVCB", "HINFO", "LOC"}
_BIND_TTL = re.compile(r"^(?:\d+[smhdw]?)+$", re.I)
_BIND_TROZO = re.compile(r'"(?:[^"\\]|\\.)*"|[^\s"]+')
_SEGUNDOS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def _es_ip(valor: str) -> bool:
    try:
        return bool(ipaddress.ip_address(valor))
    except ValueError:
        return False


def _bind_lineas(text: str) -> Iterable[str]:
    """Líneas lógicas: sin comentarios (un `;` entre comillas no lo es) y con los
    registros entre paréntesis, que ocupan varias, unidos en una."""
    acumulado, abiertos = "", 0
    for raw in text.splitlines():
        limpio, comillas = [], False
        for i, ch in enumerate(raw):
            if ch == '"' and (i == 0 or raw[i - 1] != "\\"):
                comillas = not comillas
            elif not comillas:
                if ch == ";":
                    break
                if ch in "()":
                    abiertos = max(0, abiertos + (1 if ch == "(" else -1))
                    ch = " "
            limpio.append(ch)
        acumulado += "".join(limpio) if not acumulado else " " + "".join(limpio)
        if abiertos:
            continue
        if acumulado.strip():
            yield acumulado.rstrip()
        acumulado = ""
    if acumulado.strip():
        yield acumulado.rstrip()


def _parse_bind(text: str, domain: str) -> List[Dict]:
    """Fichero de zona BIND (también lo que exporta `cli53 export`)."""
    out: List[Dict] = []
    origin = last_name = _fqdn(domain)

    def absoluto(nombre: str) -> str:
        """Un nombre sin punto final es relativo al origen de la zona."""
        if nombre == "@":
            return origin
        return _fqdn(nombre) if nombre.endswith(".") else _fqdn(f"{nombre}.{origin}")

    for line in _bind_lineas(text):
        if line.startswith("$"):
            partes = line.split()
            if partes[0].upper() == "$ORIGIN" and len(partes) > 1:
                origin = absoluto(partes[1])
            continue
        trozos = _BIND_TROZO.findall(line)
        if not trozos:                   # una comilla suelta
            continue
        # Línea que empieza por espacio: mismo nombre que la anterior.
        # Se apunta ya: aunque el tipo no se conozca, lo que siga sin nombre es de este.
        name = last_name = last_name if line[0].isspace() else absoluto(trozos.pop(0))
        ttl, es_alias = "", False
        while trozos and trozos[0].upper() not in _BIND_TIPOS:
            t = trozos.pop(0)
            if t.upper() in ("IN", "CH", "HS"):
                continue
            if t.upper() == "AWS":       # cli53: «www AWS ALIAS A destino zona salud»
                es_alias = True
                continue
            if _BIND_TTL.match(t):
                ttl = str(sum(int(n) * _SEGUNDOS.get(u.lower(), 1)
                              for n, u in re.findall(r"(\d+)([smhdwSMHDW]?)", t)))
                continue
            trozos = []                  # ni TTL, ni clase, ni tipo: no es un registro
        if len(trozos) < 2:
            continue
        rtype = trozos.pop(0).upper()
        if es_alias:
            if rtype == "ALIAS":
                trozos.pop(0)            # tipo del destino (A, AAAA…)
            if not trozos:
                continue
            rtype, value = "ALIAS", absoluto(trozos[0].strip('"'))
        elif rtype in ("CNAME", "NS", "MX", "PTR", "SRV", "ALIAS"):
            value = " ".join(trozos[:-1] + [absoluto(trozos[-1])])
        elif rtype in ("TXT", "SPF") and len(trozos) == 1:
            value = trozos[0].strip('"')
        else:
            value = " ".join(trozos)
        if rtype in ("A", "AAAA") and not _es_ip(value):
            continue                    # «voy a casa» no es un registro
        r = _rec(name, rtype, [value], ttl)
        if r:
            out.append(r)
    return out


def _parse_bind_sin_pistas(text: str, domain: str) -> List[Dict]:
    """Zona BIND sin $ORIGIN ni «IN» (la clase es opcional) o en minúsculas.

    Cualquier texto se parece un poco a eso, así que solo se da por buena si trae $TTL, un
    SOA o una IP de verdad, y si sus nombres no salen con el dominio repetido (una tabla
    con nombres completos sin punto final).
    """
    dom = _fqdn(domain)
    records = _parse_bind(text, domain)
    if any(("." + r["name"]).endswith(f".{dom}.{dom}") for r in records):
        return []
    propia = re.search(r"^\$TTL\s", text, re.I | re.M) or any(r["type"] == "SOA" for r in records)
    # Si todos los nombres llevan puntos («www.otro.example A 203.0.113.5») es la tabla de otro dominio.
    fiable = propia or (any(r["type"] in ("A", "AAAA") for r in records) and any(
        r["name"] == dom or "." not in r["name"][:-len(dom) - 1] for r in records))
    return records if fiable else []


def _parse_csv(text: str) -> List[Dict]:
    """CSV con cabecera (name/type/value/ttl, tolerante a los nombres de la consola AWS)."""
    # Excel en español guarda con «;». Se mira solo la cabecera: en los valores hay TXT con «;».
    sep = max(",;\t", key=text.split("\n", 1)[0].count)
    # Los registros con varios valores los traen en una celda de varias líneas:
    # partir el texto antes de leerlo los pegaba en uno solo («1.2.3.41.2.3.5»).
    rows = list(csv.reader(io.StringIO(text, newline=""), delimiter=sep))
    if not rows:
        return []
    header = [h.strip().lower() for h in rows[0]]

    def col(*cands):
        for c in cands:
            for i, h in enumerate(header):
                if h == c or h.startswith(c):
                    return i
        return None

    i_name = col("record name", "name", "nombre")
    i_type = col("record type", "type", "tipo")
    i_val = col("value/route traffic to", "value", "values", "valor", "destino")
    i_ttl = col("ttl")
    i_alias = col("alias")
    if i_name is None or i_type is None or i_val is None:
        return []
    out, cortas = [], 0
    for row in rows[1:]:
        if len(row) <= max(i_name, i_type, i_val):
            cortas += any(c.strip() for c in row)
            continue
        # Un editor puede haber recortado las últimas celdas de la fila.
        alias, ttl = (row[i] if i is not None and i < len(row) else "" for i in (i_alias, i_ttl))
        rtype = row[i_type]
        values = row[i_val].splitlines()
        if alias.strip().lower() in ("yes", "sí", "si", "true"):
            rtype = "ALIAS"
        r = _rec(row[i_name], rtype, values, ttl)
        if r:
            out.append(r)
    if cortas:
        log.warning(f"[!] Zona DNS: {cortas} fila(s) del CSV sin nombre, tipo o valor: no se usan")
    return out


def _parse_lenient(text: str) -> List[Dict]:
    """Rescata registros de un JSON incompleto o pegado a medias.

    Pasa más de lo que parece: un copiar-pegar de la consola que empieza o
    acaba a mitad de objeto. Antes que perder la zona entera, se recuperan los
    objetos completos que haya, en cualquiera de los dos formatos JSON.
    """
    out: List[Dict] = []
    dec = json.JSONDecoder()
    pos = text.find("{")
    while pos != -1:
        try:
            obj, fin = dec.raw_decode(text, pos)
        except ValueError:
            pos = text.find("{", pos + 1)  # objeto roto: se prueba el siguiente
            continue
        if isinstance(obj, dict):
            if "ResourceRecordSets" in obj:
                out += _parse_aws_cli(obj)
            elif "ResourceRecords" in obj or "AliasTarget" in obj:
                out += _parse_aws_cli({"ResourceRecordSets": [obj]})
            else:
                out += _parse_console_export([obj])
        pos = text.find("{", fin)
    return out


def _reconocer(text: str, domain: str) -> Tuple[List[Dict], str, str]:
    """(registros, formato, por qué se sabe que la zona no está entera)."""
    stripped = text.lstrip()
    records: List[Dict] = []
    formato = ""
    falta = ""
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            data = json.loads(text)
            if isinstance(data, list):
                records, formato = _parse_console_export(data), "route53-consola"
            elif isinstance(data, dict) and "ResourceRecordSets" in data:
                records, formato = _parse_aws_cli(data), "aws-cli"
                # Una sola página de la API, o `--max-items` en la CLI.
                if data.get("IsTruncated") is True or data.get("NextToken"):
                    falta = "listado cortado"
            elif isinstance(data, dict) and isinstance(data.get("records"), list):
                records, formato = _parse_console_export(data["records"]), "json-records"
        except json.JSONDecodeError:
            records, formato = _parse_lenient(text), "json-parcial"
    if not records and ("$ORIGIN" in text or re.search(r"\sIN\s+(A|AAAA|CNAME|MX|NS|TXT)\s", text)):
        records, formato = _parse_bind(text, domain), "bind"
    primera_linea = stripped.splitlines()[0] if stripped else ""
    if not records and any(sep in primera_linea for sep in ",;\t"):
        records, formato = _parse_csv(text.lstrip("\r\n")), "csv"
    if not records:
        # Último intento: a lo mejor es JSON "casi" válido sin corchetes.
        records, formato = _parse_lenient(text), "json-parcial"
    if not records:
        records, formato = _parse_bind_sin_pistas(text, domain), "bind"
    return records, formato, falta


def load_zone(path: str, domain: str) -> Optional[DnsZone]:
    """Carga una exportación de zona en cualquiera de los formatos soportados.

    Detecta el formato por el contenido, no por la extensión: JSON de la
    consola de Route 53, JSON de la CLI de AWS, fichero BIND o CSV. Si el JSON
    está roto (pegado parcial), intenta rescatar los registros completos.
    """
    try:
        text = leer_texto(path)
        records, formato, falta = _reconocer(text, domain)
    except Exception as e:  # noqa: BLE001  (un fichero raro no puede dejar el dominio sin escanear)
        log.warning(f"[!] Zona DNS: no se pudo leer {path}: {e}; se sigue sin la zona")
        return None
    if not records:
        log.warning(f"[!] Zona DNS: no se reconoció ningún registro en {path}")
        return None
    if formato == "bind":
        if any(ln.upper().startswith(("$INCLUDE", "$GENERATE")) for ln in _bind_lineas(text)):
            falta = "las líneas $INCLUDE y $GENERATE no se leen"
    else:
        _completar_relativos(records, domain)
    dom = _fqdn(domain)
    if formato == "json-parcial":
        falta = "JSON parcial"
    if not any(r["name"] == dom or r["name"].endswith("." + dom) for r in records):
        falta = f"ningún registro es de {dom}: ¿es la zona de otro dominio?"
    # Deduplicar (mismo nombre+tipo+valor) conservando el orden.
    vistos, unicos = set(), []
    for r in records:
        clave = (r["name"], r["type"], tuple(r["values"]), r["set_id"])
        if clave not in vistos:
            vistos.add(clave)
            unicos.append(r)
    zone = DnsZone(domain, unicos, path)
    log.info(f"[+] Zona DNS cargada ({formato}): {len(unicos)} registros, "
             f"{len(zone.host_records())} hosts con destino — {os.path.basename(path)}")
    if falta:
        log.warning(f"    [!] El fichero de zona parece INCOMPLETO ({falta}): "
                    "la comparación zona↔vivo solo cubre los registros rescatados.")
    zone.formato = formato
    zone.incompleta = bool(falta)
    zone.falta = falta
    return zone


def find_zone_file(domain: str, zone_dir: str = None) -> Optional[str]:
    """Busca la exportación de zona de un dominio en el directorio de zonas.

    Acepta `ejemplo.com.json`, `ejemplo.com.txt`, `ejemplo_com.csv`,
    `ejemplo.com.route53.json`… cualquier fichero cuyo nombre empiece por el
    dominio (con puntos o guiones bajos). Si hay varios, el más reciente.
    """
    zone_dir = zone_dir or os.getenv("DNS_ZONE_DIR", DEFAULT_ZONE_DIR)
    if not os.path.isdir(zone_dir):
        return None
    cands = []
    for pref in (domain, domain.replace(".", "_")):
        cands += glob.glob(os.path.join(zone_dir, pref + "*"))
    cands = [c for c in cands if os.path.isfile(c) and not c.endswith((".example", ".md", ".bak"))
             and ".lista" not in os.path.basename(c).lower()
             and _es_fichero_de(os.path.basename(c), domain)]
    if not cands:
        return None
    return max(cands, key=os.path.getmtime)


def _es_fichero_de(nombre: str, domain: str) -> bool:
    """¿El fichero es de este dominio y no de otro que empieza igual?

    `ejemplo.co*` también encuentra `ejemplo.com.json`, y `ejemplo.com*` encuentra
    `ejemplo.com.ar.json`: se cargaba la zona de otro dominio.
    """
    resto = nombre[len(domain):]
    if resto and resto[0].isalnum():
        return False
    # Extensión territorial de dos letras seguida de más cosas: es otro dominio.
    return not re.match(r"^[._][a-z]{2}(?:[._].+)$", resto, re.I)


# ============================================================
# Listas internas de nombres (no son la zona)
# ============================================================
def find_host_lists(domain: str, zone_dir: str = None) -> List[str]:
    """Ficheros `dns_zones/<dominio>.lista*` : listas internas de nombres.

    No son la zona autoritativa (de ahí el nombre distinto): son listados que
    circulan por la casa (inventarios de limpieza, exportaciones de otros DNS,
    hojas de Sistemas…). Todos sus nombres entran en el rastreo como fuente
    `lista_interna`, para que nada de lo que alguien ya apuntó se nos escape.
    """
    zone_dir = zone_dir or os.getenv("DNS_ZONE_DIR", DEFAULT_ZONE_DIR)
    if not os.path.isdir(zone_dir):
        return []
    cands = []
    for pref in (domain, domain.replace(".", "_")):
        cands += glob.glob(os.path.join(zone_dir, pref + ".lista*")) + glob.glob(os.path.join(zone_dir, pref + "_lista*"))
    return sorted({c for c in cands if os.path.isfile(c) and not c.endswith((".example", ".md", ".bak"))})


def _nombre_y_resto(linea: str) -> Tuple[str, str]:
    """(nombre, lo demás) de una línea separada por tabulador, coma, «;» o espacios. Vale una dirección web."""
    nombre, *resto = re.split(r"[,;\s]+", linea.strip(), maxsplit=1)
    nombre = re.sub(r"^[a-z]+://|[:/].*", "", nombre.strip('"').lower())
    return nombre.rstrip("."), resto[0].strip(' "') if resto else ""


def load_host_list(path: str, domain: str) -> List[str]:
    """Nombres del dominio que aparecen en un listado de texto (TSV, CSV, una columna…).

    Se toma el primer campo de cada línea; vale cualquier formato con el nombre
    delante. Se descartan cabeceras, comodines y nombres de otros dominios.
    """
    dom = domain.lower().rstrip(".")
    out = set()
    try:
        for line in leer_texto(path).splitlines():
            tok, _ = _nombre_y_resto(line)
            # Las cabeceras caen solas al no terminar en el dominio. Filtrarlas por
            # palabra («name…») tiraba nombres reales como `names.ejemplo.com`.
            if not tok or tok.startswith(("#", "*")):
                continue
            if tok == dom or tok.endswith("." + dom):
                out.add(tok)
    except OSError as e:
        log.warning(f"[!] No se pudo leer la lista {path}: {e}")
    return sorted(out)


def load_in_use(domain: str, zone_dir: str = None) -> Dict[str, str]:
    """Nombres que alguien de la casa ha confirmado que SIGUEN EN USO.

    Fichero `dns_zones/<dominio>.lista_en_uso.tsv`: `nombre<TAB>motivo`, una línea
    por nombre. Desde fuera un servicio puede parecer muerto (error 500 en la
    raíz, 403 del balanceador…) y estar en uso por una app o una integración:
    lo que figure aquí nunca se propone para borrar. Al llamarse `.lista*`,
    sus nombres entran además en el rastreo como `lista_interna`.
    """
    dom = domain.lower().rstrip(".")
    out: Dict[str, str] = {}
    for ruta in find_host_lists(domain, zone_dir):
        if "en_uso" not in os.path.basename(ruta).lower():
            continue
        try:
            for n, line in enumerate(leer_texto(ruta).splitlines(), 1):
                host, motivo = _nombre_y_resto(line)
                if not host or host.startswith("#"):
                    continue
                otros = [t.lower() for t in re.split(r'[,;\s"]+', motivo) if t]
                if otros and all(t.endswith("." + dom) for t in otros):
                    log.warning(f"[!] {os.path.basename(ruta)}, línea {n}: solo se protege {host}; pon cada nombre en su línea")
                if host == dom or host.endswith("." + dom) and not host.startswith("*"):
                    out[host] = motivo
                elif "." in host or "." + dom in line.lower():      # las cabeceras no llevan nombres
                    log.warning(f"[!] {os.path.basename(ruta)}, línea {n}: no empieza por un nombre de {dom}, "
                                "así que no protege nada de que se proponga borrar")
        except OSError as e:
            log.warning(f"[!] No se pudo leer la lista {ruta}: {e}")
    return out


# ============================================================
# Descarga de la zona desde Route 53 (opcional, solo lectura)
# ============================================================
_R53_HOST = "route53.amazonaws.com"
_R53_BASE = "/2013-04-01"


def firmar_sigv4(metodo: str, host: str, ruta: str, params: Dict[str, str], cabeceras: Dict[str, str],
                 clave: str, secreto: str, region: str, servicio: str,
                 momento: Optional[_dt.datetime] = None, token: str = "") -> Tuple[str, Dict[str, str]]:
    """Firma una petición sin cuerpo con AWS Signature v4. Devuelve (consulta, cabeceras)."""
    momento = momento or _dt.datetime.now(_dt.timezone.utc)
    sello, dia = momento.strftime("%Y%m%dT%H%M%SZ"), momento.strftime("%Y%m%d")
    cab = {k.lower(): " ".join(v.split()) for k, v in cabeceras.items()}
    cab.update({"host": host, "x-amz-date": sello})
    if token:
        cab["x-amz-security-token"] = token
    consulta = "&".join(f"{k}={v}" for k, v in sorted(
        (quote(str(k), safe="-_.~"), quote(str(v), safe="-_.~")) for k, v in params.items()))
    firmadas = ";".join(sorted(cab))
    canonica = "\n".join([metodo, quote(ruta, safe="/-_.~"), consulta,
                          "".join(f"{k}:{cab[k]}\n" for k in sorted(cab)), firmadas,
                          hashlib.sha256(b"").hexdigest()])
    ambito = f"{dia}/{region}/{servicio}/aws4_request"
    a_firmar = "\n".join(["AWS4-HMAC-SHA256", sello, ambito, hashlib.sha256(canonica.encode()).hexdigest()])
    k = f"AWS4{secreto}".encode()
    for parte in (dia, region, servicio, "aws4_request"):
        k = hmac.new(k, parte.encode(), hashlib.sha256).digest()
    firma = hmac.new(k, a_firmar.encode(), hashlib.sha256).hexdigest()
    cab["authorization"] = (f"AWS4-HMAC-SHA256 Credential={clave}/{ambito}, "
                            f"SignedHeaders={firmadas}, Signature={firma}")
    return consulta, cab


class ErrorRoute53(RuntimeError):
    pass


class Route53:
    """Lectura de zonas. Bastan los permisos route53:ListHostedZones y
    route53:ListResourceRecordSets; no hay ninguna llamada de escritura."""

    def __init__(self, clave: str, secreto: str, token: str = "", session=None, pausa: float = 0.25):
        self.clave, self.secreto, self.token = clave, secreto, token
        self.session = session or make_session(retries=0)
        self.pausa = pausa  # Route 53 admite 5 peticiones por segundo y cuenta

    def _get(self, ruta: str, params: Dict[str, str]) -> ET.Element:
        motivo = ""
        for intento in range(4):
            if intento:
                time.sleep(self.pausa * 4 ** intento)
            consulta, cab = firmar_sigv4("GET", _R53_HOST, _R53_BASE + ruta, params, {},
                                         self.clave, self.secreto, "us-east-1", "route53", token=self.token)
            url = f"https://{_R53_HOST}{_R53_BASE}{ruta}" + (f"?{consulta}" if consulta else "")
            try:
                r = self.session.get(url, headers=cab, timeout=30)
            except Exception as e:  # noqa: BLE001
                motivo = f"sin conexión ({type(e).__name__})"
                continue
            if r.status_code == 200:
                try:
                    raiz = ET.fromstring(r.content)
                except ET.ParseError as e:
                    raise ErrorRoute53(f"respuesta ilegible: {e}") from None
                for el in raiz.iter():
                    el.tag = el.tag.rsplit("}", 1)[-1]  # sin espacio de nombres
                time.sleep(self.pausa)
                return raiz
            codigo = re.search(r"<Code>([^<]+)</Code>", r.text or "")
            motivo = f"HTTP {r.status_code}" + (f" {codigo.group(1)}" if codigo else "")
            if r.status_code < 500 and r.status_code != 429 and (not codigo or codigo.group(1) != "Throttling"):
                break
        raise ErrorRoute53(motivo)

    def zonas(self) -> List[Dict]:
        """Todas las zonas PÚBLICAS de la cuenta: [{id, nombre}]."""
        out: List[Dict] = []
        params = {"maxitems": "100"}
        while True:
            raiz = self._get("/hostedzone", params)
            for z in raiz.iter("HostedZone"):
                if (z.findtext("Config/PrivateZone") or "").lower() == "true":
                    continue  # DNS interno: no se ve desde Internet
                out.append({"id": (z.findtext("Id") or "").rsplit("/", 1)[-1], "nombre": _fqdn(z.findtext("Name"))})
            siguiente = raiz.findtext("NextMarker")
            if (raiz.findtext("IsTruncated") or "").lower() != "true":
                return out
            if not siguiente or siguiente == params.get("marker"):
                raise ErrorRoute53("la lista de zonas no avanza")
            params["marker"] = siguiente

    def registros(self, zona_id: str) -> List[Dict]:
        """Todos los registros de una zona, con la forma de la CLI de AWS."""
        out: List[Dict] = []
        params: Dict[str, str] = {"maxitems": "300"}
        while True:
            raiz = self._get(f"/hostedzone/{zona_id}/rrset", params)
            for rr in raiz.iter("ResourceRecordSet"):
                item: Dict = {"Name": rr.findtext("Name") or "", "Type": rr.findtext("Type") or ""}
                if rr.findtext("SetIdentifier"):
                    item["SetIdentifier"] = rr.findtext("SetIdentifier")
                if rr.find("AliasTarget") is not None:
                    item["AliasTarget"] = {"DNSName": rr.findtext("AliasTarget/DNSName") or "",
                                           "HostedZoneId": rr.findtext("AliasTarget/HostedZoneId") or ""}
                else:
                    if (rr.findtext("TTL") or "").isdigit():
                        item["TTL"] = int(rr.findtext("TTL"))
                    item["ResourceRecords"] = [{"Value": v.text or ""} for v in rr.iter("Value")]
                out.append(item)
            if (raiz.findtext("IsTruncated") or "").lower() != "true":
                return out
            nuevos = {"maxitems": "300"}
            for campo, param in (("NextRecordName", "name"), ("NextRecordType", "type"),
                                 ("NextRecordIdentifier", "identifier")):
                if raiz.findtext(campo):
                    nuevos[param] = raiz.findtext(campo)
            if "name" not in nuevos or nuevos == params:
                raise ErrorRoute53("la lista de registros no avanza")
            params = nuevos


def _delegadas(registros: List[Dict], zonas: List[Dict], domain: str, cliente: "Route53") -> List[Dict]:
    """Registros de las subzonas (dev.ejemplo.com) que la zona principal delega de verdad.

    Una zona hija sin delegar existe en la consola pero Internet no la ve: sus
    nombres no se añaden, porque parecerían registros rotos.
    """
    ns = {_fqdn(r["Name"]): {_fqdn(v["Value"]) for v in r.get("ResourceRecords", [])}
          for r in registros if r["Type"] == "NS"}
    extra: List[Dict] = []
    for z in zonas:
        delegado = ns.get(z["nombre"])
        if z["nombre"] == domain or not z["nombre"].endswith("." + domain) or not delegado:
            continue
        propios = cliente.registros(z["id"])
        suyos = {_fqdn(v["Value"]) for r in propios if r["Type"] == "NS" and _fqdn(r["Name"]) == z["nombre"]
                 for v in r.get("ResourceRecords", [])}
        if suyos & delegado:
            extra += [r for r in propios if r["Type"] not in ("NS", "SOA")]
    return extra


def actualizar_zona_route53(domain: str, zone_dir: str = None, cliente: Optional[Route53] = None) -> Dict:
    """Descarga la zona de `domain` y la deja en `<zone_dir>/<domain>.route53.json`.

    Apagado salvo ROUTE53_ZONAS=1. Usa AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY y,
    si son temporales, AWS_SESSION_TOKEN. El fichero solo se sustituye cuando la
    descarga ha terminado ENTERA; si falla, se queda la copia anterior y se dice.

    :return: {"consulta", "ruta", "registros"}.
    """
    domain = _fqdn(domain)
    zone_dir = zone_dir or os.getenv("DNS_ZONE_DIR", DEFAULT_ZONE_DIR)
    out: Dict = {"consulta": estado.consulta(estado.OMITIDO, "ROUTE53_ZONAS no está activado"),
                 "ruta": "", "registros": 0}
    if cliente is None:
        if os.getenv("ROUTE53_ZONAS", "0").strip().lower() not in ("1", "true", "yes", "si", "sí"):
            return out
        clave = os.getenv("AWS_ACCESS_KEY_ID", "").strip()
        secreto = os.getenv("AWS_SECRET_ACCESS_KEY", "").strip()
        if not clave or not secreto:
            out["consulta"] = estado.consulta(
                estado.NO_CONFIGURADO, "faltan AWS_ACCESS_KEY_ID y AWS_SECRET_ACCESS_KEY")
            log.warning(f"[!] Route 53: {out['consulta']['motivo']}")
            return out
        cliente = Route53(clave, secreto, os.getenv("AWS_SESSION_TOKEN", "").strip())
    try:
        zonas = cliente.zonas()
        propias = [z for z in zonas if z["nombre"] == domain]
        fijada = os.getenv("ROUTE53_ZONE_ID", "").replace(" ", "").split(",")
        if len(propias) > 1:
            propias = [z for z in propias if z["id"] in fijada]
            if len(propias) != 1:
                raise ErrorRoute53(f"hay varias zonas públicas de {domain}: indica la buena en ROUTE53_ZONE_ID")
        if not propias:
            raise ErrorRoute53(f"la cuenta no tiene ninguna zona pública de {domain}")
        registros = cliente.registros(propias[0]["id"])
        if not registros:
            raise ErrorRoute53("la zona llegó vacía")
        registros += _delegadas(registros, zonas, domain, cliente)
        ruta = os.path.join(zone_dir, f"{domain}.route53.json")
        escribir_atomico(ruta, json.dumps({"ResourceRecordSets": registros}, ensure_ascii=False, indent=1))
    except (ErrorRoute53, OSError) as e:
        motivo = ocultar_secretos(e)
        out["consulta"] = estado.consulta(estado.NO_COMPROBADO, motivo)
        log.warning(f"[!] Route 53: no se pudo descargar la zona de {domain} ({motivo}); "
                    "se usa la copia que hubiera")
        return out
    out.update(consulta=estado.consulta(estado.OK), ruta=ruta, registros=len(registros))
    log.info(f"[+] Route 53: zona de {domain} descargada ({len(registros)} registros)")
    return out


# ============================================================
# Infraestructura conocida
# ============================================================
class KnownInfra:
    """IPs y rangos de la infraestructura propia (balanceadores, VMs…).

    Formato del fichero (infra_conocida.json):
        {
          "ips": {
            "203.0.113.10": {"nombre": "Load balancer prod",
                             "entorno": "produccion", "tipo": "balanceador",
                             "proveedor": "Google Cloud", "dominio": "ejemplo.com"}
          },
          "rangos": {
            "10.20.0.0/16": {"nombre": "Red X", "entorno": "produccion"}
          }
        }
    """

    def __init__(self, data: Dict = None, path: str = ""):
        data = data or {}
        self.path = path
        self.ips: Dict[str, Dict] = {}
        self.rangos: List[Tuple[ipaddress._BaseNetwork, Dict]] = []
        for campo in ("ips", "rangos"):
            for texto, info in self._entradas(data, campo):
                try:
                    red = ipaddress.ip_network(texto.strip(), strict=False)
                except ValueError:
                    log.warning(f"[!] infra conocida: {path or 'el fichero'}: «{texto}» no es una IP ni un rango, no se usa")
                    continue
                # Un rango puesto en «ips» es un rango, y un /32 es una IP: manda lo escrito, no el apartado.
                if red.num_addresses == 1:
                    ip = str(red.network_address)
                    self.ips[ip] = dict(info, ip=ip)
                else:
                    self.rangos.append((red, dict(info, rango=texto)))
        self.rangos.sort(key=lambda r: -r[0].prefixlen)       # el más concreto manda sobre el que lo contiene

    def _entradas(self, data: Dict, campo: str) -> List[Tuple[str, Dict]]:
        """Pares (ip o rango, ficha). Vale también una lista de textos; lo demás se avisa."""
        valor = data.get(campo) or {}
        if isinstance(valor, list):
            pares = [(x, {}) for x in valor]
        elif isinstance(valor, dict):
            pares = [(k, v) for k, v in valor.items() if not k.startswith("_")]     # «_comentario»
        else:
            pares = [(None, None)]
        buenas = [(k, v) for k, v in pares if isinstance(k, str) and isinstance(v, dict)]
        if len(buenas) < len(pares):
            log.warning(f"[!] infra conocida: {self.path or 'el fichero'}: {len(pares) - len(buenas)} entrada(s) de "
                        f"«{campo}» mal escritas, no se usan. Forma correcta: {{\"203.0.113.10\": {{\"nombre\": \"…\"}}}}")
        return buenas

    def __bool__(self) -> bool:
        return bool(self.ips or self.rangos)

    def lookup(self, ip: str) -> Optional[Dict]:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if str(addr) in self.ips:
            return self.ips[str(addr)]
        for net, info in self.rangos:
            if addr in net:
                return info
        return None

    def is_balancer(self, ip: str) -> bool:
        info = self.lookup(ip)
        return bool(info) and (info.get("tipo", "") or "").lower() in (
            "balanceador", "lb", "load balancer", "loadbalancer", "ingress")

    def balancers(self) -> List[Dict]:
        return [i for i in self.ips.values() if self.is_balancer(i["ip"])]

    def summary(self) -> Dict:
        return {"ruta": self.path, "ips": len(self.ips), "rangos": len(self.rangos),
                "balanceadores": [f"{i['ip']} ({i.get('nombre', '')})" for i in self.balancers()]}


def load_known_infra(path: str = None) -> KnownInfra:
    """Carga infra_conocida.json (o el fichero indicado). Sin fichero → vacío."""
    if path and not os.path.isfile(path):
        # Pedido a mano: callarlo dejaría las IP propias como desconocidas sin saber por qué.
        log.warning(f"[!] infra conocida: no existe {path}; las IP propias no se van a reconocer")
    path = path or os.getenv("INFRA_CONOCIDA_FILE", DEFAULT_INFRA_FILE)
    if not path or not os.path.isfile(path):
        return KnownInfra()
    try:
        data = json.loads(leer_texto(path))
        if not isinstance(data, dict):
            raise ValueError("tiene que ser {\"ips\": {…}, \"rangos\": {…}}")
    except (OSError, ValueError) as e:
        log.warning(f"[!] infra conocida: no se pudo leer {path}: {e}")
        return KnownInfra()
    infra = KnownInfra(data, path)
    if infra:
        log.info(f"[+] Infraestructura conocida: {len(infra.ips)} IP(s), {len(infra.rangos)} rango(s) "
                 f"({len(infra.balancers())} balanceadores)")
    else:
        log.warning(f"[!] infra conocida: {path} no declara ninguna IP ni rango en «ips» o «rangos»")
    return infra
