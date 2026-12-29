#!/usr/bin/env python3
"""Inventario unificado de activos — fusiona los informes de varios dominios.

Por qué existe: `main.py` genera un informe por dominio. Para la revisión
semanal hace falta lo contrario: UNA lista con todos los activos de todos los
dominios, agrupada por dónde están alojados, porque las decisiones (firewall,
contrato, responsable) se toman por proveedor y por máquina, no por dominio.

De dónde salen los datos, por capas:
  1. `main.py` por dominio  → qué activos existen, hosting, entorno, DNS.
  2. barrido propio (perfil «estandar») → pasada semanal rápida, ya dentro de main.py.
  3. nmap (65535 TCP + UDP)  → la foto profunda: estado real de cada puerto,
     servicio y versión. Es la capa que contesta "qué corre ahí". Si no hay uno de
     hoy se usa el último, con su fecha: lo que ya no está abierto se descarta y lo
     que hoy no se ha mirado se dice «visto el <fecha>».
  4. Shodan InternetDB       → contraste pasivo y gratuito, por si algo se nos
     filtra desde nuestro punto de vista.

Los puertos se cruzan SIEMPRE por IP, nunca por FQDN: un barrido se hace contra
una dirección, y todos los nombres que apuntan a la misma máquina comparten
resultado.

Salidas en outputs/inventario_unificado_<fecha>/: .csv, .md, .html y la lista
de máquinas lista para `nmap -iL`.

Uso:
    python scripts/inventario_unificado.py
    python scripts/inventario_unificado.py --fecha 01-02-2026 --sin-internetdb
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import glob
import html
import io
import ipaddress
import json
import os
import re
import sys
from collections import Counter, defaultdict
from typing import Dict, List, Optional, Tuple

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUTS = os.path.join(RAIZ, "outputs")
sys.path.insert(0, RAIZ)

if __name__ == "__main__":       # aquí y no en main(): nmap_import lee el entorno al importarse
    from scripts.modules.arranque import preparar
    preparar()
from scripts.modules import enlaces, estado, hosting, informe_unico, nmap_import  # noqa: E402
from scripts.modules.report_util import cifra  # noqa: E402
from scripts.modules.utils import celda_csv, escribir_atomico, leer_json  # noqa: E402

# «SIN EVALUAR» va por delante de BAJO: no saber no es lo mismo que estar bien.
ORDEN_RIESGO = {"CRÍTICO": 0, "CRITICO": 0, "ALTO": 1, "MEDIO": 2, "SIN EVALUAR": 2.5, "BAJO": 3, "": 4}
ORDEN_ENTORNO = {"desarrollo": 0, "preproduccion": 1, "produccion": 2, "": 3}
ETIQUETA_ENTORNO = {"desarrollo": "Desarrollo", "preproduccion": "Preproducción",
                    "produccion": "Producción", "": "—"}
SIN_RESOLVER = "no resuelve"

# ============================================================
# Verificación de remediación de un incidente (opcional)
# ============================================================
# Si existe `incidente.json` (o la ruta de INCIDENTE_JSON), el informe añade una
# sección que comprueba, con los datos de hoy, si los puertos implicados en un
# incidente pasado siguen accesibles. Es un dato interno: el fichero está en
# .gitignore y su formato en incidente.example.json.
def _cargar_incidente() -> dict:
    pedida = os.getenv("INCIDENTE_JSON")
    ruta = pedida or os.path.join(RAIZ, "incidente.json")
    if not pedida and not os.path.exists(ruta):
        return {}
    try:
        dato = leer_json(ruta)
        faltan = [k for k in ("ip", "fqdn", "fecha", "resumen", "puertos_verificar") if not (isinstance(dato, dict) and dato.get(k))]
        if not faltan:
            return dato
        motivo = f"falta {', '.join(faltan)} (formato en incidente.example.json)"
    except (OSError, ValueError) as e:
        motivo = getattr(e, "strerror", None) or str(e)
    print(f"[!] {ruta}: {motivo}. No se comprueba si los puertos del incidente siguen abiertos.", file=sys.stderr)
    return {}


INCIDENTE = _cargar_incidente()


def verificar_incidente(mapa: Dict[str, dict]) -> List[dict]:
    """Comprueba el estado actual de los puertos implicados en el incidente."""
    if not INCIDENTE:
        return []
    e = mapa.get(INCIDENTE["ip"]) or {}
    abiertos = {(p["puerto"], p["proto"]): p for p in (e.get("tcp") or []) + (e.get("udp") or [])}
    filas = []
    for puerto, proto, nota in INCIDENTE["puertos_verificar"]:
        p = abiertos.get((puerto, proto))
        # «No accesible» solo si hoy se ha mirado ESE puerto: un puerto fuera del
        # perfil, o una IP que no se barrió, está sin comprobar, no cerrado.
        mirado = puerto in (e.get("mirados") or {}).get(proto, set()) or any(
            a <= puerto <= b for a, b in (e.get("sondeados_hoy") or {}).get(proto, []))
        abierto = bool(p) and not p.get("visto_el") and p.get("estado", "open") == "open"
        if abierto:
            estado = "ABIERTO"
        elif p and p.get("visto_el"):
            estado = f"sin comprobar hoy (abierto el {p['visto_el']})"
        elif p:
            estado = "sin confirmar (no contesta: abierto o filtrado)"
        else:
            estado = "no accesible" if mirado else "sin comprobar hoy"
        filas.append({"puerto": puerto, "proto": proto, "nota": nota, "abierto": abierto,
                      "comprobado": abierto or (mirado and not p), "estado": estado})
    return filas


# Infraestructura de terceros: aparece en nuestro DNS pero la máquina no es
# nuestra, así que ni se escanea ni se cuenta como activo a defender.
TERCEROS = {
    "microsoft": "Microsoft 365 (autodiscover)",
    "cloudfront": "CDN de AWS (CloudFront)",
    "google_serverless": "frontal anycast de Google (Cloud Run / App Engine / Firebase)",
}
# Sufijos de CNAME que apuntan a un frontal compartido de Google: las IPs
# anycast (34.x…) son de Google y sirven a miles de clientes. Ni se
# escanean ni cuentan como máquinas nuestras (landing.ejemplo.com → *.run.app).
_SUFIJOS_GOOGLE_SERVERLESS = (".run.app", ".appspot.com", ".web.app", ".firebaseapp.com",
                              ".cloudfunctions.net", ".ghs.googlehosted.com")


# Rangos publicados por Microsoft para Exchange Online y Teams. Antes se comparaba
# el principio de la IP como texto («52.9»), que casa con medio Azure y con rangos
# que ni siquiera son de Microsoft: máquinas nuestras quedaban fuera de la lista.
_REDES_M365 = tuple(ipaddress.ip_network(n) for n in (
    "13.107.6.152/31", "13.107.18.10/31", "13.107.128.0/22", "23.103.160.0/20", "40.92.0.0/15",
    "40.96.0.0/13", "40.104.0.0/15", "40.107.0.0/16", "52.96.0.0/14", "52.100.0.0/14",
    "52.112.0.0/14", "52.122.0.0/15", "52.238.78.88/32", "104.47.0.0/17", "131.253.33.215/32",
    "132.245.0.0/16", "150.171.32.0/22", "204.79.197.215/32"))


def _es_red_m365(ip: str) -> bool:
    try:
        dir_ip = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return dir_ip.version == 4 and any(dir_ip in red for red in _REDES_M365)


def es_de_tercero(ip: str, rdns: str, cnames: List[str], proveedor: str,
                  tercero_activo: str = "") -> str:
    """Devuelve el motivo si la IP es de un tercero, o cadena vacía si es nuestra."""
    texto = f"{rdns} {' '.join(cnames)}".lower()
    if "cloudfront" in texto:
        return TERCEROS["cloudfront"]
    if any(m in texto for m in ("outlook.com", "office365", "microsoft", "lync.com",
                                "enterpriseregistration.windows.net")):
        return TERCEROS["microsoft"]
    if proveedor in ("Azure", "Microsoft", "Microsoft 365") and _es_red_m365(ip):
        return TERCEROS["microsoft"]
    if any(c.lower().rstrip(".").endswith(_SUFIJOS_GOOGLE_SERVERLESS) for c in cnames):
        return TERCEROS["google_serverless"]
    if tercero_activo:
        # El inventario del dominio ya lo clasificó como SaaS/CDN por CNAME o proveedor.
        return f"servicio de terceros ({tercero_activo})"
    return ""


# ============================================================
# 1. Localizar las ejecuciones de partida
# ============================================================
def rutas_inventario(directorio: str) -> Optional[str]:
    candidatos = glob.glob(os.path.join(directorio, "*_inventario_activos_*.json"))
    return sorted(candidatos)[-1] if candidatos else None


def descubrir_ejecuciones(fecha: str) -> Dict[str, Dict[str, dict]]:
    """Agrupa por dominio las ejecuciones del día indicado (DD-MM-AAAA).

    De cada dominio se guardan todas las pasadas (`todas`) y dos referencias:
      - `base`: la ejecución MÁS RECIENTE → hosting, entorno, clasificación al día.
      - `puertos`: la más reciente que llevara barrido TCP propio.
    Pueden ser la misma. Si la última se lanzó con --no-portscan, no lo son.
    """
    por_dominio: Dict[str, Dict[str, dict]] = {}
    patron = re.compile(r"^(?P<dom>.+)_(?P<fecha>\d{2}-\d{2}-\d{4})_(?P<hora>\d{2}h\d{2})$")
    if not os.path.isdir(OUTPUTS):
        return por_dominio
    for nombre in sorted(os.listdir(OUTPUTS)):
        ruta = os.path.join(OUTPUTS, nombre)
        if not os.path.isdir(ruta):
            continue
        m = patron.match(nombre)
        if not m or m.group("fecha") != fecha:
            continue
        json_inv = rutas_inventario(ruta)
        if not json_inv:
            continue
        try:
            with open(json_inv, encoding="utf-8") as fh:
                datos = json.load(fh)
        except Exception as exc:  # noqa: BLE001
            print(f"  [!] No se pudo leer {json_inv}: {exc}", file=sys.stderr)
            continue
        dominio = datos.get("dominio") or m.group("dom").replace("_", ".")
        registro = {"dir": nombre, "hora": m.group("hora"), "datos": datos}
        slot = por_dominio.setdefault(dominio, {"todas": []})
        slot["todas"].append(registro)
        slot["base"] = registro
        if int(datos.get("puertos_barridos") or 0) > 0:
            slot["puertos"] = registro
    return por_dominio


# ============================================================
# 2. Consulta pasiva (Shodan InternetDB, gratis y sin clave)
# ============================================================
def consultar_internetdb(ips: List[str], cache: str) -> Dict[str, dict]:
    """Qué puertos ve Shodan en cada IP. Cuesta cero créditos y no toca la máquina.

    La consulta está en hosting.py: el inventario de cada dominio ya la hace antes
    de barrer, y aquí se reutiliza su caché del día.
    """
    return hosting.consultar_internetdb(ips, cache)


# ============================================================
# 3. Fusión
# ============================================================
def fusionar(ejecuciones: Dict[str, Dict[str, dict]]) -> Tuple[List[dict], Dict[str, dict], dict]:
    activos: List[dict] = []
    puertos_por_ip: Dict[str, List[dict]] = {}
    ips_barridas: set = set()
    mirados_por_ip: Dict[str, set] = {}
    ips_cdn: set = set()
    meta = {"origenes": [], "perfil": "", "n_puertos": 0}

    for dominio in sorted(ejecuciones):
        slot = ejecuciones[dominio]
        base = slot["base"]
        con_puertos = slot.get("puertos")
        meta["origenes"].append(base["dir"])
        if con_puertos:
            meta["perfil"] = con_puertos["datos"].get("perfil_puertos", "")
            meta["n_puertos"] = int(con_puertos["datos"].get("puertos_barridos") or 0)
        # Los nombres salen de todas las pasadas del día, y los puertos también: de
        # cada puerto manda la última pasada que lo miró. Con solo la última, una
        # máquina con un servicio crítico visto por la mañana salía «no barrida».
        riesgo_previo: Dict[str, dict] = {}
        puertos_dominio: Dict[str, List[dict]] = {}
        mirados_dominio: Dict[str, set] = {}
        origen_ip: Dict[str, str] = {}
        for pasada in slot.get("todas") or ([con_puertos] if con_puertos else []):
            if int(pasada["datos"].get("puertos_barridos") or 0) <= 0:
                continue
            perfil_mirado = {int(p) for p in pasada["datos"].get("puertos_lista") or []}
            abiertos: Dict[str, List[dict]] = {}
            mirados: Dict[str, set] = {}
            for a in pasada["datos"].get("activos", []):
                riesgo_previo[a["host"]] = a
                if a.get("tras_cdn"):
                    ips_cdn.update(a.get("ips") or [])
                    continue
                for ip in a.get("ips") or []:
                    # Los inventarios antiguos no lo dicen activo por activo; en los
                    # nuevos, False = esa IP no se barrió (tercero, error de red…).
                    if a.get("puertos_comprobados") is not False:
                        mirados.setdefault(ip, set()).update(
                            perfil_mirado, a.get("puertos_extra_mirados") or [])
                for p in a.get("puertos_abiertos") or []:
                    ip = p.get("ip") or (a.get("ips") or [""])[0]
                    if not ip:
                        continue
                    lista = abiertos.setdefault(ip, [])
                    if p["puerto"] not in {x["puerto"] for x in lista}:
                        lista.append({k: p.get(k, "") for k in ("puerto", "servicio", "riesgo_base", "banner",
                                                                "identificacion", "motivo")})

            for ip in {**abiertos, **mirados}:
                origen_ip[ip] = pasada["dir"]
                nuevos = abiertos.get(ip, [])
                vistos = mirados.get(ip, set()) | {p["puerto"] for p in nuevos}
                # Un inventario antiguo no dice qué puertos miró: sustituye a lo anterior.
                previos = [] if ip in mirados and not mirados[ip] else puertos_dominio.get(ip, [])
                puertos_dominio[ip] = nuevos + [p for p in previos if p["puerto"] not in vistos]
            for ip, puertos in mirados.items():
                mirados_dominio.setdefault(ip, set()).update(puertos)
        for d in sorted({*origen_ip.values(), *([con_puertos["dir"]] if con_puertos else [])}):
            if d not in meta["origenes"]:
                meta["origenes"].append(d)
        for ip, lista in puertos_dominio.items():        # la misma IP puede estar en varios dominios
            ya = puertos_por_ip.setdefault(ip, [])
            ya += [p for p in lista if p["puerto"] not in {x["puerto"] for x in ya}]
        for ip, puertos in mirados_dominio.items():
            ips_barridas.add(ip)
            mirados_por_ip.setdefault(ip, set()).update(puertos)

        # Cada pasada encuentra un conjunto ligeramente distinto: el bruteforce de
        # DNS y las fuentes pasivas no son deterministas. Si el inventario mira
        # solo la última, pierde activos que sí se vieron dos horas antes. Se
        # recorren TODAS las pasadas del día en orden y gana la más reciente que
        # contenga cada nombre, de modo que la lista es la unión de todas.
        por_fqdn: Dict[str, dict] = {}
        procedencia: Dict[str, str] = {}
        for pasada in slot.get("todas", [base]):
            for a in pasada["datos"].get("activos", []):
                por_fqdn[a["host"]] = a
                procedencia[a["host"]] = pasada["dir"]
        vistos_en_ultima = {a["host"] for a in base["datos"].get("activos", [])}

        for a in por_fqdn.values():
            ref = riesgo_previo.get(a["host"], a)
            ips = a.get("ips") or []
            riesgo = ref.get("riesgo") or a.get("riesgo") or {}
            activos.append({
                "dominio": dominio,
                "fqdn": a["host"],
                "resuelve": bool(a.get("resuelve")),
                "estado_dns": a.get("estado_dns") or "",
                "ips": ips,
                "ipv6": a.get("ipv6") or [],
                "cnames": a.get("cnames") or [],
                "proveedor": (a.get("proveedor") or SIN_RESOLVER) if a.get("resuelve") else SIN_RESOLVER,
                "servicio_cloud": a.get("servicio_cloud") or "",
                "region": a.get("region") or "",
                "asn": a.get("asn") or "",
                "as_name": a.get("as_name") or "",
                "pais": a.get("pais") or "",
                "rdns": a.get("rdns") or "",
                "tras_cdn": bool(a.get("tras_cdn")),
                "es_tercero": bool(a.get("es_tercero")),
                "infra_conocida": a.get("infra_conocida") or "",
                "puertos_externos": [p for p in a.get("puertos_externos") or [] if not p.get("confirmado")],
                "puertos_historicos": a.get("puertos_historicos") or [],
                "entorno": (a.get("entorno_info") or {}).get("entorno", ""),
                "criticidad": (riesgo.get("nivel") or "BAJO").replace("CRITICO", "CRÍTICO"),
                "motivos": list(riesgo.get("motivos") or []),
                "fuentes": a.get("fuentes") or [],
                "primera_vez": a.get("primera_vez") or "",
                "es_nuevo": bool(a.get("es_nuevo")),
                "procedencia": procedencia.get(a["host"], base["dir"]),
                "en_ultima_pasada": a["host"] in vistos_en_ultima,
            })

    mapa: Dict[str, dict] = {}
    for a in activos:
        for ip in a["ips"]:
            e = mapa.setdefault(ip, {"ip": ip, "proveedor": a["proveedor"], "rdns": a["rdns"],
                                     "region": a["region"], "pais": a["pais"], "asn": a["asn"],
                                     "as_name": a["as_name"], "fqdns": [], "dominios": set(),
                                     "entornos": set(), "criticidad": "BAJO",
                                     "tras_cdn": a["tras_cdn"], "cnames": list(a["cnames"]),
                                     "tercero_activo": "", "externos": {}})
            if a.get("es_tercero"):
                e["tercero_activo"] = a["proveedor"]
            elif a["servicio_cloud"] in hosting.SERVICIOS_COMPARTIDOS and not a["infra_conocida"]:
                # El bucket o el Cloud Run es nuestro; la IP que lo publica, no.
                e["tercero_activo"] = f"{a['proveedor']} · {a['servicio_cloud']}, frontal compartido"
            for p in a["puertos_externos"]:
                if p.get("ip") == ip:
                    e["externos"].setdefault(p["puerto"], list(p.get("fuentes") or []))
            e["fqdns"].append(a["fqdn"])
            e["dominios"].add(a["dominio"])
            if a["entorno"]:
                e["entornos"].add(a["entorno"])
            if ORDEN_RIESGO.get(a["criticidad"], 4) < ORDEN_RIESGO.get(e["criticidad"], 4):
                e["criticidad"] = a["criticidad"]
    for ip, e in mapa.items():
        # El barrido propio guarda menos campos que nmap. Se normalizan aquí para
        # que el resto del informe pueda tratar ambas fuentes igual.
        perfil = []
        for p in sorted(puertos_por_ip.get(ip, []), key=lambda x: x["puerto"]):
            # Sin confirmar, el nombre del servicio es una suposición por el número de
            # puerto: clasificar por él convertía un «Docker Registry / dev server»
            # del catálogo en una API de Docker abierta. Se clasifica por el número.
            nivel, motivo = nmap_import.criticidad_puerto(p["puerto"], "tcp", "")
            anotado = {"critico": "CRÍTICO", "alto": "ALTO", "medio": "MEDIO",
                       "bajo": "BAJO"}.get(p.get("riesgo_base") or "", "")
            if p.get("identificacion") == "confirmado":
                nivel, motivo = anotado or nivel, p.get("motivo") or f"{p.get('servicio')} expuesto (confirmado)"
            elif anotado and ORDEN_RIESGO[anotado] < ORDEN_RIESGO[nivel]:
                nivel, motivo = anotado, f"{p.get('servicio')} expuesto"
            perfil.append({"puerto": p["puerto"], "proto": "tcp", "estado": "open",
                           "razon": "barrido propio", "servicio": p.get("servicio", ""),
                           "producto": "", "version": "", "extrainfo": "", "cpe": "",
                           "identificacion": p.get("identificacion", ""),
                           "criticidad": nivel, "motivo": motivo})
        e["puertos_perfil"] = perfil
        e["mirados"] = {"tcp": mirados_por_ip.get(ip, set()) if ip in ips_barridas else set(), "udp": set()}
        e["tercero"] = es_de_tercero(ip, e["rdns"], e["cnames"], e["proveedor"], e.get("tercero_activo", ""))
        if e["tercero"]:
            e["estado_perfil"] = f"no escaneable — {e['tercero']}"
        elif e["tras_cdn"] or ip in ips_cdn:
            e["estado_perfil"] = "no barrido (tras CDN/WAF)"
        elif ip not in ips_barridas:
            e["estado_perfil"] = "no barrido"
        elif e["puertos_perfil"]:
            e["estado_perfil"] = f"barrido · {len(e['puertos_perfil'])} abierto(s)"
        else:
            e["estado_perfil"] = "barrido · sin respuesta"
        e["fqdns"] = sorted(set(e["fqdns"]))
        # Lo abierto es, de entrada, lo que ha visto el barrido propio; nmap lo amplía.
        # Con nmap como única fuente, el informe decía «0 puertos abiertos» al lado
        # de una lista de críticos.
        e["tcp"], e["udp"], e["postura"], e["nmap"] = list(perfil), [], "", False
        e["nmap_fecha"], e["sondeados_hoy"] = "", {}
    return activos, mapa, meta


def integrar_nmap(mapa: Dict[str, dict], directorio: str, fecha: str = "", de_hoy: bool = True) -> dict:
    """Vuelca la foto profunda de nmap sobre el mapa de IPs, sumándola al barrido propio.

    `de_hoy=False`: es un nmap anterior. Sus puertos se conservan con su fecha
    («visto el…»), salvo los que hoy se han vuelto a mirar y están cerrados.
    """
    resumen = {"dir": directorio, "ips": 0, "tcp": 0, "udp": 0, "fecha": fecha, "de_hoy": de_hoy,
               "leidos": [], "descartados": [], "texto": ""}
    if not directorio or not os.path.isdir(directorio):
        return resumen
    datos, parte = nmap_import.cargar_con_informe(directorio)
    resumen.update(parte)
    n_tcp, n_udp = [], []
    for ip, reg in datos.items():
        if ip not in mapa:
            continue
        e = mapa[ip]
        propios = {p["puerto"]: p for p in e.get("puertos_perfil") or []}
        mirados = (e.get("mirados") or {}).get("tcp", set())
        tcp = {}
        for p in reg["tcp"].values():
            if p["estado"] != "open":
                continue
            propio = propios.get(p["puerto"])
            if not de_hoy and not propio:
                if p["puerto"] in mirados:
                    continue                # hoy se ha mirado y ya no está abierto
                p = dict(p, visto_el=fecha, razon=f"visto el {fecha} con nmap, no comprobado hoy")
            elif propio and propio.get("identificacion") == "confirmado":
                p = dict(p, criticidad=propio["criticidad"], motivo=propio["motivo"])
            tcp[p["puerto"]] = p
        for puerto, p in propios.items():
            tcp.setdefault(puerto, p)
        e["nmap"], e["nmap_fecha"] = True, fecha
        e["tcp"] = [tcp[k] for k in sorted(tcp)]
        e["udp"] = [p if de_hoy else dict(p, visto_el=fecha)
                    for _, p in sorted(reg["udp"].items()) if p["estado"] in ("open", "open|filtered")]
        e["sondeados_hoy"] = reg.get("sondeados") or {} if de_hoy else {}
        e["extraports"] = reg.get("extraports", {})
        e["postura"] = reg.get("postura", "")
        e["estado_host"] = reg.get("estado_host", "")
        n_tcp.append(nmap_import.cuantos_sondeados(reg, "tcp"))
        n_udp.append(nmap_import.cuantos_sondeados(reg, "udp"))
        resumen["ips"] += 1
        resumen["tcp"] += sum(1 for p in reg["tcp"].values() if p["estado"] == "open")
        resumen["udp"] += sum(1 for p in reg["udp"].values() if p["estado"] == "open")
        # La criticidad de la máquina sube con la del puerto más grave que tenga.
        for p in e["tcp"] + [u for u in e["udp"] if u["estado"] == "open"]:
            if ORDEN_RIESGO.get(p["criticidad"], 4) < ORDEN_RIESGO.get(e["criticidad"], 4):
                e["criticidad"] = p["criticidad"]
    if resumen["ips"]:
        # Lo que de verdad se sondeó según los XML, no lo que se suele sondear.
        alcance = f"{max(n_tcp)} puertos TCP" + (f" y {max(n_udp)} UDP" if max(n_udp) else "")
        resumen["texto"] = (f"nmap{'' if de_hoy else ' del ' + fecha} (hasta {alcance} por máquina) "
                            f"sobre {resumen['ips']} máquinas")
    return resumen


def estado_maquina(e: dict) -> str:
    """Estado de una IP en una frase, diciendo de cuándo es cada dato."""
    if not e.get("nmap"):
        return e["estado_perfil"]
    if e.get("nmap_fecha") and any(p.get("visto_el") for p in e["tcp"] + e["udp"]) or not e.get("sondeados_hoy"):
        return f"{e['estado_perfil']} · nmap del {e.get('nmap_fecha') or '?'}: {e['postura']}"
    return e["postura"]


def propagar_criticidad(activos: List[dict], mapa: Dict[str, dict]) -> None:
    """Un FQDN hereda la criticidad de la máquina donde vive.

    Si en 203.0.113.10 hay un Elasticsearch abierto, todos los nombres que apuntan
    a esa máquina están igual de expuestos: el atacante llega por la IP.
    """
    for a in activos:
        for ip in a["ips"]:
            e = mapa.get(ip)
            if not e or e.get("tercero"):
                continue
            for p in e["tcp"] + [u for u in e["udp"] if u["estado"] == "open"]:
                if ORDEN_RIESGO.get(p["criticidad"], 4) < ORDEN_RIESGO.get(a["criticidad"], 4):
                    a["criticidad"] = p["criticidad"]
                if p["criticidad"] in ("CRÍTICO", "ALTO"):
                    motivo = f"{p['puerto']}/{p['proto']} {p['motivo']}" + (
                        f" (visto el {p['visto_el']} con nmap, no comprobado hoy)" if p.get("visto_el") else "")
                    # El inventario del dominio ya pudo decirlo («puerto 8443 abierto…»).
                    if not any(re.search(rf"\b{p['puerto']}\b", m) for m in a["motivos"]):
                        a["motivos"].append(motivo)


def estado_activo(a: dict, mapa: Dict[str, dict]) -> str:
    if not a["resuelve"]:
        return "no resuelve"
    estados = []
    for ip in a["ips"]:
        e = mapa.get(ip)
        if not e:
            continue
        estados.append(estado_maquina(e))
    return " / ".join(sorted(set(estados))) if estados else "no barrido"


def puertos_activo(a: dict, mapa: Dict[str, dict], proto: str) -> List[dict]:
    vistos, salida = set(), []
    for ip in a["ips"]:
        e = mapa.get(ip, {})
        for p in e.get(proto) or []:
            num = p["puerto"]
            if num in vistos:
                continue
            vistos.add(num)
            salida.append(p)
    return sorted(salida, key=lambda p: p["puerto"])


# ============================================================
# 4. Salidas
# ============================================================
def clave_orden_activo(a: dict) -> tuple:
    return (ORDEN_RIESGO.get(a["criticidad"], 4),
            ORDEN_ENTORNO.get(a["entorno"], 3), a["fqdn"])


def agrupar_por_proveedor(activos: List[dict]) -> List[Tuple[str, List[dict]]]:
    grupos: Dict[str, List[dict]] = defaultdict(list)
    for a in activos:
        grupos[a["proveedor"]].append(a)

    def clave(par):
        nombre, lista = par
        return (1 if nombre == SIN_RESOLVER else 0, -len(lista), nombre)
    return [(n, sorted(l, key=clave_orden_activo)) for n, l in sorted(grupos.items(), key=clave)]


def fmt_puertos(puertos: List[dict]) -> str:
    salida = []
    for p in puertos:
        srv = p.get("servicio") or ""
        prod = p.get("producto") or ""
        etiqueta = (prod or srv or "?").strip()
        salida.append(f"{p['puerto']}/{etiqueta}" + (f" (visto el {p['visto_el']})" if p.get("visto_el") else "")
                      + ("?" if p.get("estado") == "open|filtered" else ""))
    return " ".join(salida)


def _es_privada(ip: str) -> bool:
    return not hosting.ip_publica(ip)


def maquinas_propias(mapa: Dict[str, dict]) -> List[str]:
    # Las IPs privadas publicadas en DNS (10.x de un registro interno) no son
    # alcanzables desde fuera: se señalan en la higiene, pero no se barren.
    return sorted((ip for ip, e in mapa.items()
                   if not e["tercero"] and ":" not in ip and not _es_privada(ip)),
                  key=lambda x: (mapa[x]["proveedor"], x))


def cifras(activos: List[dict], mapa: Dict[str, dict]) -> dict:
    """Las cifras de cabecera, contadas UNA vez y con lo que mide cada una.

    La consola, el Markdown y el HTML leen de aquí: así no pueden contradecirse.
    """
    propias = maquinas_propias(mapa)
    tcp = [p for ip in propias for p in mapa[ip]["tcp"]]
    udp = [p for ip in propias for p in mapa[ip]["udp"]]
    barridas = [ip for ip in propias if (mapa[ip].get("mirados") or {}).get("tcp") or mapa[ip].get("sondeados_hoy")]
    con_udp = [ip for ip in propias if (mapa[ip].get("sondeados_hoy") or {}).get("udp")]
    sin_dns = [a for a in activos if not a["resuelve"]]
    return {
        "activos": len(activos), "ips": len(mapa), "propias": len(propias),
        "proveedores": len({a["proveedor"] for a in activos} - {SIN_RESOLVER}),
        "no_productivos": sum(1 for a in activos if a["entorno"] in ("desarrollo", "preproduccion")),
        "tcp_hoy": sum(1 for p in tcp if not p.get("visto_el")),
        "tcp_antiguos": sum(1 for p in tcp if p.get("visto_el")),
        "udp_hoy": sum(1 for p in udp if not p.get("visto_el") and p["estado"] == "open"),
        "udp_dudosos": sum(1 for p in udp if p["estado"] == "open|filtered"),
        "maquinas_miradas": len(barridas), "maquinas_udp": len(con_udp),
        "criticos": sum(1 for a in activos if a["criticidad"] == "CRÍTICO"),
        "altos": sum(1 for a in activos if a["criticidad"] == "ALTO"),
        "sin_evaluar": sum(1 for a in activos if a["criticidad"] == "SIN EVALUAR"),
        "no_resuelven": len(sin_dns),
        "dns_sin_respuesta": sum(1 for a in sin_dns if a.get("estado_dns") == "sin_respuesta"),
    }


def _tarjeta_tcp(c: dict) -> Tuple[str, str]:
    if not c["maquinas_miradas"]:
        return "—", "puertos TCP: hoy no se han barrido" + (
            f" ({c['tcp_antiguos']} vistos por un nmap anterior)" if c["tcp_antiguos"] else "")
    return str(c["tcp_hoy"]), (f"puertos TCP abiertos en {c['maquinas_miradas']} de {c['propias']} máquinas"
                               + (f" (+{c['tcp_antiguos']} de un nmap anterior)" if c["tcp_antiguos"] else ""))


def _tarjeta_udp(c: dict) -> Tuple[str, str]:
    if not c["maquinas_udp"]:
        return "—", "puertos UDP: sin nmap de hoy"
    return str(c["udp_hoy"]), "puertos UDP abiertos" + (
        f" (+{c['udp_dudosos']} sin respuesta)" if c["udp_dudosos"] else "")


def contraste_externo(mapa: Dict[str, dict]) -> List[dict]:
    """Una fila por máquina propia con algo que ven otros y nosotros no, o sin contrastar.

    `puertos`: vistos por Shodan, Netlas o un nmap y no confirmados por el barrido.
    `cve`: los deduce Shodan por la versión del banner; NO están confirmados.
    """
    filas = []
    for ip in maquinas_propias(mapa):
        e = mapa[ip]
        propios = {p["puerto"] for p in e["tcp"] + e["udp"]}
        ajenos = {int(p): list(f) for p, f in (e.get("externos") or {}).items() if int(p) not in propios}
        for p in e.get("shodan") or []:
            if p not in propios and not any("Shodan" in f for f in ajenos.get(p, [])):
                ajenos.setdefault(p, []).append("Shodan InternetDB")
        barrida = bool((e.get("mirados") or {}).get("tcp") or e.get("sondeados_hoy"))
        if not barrida:
            # Sin barrido no hay con qué contrastar: decir «Shodan ve 80/443 y
            # nosotros no» de todas las máquinas era ruido.
            ajenos = {p: f for p, f in ajenos.items() if p not in (80, 443)}
        fallo = e.get("shodan_error", "")
        if ajenos or e.get("shodan_vulns") or fallo:
            filas.append({"ip": ip, "proveedor": e["proveedor"], "fqdns": e["fqdns"], "barrida": barrida,
                          "puertos": [{"puerto": p, "fuentes": f} for p, f in sorted(ajenos.items())],
                          "cve": list(e.get("shodan_vulns") or []), "fallo": fallo})
    return filas


def _guardar_csv(ruta: str, filas: List[list]) -> None:
    memoria = io.StringIO(newline="")
    csv.writer(memoria, delimiter=";").writerows([celda_csv(c) for c in f] for f in filas)
    escribir_atomico(ruta, memoria.getvalue().encode("utf-8"))


def escribir_csv(ruta: str, activos: List[dict], mapa: Dict[str, dict]) -> None:
    cols = ["proveedor", "dominio", "fqdn", "entorno", "criticidad", "ips", "ipv6", "cname",
            "servicio_cloud", "region", "asn", "as_name", "pais", "rdns", "tras_cdn",
            "es_tercero", "estado_maquina", "puertos_tcp", "puertos_udp", "servicios",
            "puertos_shodan", "resuelve", "motivos_riesgo", "primera_vez", "fuentes",
            "visto_en_ultima_pasada", "procedencia", "puertos_sin_confirmar", "cve_sin_confirmar"]
    filas: List[list] = [cols]
    ajenos = {f["ip"]: f for f in contraste_externo(mapa)}
    for prov, lista in agrupar_por_proveedor(activos):
        for a in lista:
            tcp = puertos_activo(a, mapa, "tcp")
            udp = puertos_activo(a, mapa, "udp")
            shodan = sorted({p for ip in a["ips"] for p in mapa.get(ip, {}).get("shodan", [])})
            tercero = " ".join(sorted({mapa[ip]["tercero"] for ip in a["ips"]
                                       if ip in mapa and mapa[ip]["tercero"]}))
            servicios = "; ".join(
                f"{p['puerto']}/{p['proto']} {nmap_import.resumen_servicio(p)}"
                for p in tcp + udp if p.get("servicio") or p.get("producto"))
            contraste = [ajenos[ip] for ip in a["ips"] if ip in ajenos]
            filas.append([
                prov, a["dominio"], a["fqdn"], ETIQUETA_ENTORNO.get(a["entorno"], "—"),
                a["criticidad"], " ".join(a["ips"]), " ".join(a["ipv6"]),
                " ".join(a["cnames"]), a["servicio_cloud"], a["region"], a["asn"],
                a["as_name"], a["pais"], a["rdns"], "sí" if a["tras_cdn"] else "no",
                tercero, estado_activo(a, mapa),
                " ".join(f"{p['puerto']}/{p.get('servicio') or '?'}" for p in tcp),
                " ".join(f"{p['puerto']}/{p.get('servicio') or '?'}" for p in udp),
                servicios, " ".join(str(p) for p in shodan),
                "sí" if a["resuelve"] else "no", "; ".join(a["motivos"]),
                a["primera_vez"], " ".join(a["fuentes"]),
                "sí" if a.get("en_ultima_pasada") else "no",
                a.get("procedencia", ""),
                " ".join(sorted({str(p["puerto"]) for f in contraste for p in f["puertos"]}, key=int)),
                " ".join(sorted({c for f in contraste for c in f["cve"]})),
            ])
    _guardar_csv(ruta, filas)


def escribir_csv_puertos(ruta: str, mapa: Dict[str, dict]) -> None:
    """Un CSV aparte con una fila por puerto: es el que se filtra y se ordena."""
    filas: List[list] = [["ip", "proveedor", "rdns", "fqdns", "protocolo", "puerto", "estado",
                          "razon", "servicio", "producto", "version", "extrainfo", "cpe",
                          "criticidad", "motivo", "comprobado"]]
    for ip in maquinas_propias(mapa):
        e = mapa[ip]
        for p in e["tcp"] + e["udp"]:
            filas.append([ip, e["proveedor"], e["rdns"], " ".join(e["fqdns"]),
                          p["proto"], p["puerto"], p["estado"], p.get("razon", ""),
                          p.get("servicio", ""), p.get("producto", ""),
                          p.get("version", ""), p.get("extrainfo", ""), p.get("cpe", ""),
                          p["criticidad"], p["motivo"],
                          f"visto el {p['visto_el']}" if p.get("visto_el") else "hoy"])
    _guardar_csv(ruta, filas)


def _numerador():
    """Numera las secciones que SALEN: con números fijos, faltaba el 4 si no había incidente."""
    n = {"i": 0}

    def siguiente() -> int:
        n["i"] += 1
        return n["i"]
    return siguiente


def _md(x) -> str:
    """Texto ajeno dentro de una tabla: ni parte la fila ni mete HTML."""
    # La barra invertida también: escrita delante de un corchete, anularía la nuestra.
    t = re.sub(r"([\\|\[\]])", r"\\\1", " ".join(str(x).split()))
    return t.replace("<", "&lt;").replace("`", "'")


def escribir_md(ruta: str, activos: List[dict], mapa: Dict[str, dict], meta: dict,
                fecha: str) -> None:
    L: List[str] = []
    propias = maquinas_propias(mapa)
    dominios = sorted({a["dominio"] for a in activos})
    L.append(f"# Inventario unificado de activos — {' + '.join(dominios)}\n")
    L.append(f"**Fecha:** {fecha} · **Activos:** {len(activos)} · "
             f"**IPs:** {len(mapa)} · **Máquinas propias:** {len(propias)}\n")
    L.append(f"> Origen: {', '.join(meta['origenes'])}.")
    c0 = cifras(activos, mapa)
    n = meta.get("nmap", {})
    fuentes_p = ([f"barrido propio perfil '{meta['perfil']}' ({meta['n_puertos']} puertos)"] if meta["n_puertos"] else []) \
        + ([n["texto"]] if n.get("texto") else [])
    L.append(f"> Puertos: {' + '.join(fuentes_p) or 'hoy no se han barrido'}. Contraste pasivo con Shodan InternetDB.")
    L.append("> " + " · ".join(f"**{v}** {t}" for v, t in (_tarjeta_tcp(c0), _tarjeta_udp(c0)))
             + (f" · **{c0['sin_evaluar']}** activos sin evaluar" if c0["sin_evaluar"] else "") + "\n")
    seccion = _numerador()

    L.append("\n## Resumen por proveedor\n")
    L.append("| Proveedor | Activos | IPs | Máq. propias | Producción | Preprod. | Desarrollo | Crít./Alto |")
    L.append("|---|---:|---:|---:|---:|---:|---:|---:|")
    for prov, lista in agrupar_por_proveedor(activos):
        ips = {ip for a in lista for ip in a["ips"]}
        mias = {ip for ip in ips if ip in mapa and not mapa[ip]["tercero"]}
        c = Counter(a["entorno"] for a in lista)
        ca = sum(1 for a in lista if a["criticidad"] in ("CRÍTICO", "ALTO"))
        L.append(f"| {prov} | {len(lista)} | {len(ips)} | {len(mias)} | {c['produccion']} | "
                 f"{c['preproduccion']} | {c['desarrollo']} | {ca} |")

    L.append(f"\n\n# {seccion()}. Inventario de activos\n")
    for prov, lista in agrupar_por_proveedor(activos):
        ips = {ip for a in lista for ip in a["ips"]}
        L.append(f"\n## {prov} — {len(lista)} activos · {len(ips)} IP(s)\n")
        L.append("| FQDN | Dominio | Entorno | Criticidad | IP(s) | Región / rDNS | "
                 "TCP abiertos | UDP abiertos |")
        L.append("|---|---|---|---|---|---|---|---|")
        for a in lista:
            ip_txt = " ".join(a["ips"]) if a["ips"] else "—"
            ubic = _md(a["region"] or a["rdns"] or a["as_name"][:40] or "—")
            tcp = _md(fmt_puertos(puertos_activo(a, mapa, "tcp"))) or "—"
            udp = _md(fmt_puertos(puertos_activo(a, mapa, "udp"))) or "—"
            L.append(f"| `{a['fqdn']}` | {a['dominio']} | {ETIQUETA_ENTORNO.get(a['entorno'],'—')} "
                     f"| {a['criticidad']} | {ip_txt} | {ubic} | {tcp} | {udp} |")

    L.append(f"\n\n# {seccion()}. Máquinas y servicios\n")
    L.append(f"{len(propias)} máquinas propias. Cada bloque es una IP real: es la unidad "
             "que se escanea y la unidad que se protege con un cortafuegos.\n")
    for ip in propias:
        e = mapa[ip]
        L.append(f"\n### {ip} — {e['proveedor']}\n")
        L.append(f"- **rDNS:** `{_md(e['rdns'] or '—')}` · **ASN:** {e['asn'] or '—'} "
                 f"({_md(e['as_name'] or '—')}) · **Región:** {e['region'] or '—'}")
        L.append(f"- **Criticidad:** {e['criticidad']} · **Estado:** {estado_maquina(e)}")
        L.append(f"- **Nombres que sirve ({len(e['fqdns'])}):** " +
                 ", ".join(f"`{f}`" for f in e["fqdns"]))
        if not e["tcp"] and not e["udp"]:
            L.append(f"\n> {_sin_puertos(e)}\n")
            continue
        L.append("\n| Proto | Puerto | Estado | Servicio | Producto y versión | Criticidad | Motivo |")
        L.append("|---|---:|---|---|---|---|---|")
        for p in e["tcp"] + e["udp"]:
            L.append(f"| {p['proto'].upper()} | {p['puerto']} | {p['estado']} "
                     f"| {_md(p.get('servicio') or '—')} | {_md(nmap_import.resumen_servicio(p))} "
                     f"| {p['criticidad']} | {_md(p['motivo'])}"
                     + (f" (visto el {p['visto_el']}, no comprobado hoy)" if p.get("visto_el") else "") + " |")

    externo = contraste_externo(mapa)
    if externo:
        L.append(f"\n\n# {seccion()}. Contraste con fuentes externas ({len(externo)} máquinas)\n")
        L.append(AVISO_EXTERNO + "\n")
        L.append("| IP | Nombres | Puertos sin confirmar | CVE sin confirmar | Nota |")
        L.append("|---|---|---|---|---|")
        for f in externo:
            L.append(f"| {f['ip']} | {', '.join(f['fqdns'][:4])}{' …' if len(f['fqdns']) > 4 else ''} | "
                     + ("; ".join(f"{p['puerto']} ({', '.join(p['fuentes'])})" for p in f["puertos"]) or "—")
                     + f" | {', '.join(f['cve']) or '—'} | {_nota_externa(f)} |")

    filas_inc = verificar_incidente(mapa)
    if filas_inc:
        L.append(f"\n\n# {seccion()}. Verificación del incidente del {INCIDENTE['fecha']} "
                 f"({INCIDENTE['fqdn']})\n")
        L.append(INCIDENTE["resumen"] + "\n")
        L.append("Este informe no cubre el incidente: solo comprueba, con el escaneo de hoy, "
                 "si los puertos implicados siguen accesibles desde Internet.\n")
        L.append("| Puerto | Proto | Estado hoy | Qué era |")
        L.append("|---:|---|---|---|")
        for f in filas_inc:
            L.append(f"| {f['puerto']} | {f['proto'].upper()} | **{f['estado']}** | {f['nota']} |")
        L.append("\n**IOC para bloquear o buscar**\n")
        for k, v in INCIDENTE.get("iocs", {}).items():
            L.append(f"- {k}: `{v}`")

    huerfanos = [a for a in activos if not a["resuelve"]]
    if huerfanos:
        L.append(f"\n\n# {seccion()}. Activos que no resuelven ({len(huerfanos)})\n")
        if c0["dns_sin_respuesta"]:
            L.append(f"**{c0['dns_sin_respuesta']} de ellos están sin comprobar:** el DNS no contestó.\n")
        L.append("Nombres vistos en certificados o fuentes pasivas que hoy no tienen "
                 "registro DNS. No son escaneables; conviene revisarlos por si son restos "
                 "de servicios retirados.\n")
        L.append("| FQDN | Dominio | Entorno | Visto por primera vez | Fuentes |")
        L.append("|---|---|---|---|---|")
        for a in sorted(huerfanos, key=clave_orden_activo):
            L.append(f"| `{a['fqdn']}` | {a['dominio']} | {ETIQUETA_ENTORNO.get(a['entorno'],'—')} "
                     f"| {a['primera_vez']} | {' '.join(a['fuentes'])} |")

    escribir_atomico(ruta, "\n".join(L) + "\n")


AVISO_EXTERNO = ("Puertos que otra fuente ha visto abiertos y nuestro barrido no ha confirmado: o están filtrados "
                 "para nosotros, o ya se han cerrado, o hoy no se han mirado. Los CVE los deduce Shodan por la "
                 "versión que anuncia el servicio: son pistas para revisar, NO fallos confirmados.")


def _nota_externa(f: dict) -> str:
    notas = []
    if not f["barrida"]:
        notas.append("hoy no se han barrido sus puertos")
    if f["fallo"]:
        notas.append(f"InternetDB no contestó ({f['fallo']})")
    return "; ".join(notas) or "—"


def _sin_puertos(e: dict) -> str:
    """Qué significa no tener puertos en la lista: que no hay, o que no se ha mirado."""
    if (e.get("mirados") or {}).get("tcp") or e.get("sondeados_hoy"):
        return "Ningún puerto abierto encontrado."
    return f"Puertos sin comprobar hoy ({e['estado_perfil']}) y sin nmap anterior."


ESTILO = enlaces.paleta(bg="papel", card="hoja", fg="tinta", muted="gris", line="raya", acc="link", crit="rojo", alto="naranja", medio="ocre", bajo="verde",
                        prod="link", pre="morado", dev="naranja", chip="hoja2") + """
a{color:var(--acc)}.busca{width:100%;font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);padding:10px 13px;margin:18px 0 0}
[hidden]{display:none!important}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 -apple-system,BlinkMacSystemFont,
"Segoe UI",Roboto,Helvetica,Arial,sans-serif;}
.wrap{max-width:1280px;margin:0 auto;padding:32px 16px 72px}
h1{font-size:27px;margin:0 0 6px}
h2{font-size:20px;margin:40px 0 12px;padding-bottom:7px;border-bottom:1px solid var(--line)}
h3{font-size:15.5px;margin:26px 0 8px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.sub{color:var(--muted);font-size:13.5px;margin-bottom:22px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(135px,1fr));gap:12px;margin:20px 0 6px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:13px 15px}
.kpi b{display:block;font-size:23px;line-height:1.2} .kpi span{color:var(--muted);font-size:12.5px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);
border-radius:10px;overflow:hidden;font-size:13.2px}
th{text-align:left;font-weight:600;color:var(--muted);font-size:11.5px;text-transform:uppercase;
letter-spacing:.04em;padding:9px 11px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:8px 11px;border-bottom:1px solid var(--line);vertical-align:top}
tr:last-child td{border-bottom:none}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.4px}
.tag{display:inline-block;padding:1px 7px;border-radius:99px;font-size:11.5px;font-weight:600;
border:1px solid currentColor;white-space:nowrap}
.CRITICO,.CRÍTICO{color:var(--crit)}.ALTO{color:var(--alto)}.MEDIO{color:var(--medio)}
.BAJO{color:var(--bajo)}.EVALUAR{color:var(--muted)}
.produccion{color:var(--prod)}.preproduccion{color:var(--pre)}.desarrollo{color:var(--dev)}
.muted{color:var(--muted)}
.maq{background:var(--card);border:1px solid var(--line);border-radius:12px;
padding:16px 18px;margin:16px 0}
.maq h3{margin:0 0 8px;font-size:17px}
.meta{color:var(--muted);font-size:12.8px;margin-bottom:6px}
.chips{margin:8px 0 12px}
.chip{display:inline-block;background:var(--chip);border-radius:6px;padding:2px 7px;
margin:2px 3px 2px 0;font-size:12px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.proto{display:inline-block;width:38px;font-weight:700;font-size:11px;letter-spacing:.04em}
.tcp{color:var(--acc)}.udp{color:var(--pre)}
.nota{background:var(--card);border:1px solid var(--line);border-left:3px solid var(--acc);
border-radius:8px;padding:12px 15px;margin:14px 0;font-size:13.5px}
.nota.alerta{border-left-color:var(--crit)}
.scroll{overflow-x:auto;-webkit-overflow-scrolling:touch}
@media(max-width:640px){.wrap{padding:22px 16px 60px}h1{font-size:21px}}
"""


def escribir_html(ruta: str, activos: List[dict], mapa: Dict[str, dict], meta: dict,
                  fecha: str) -> None:
    e = html.escape
    propias = maquinas_propias(mapa)
    dominios = sorted({a["dominio"] for a in activos})
    P: List[str] = []
    P.append('<!doctype html><html lang="es"><head><meta charset="utf-8">')
    P.append('<meta name="viewport" content="width=device-width,initial-scale=1">')
    P.append("<title>Inventario unificado de activos</title>")
    P.append(f"<style>{ESTILO}</style></head><body><div class='wrap'>")
    P.append("<h1>Inventario unificado de activos</h1>")
    n = meta.get("nmap", {})
    c0 = cifras(activos, mapa)
    seccion = _numerador()
    detalle = " + ".join(([f"barrido propio perfil '{meta['perfil']}'"] if meta["n_puertos"] else [])
                         + ([n["texto"]] if n.get("texto") else [])) or "puertos sin barrer hoy"
    P.append(f"<div class='sub'>{e(' + '.join(dominios))} · {fecha} · {e(detalle)} · "
             "contraste pasivo con Shodan InternetDB</div>")
    huerfanos = [a for a in activos if not a["resuelve"]]
    P.append("<div class='kpis'>")
    tarjetas = [(c0["activos"], "activos totales"), (c0["ips"], "IPs en DNS"), (c0["propias"], "máquinas propias"),
                (c0["proveedores"], "proveedores"), (c0["no_productivos"], "no productivos"),
                _tarjeta_tcp(c0), _tarjeta_udp(c0),
                (f"{c0['criticos']}/{c0['altos']}", "activos críticos / altos")]
    if c0["sin_evaluar"]:
        tarjetas.append((c0["sin_evaluar"], "activos sin evaluar (puertos sin mirar)"))
    for valor, etiqueta in tarjetas:
        P.append(f"<div class='kpi'><b>{valor}</b><span>{etiqueta}</span></div>")
    P.append("</div>")

    P.append("<input class='busca' type='search' placeholder='Buscar un nombre, una IP, un puerto' aria-label='Buscar en el inventario'>")
    P.append("<h2>Resumen por proveedor</h2><div class='scroll'><table><thead><tr>"
             "<th>Proveedor</th><th>Activos</th><th>IPs</th><th>Máq. propias</th>"
             "<th>Entornos</th><th>Crít./Alto</th></tr></thead><tbody>")
    for prov, lista in agrupar_por_proveedor(activos):
        ips = {ip for a in lista for ip in a["ips"]}
        mias = {ip for ip in ips if ip in mapa and not mapa[ip]["tercero"]}
        c = Counter(a["entorno"] for a in lista)
        tags = " ".join(f"<span class='tag {k}'>{ETIQUETA_ENTORNO[k]} {c[k]}</span>"
                        for k in ("produccion", "preproduccion", "desarrollo") if c[k])
        ca = sum(1 for a in lista if a["criticidad"] in ("CRÍTICO", "ALTO"))
        P.append(f"<tr><td><b>{e(prov)}</b></td><td>{len(lista)}</td><td>{len(ips)}</td>"
                 f"<td>{len(mias) or '—'}</td><td>{tags}</td><td>{ca or '—'}</td></tr>")
    P.append("</tbody></table></div>")

    P.append(f"<h2>{seccion()}. Inventario de activos</h2>")
    for prov, lista in agrupar_por_proveedor(activos):
        ips = {ip for a in lista for ip in a["ips"]}
        P.append(f"<h3 style='font-family:inherit;font-size:16px'>{e(prov)} "
                 f"<span class='muted' style='font-weight:400;font-size:13.5px'>"
                 f"— {len(lista)} activos · {len(ips)} IP(s)</span></h3>")
        P.append("<div class='scroll'><table><thead><tr><th>FQDN</th><th>Dominio</th>"
                 "<th>Entorno</th><th>Criticidad</th><th>IP(s)</th><th>Región / rDNS</th>"
                 "<th>TCP abiertos</th><th>UDP abiertos</th></tr></thead><tbody>")
        for a in lista:
            ip_txt = "<br>".join(f"<code>{e(ip)}</code>" for ip in a["ips"]) or "<span class='muted'>—</span>"
            ubic = e(a["region"] or a["rdns"] or a["as_name"][:40] or "—")

            def chips(pts):
                if not pts:
                    return "<span class='muted'>—</span>"
                return " ".join(
                    f"<span class='tag {p['criticidad']}'>{p['puerto']} "
                    f"{e((p.get('servicio') or '?')[:14])}"
                    + (f" · {e(p['visto_el'])}" if p.get("visto_el") else "") + "</span>" for p in pts)
            P.append(f"<tr><td><code>{e(a['fqdn'])}</code></td><td>{e(a['dominio'])}</td>"
                     f"<td><span class='tag {a['entorno']}'>{ETIQUETA_ENTORNO.get(a['entorno'],'—')}</span></td>"
                     f"<td><span class='tag {a['criticidad']}'>{a['criticidad']}</span></td>"
                     f"<td>{ip_txt}</td><td class='muted'>{ubic}</td>"
                     f"<td>{chips(puertos_activo(a, mapa, 'tcp'))}</td>"
                     f"<td>{chips(puertos_activo(a, mapa, 'udp'))}</td></tr>")
        P.append("</tbody></table></div>")

    P.append(f"<h2>{seccion()}. Máquinas y servicios</h2>")
    P.append(f"<div class='nota'>{len(propias)} máquinas propias. Cada bloque es una IP real: "
             "es la unidad que se escanea y la unidad que se protege con un cortafuegos. "
             "Las IPs de terceros (Microsoft 365, CloudFront) quedan fuera: aparecen en "
             "nuestro DNS pero no son máquinas nuestras.</div>")
    for ip in propias:
        m = mapa[ip]
        P.append("<div class='maq'>")
        P.append(f"<h3>{e(ip)} <span class='tag {m['criticidad']}'>{m['criticidad']}</span> "
                 f"<span class='muted' style='font-size:13.5px;font-family:inherit'>"
                 f"— {e(m['proveedor'])}</span></h3>")
        P.append(f"<div class='meta'>rDNS <code>{e(m['rdns'] or '—')}</code> · "
                 f"AS{e(m['asn'] or '—')} {e((m['as_name'] or '')[:50])} · "
                 f"región {e(m['region'] or '—')}</div>")
        P.append(f"<div class='meta'><b>Estado:</b> {e(estado_maquina(m))}</div>")
        P.append("<div class='chips'>" + " ".join(
            f"<span class='chip'>{e(f)}</span>" for f in m["fqdns"]) + "</div>")
        if not m["tcp"] and not m["udp"]:
            P.append(f"<div class='muted'>{e(_sin_puertos(m))}</div></div>")
            continue
        P.append("<div class='scroll'><table><thead><tr><th>Proto</th><th>Puerto</th>"
                 "<th>Estado</th><th>Servicio</th><th>Producto y versión</th>"
                 "<th>Criticidad</th><th>Motivo</th></tr></thead><tbody>")
        for p in m["tcp"] + m["udp"]:
            P.append(f"<tr><td><span class='proto {p['proto']}'>{p['proto'].upper()}</span></td>"
                     f"<td><code>{p['puerto']}</code></td><td class='muted'>{e(p['estado'])}</td>"
                     f"<td>{e(p.get('servicio') or '—')}</td>"
                     f"<td>{e(nmap_import.resumen_servicio(p))}</td>"
                     f"<td><span class='tag {p['criticidad']}'>{p['criticidad']}</span></td>"
                     f"<td class='muted'>{e(p['motivo'])}"
                     + (f" <b>(visto el {e(p['visto_el'])}, no comprobado hoy)</b>" if p.get("visto_el") else "")
                     + "</td></tr>")
        P.append("</tbody></table></div></div>")

    externo = contraste_externo(mapa)
    if externo:
        P.append(f"<h2>{seccion()}. Contraste con fuentes externas ({len(externo)} máquinas)</h2>")
        P.append(f"<div class='nota'>{e(AVISO_EXTERNO)}</div>")
        P.append("<div class='scroll'><table><thead><tr><th>IP</th><th>Nombres</th><th>Puertos sin confirmar</th>"
                 "<th>CVE sin confirmar</th><th>Nota</th></tr></thead><tbody>")
        for f in externo:
            puertos = "<br>".join(f"<code>{p['puerto']}</code> <span class='muted'>{e(', '.join(p['fuentes']))}</span>"
                                  for p in f["puertos"]) or "—"
            P.append(f"<tr><td><code>{e(f['ip'])}</code></td>"
                     f"<td>{e(', '.join(f['fqdns'][:4]))}{' …' if len(f['fqdns']) > 4 else ''}</td><td>{puertos}</td>"
                     f"<td class='muted'>{e(', '.join(f['cve'])) or '—'}</td><td class='muted'>{e(_nota_externa(f))}</td></tr>")
        P.append("</tbody></table></div>")

    destacados = [a for a in activos if a["criticidad"] in ("CRÍTICO", "ALTO")]
    if destacados:
        P.append(f"<h2>{seccion()}. Puntos de atención</h2><div class='nota alerta'>")
        for a in sorted(destacados, key=clave_orden_activo):
            P.append(f"<div><span class='tag {a['criticidad']}'>{a['criticidad']}</span> "
                     f"<b>{e(a['fqdn'])}</b> <code>{e(' '.join(a['ips']))}</code> — "
                     f"{e('; '.join(a['motivos']) or 'sin motivo registrado')}</div>")
        P.append("</div>")
    solo_previas = [a for a in activos if not a.get("en_ultima_pasada")]
    if solo_previas:
        P.append("<div class='nota'><b>" + str(len(solo_previas)) + " activos no aparecieron "
                 "en la última pasada</b> pero sí en otra de hoy. El descubrimiento de "
                 "subdominios no es determinista (el bruteforce de DNS y las fuentes pasivas "
                 "varían entre ejecuciones), así que este inventario es la <b>unión</b> de "
                 "todas las pasadas del día, no solo la última: " + ", ".join(
                     f"<code>{e(a['fqdn'])}</code>" for a in sorted(solo_previas,
                                                                    key=lambda x: x['fqdn']))
                 + ".</div>")

    filas_inc = verificar_incidente(mapa)
    if filas_inc:
        P.append(f"<h2>{seccion()}. Verificación del incidente del "
                 f"{e(INCIDENTE['fecha'])} ({e(INCIDENTE['fqdn'])})</h2>")
        P.append(f"<div class='nota'>{e(INCIDENTE['resumen'])}<br><br>"
                 "Este informe no cubre el incidente: solo comprueba, con el escaneo de hoy, "
                 "si los puertos implicados siguen accesibles desde Internet.</div>")
        P.append("<div class='scroll'><table><thead><tr><th>Puerto</th><th>Proto</th>"
                 "<th>Estado hoy</th><th>Qué era</th></tr></thead><tbody>")
        for f in filas_inc:
            cls = "CRÍTICO" if f["abierto"] else "BAJO" if f["comprobado"] else "MEDIO"
            P.append(f"<tr><td><code>{f['puerto']}</code></td>"
                     f"<td><span class='proto {f['proto']}'>{f['proto'].upper()}</span></td>"
                     f"<td><span class='tag {cls}'>{f['estado']}</span></td>"
                     f"<td class='muted'>{e(f['nota'])}</td></tr>")
        P.append("</tbody></table></div>")
        P.append("<div class='nota'><b>IOC para bloquear o buscar</b><br>" + "<br>".join(
            f"{e(k)}: <code>{e(v)}</code>" for k, v in INCIDENTE.get("iocs", {}).items()) + "</div>")

    if huerfanos:
        P.append(f"<h2>{seccion()}. Activos que no resuelven ({len(huerfanos)})</h2>")
        if c0["dns_sin_respuesta"]:
            P.append(f"<div class='nota alerta'><b>{c0['dns_sin_respuesta']} de ellos están sin comprobar:</b> "
                     "el DNS no contestó.</div>")
        P.append("<div class='nota'>Nombres vistos en certificados o fuentes pasivas que hoy no "
                 "tienen registro DNS. No son escaneables; conviene revisarlos por si son restos "
                 "de servicios retirados.</div>")
        P.append("<div class='scroll'><table><thead><tr><th>FQDN</th><th>Dominio</th>"
                 "<th>Entorno</th><th>Visto por primera vez</th><th>Fuentes</th>"
                 "</tr></thead><tbody>")
        for a in sorted(huerfanos, key=clave_orden_activo):
            P.append(f"<tr><td><code>{e(a['fqdn'])}</code></td><td>{e(a['dominio'])}</td>"
                     f"<td><span class='tag {a['entorno']}'>{ETIQUETA_ENTORNO.get(a['entorno'],'—')}</span></td>"
                     f"<td class='muted'>{e(a['primera_vez'])}</td>"
                     f"<td class='muted'>{e(' '.join(a['fuentes']))}</td></tr>")
        P.append("</tbody></table></div>")
    P.append(f"<div class='sub' style='margin-top:28px'>Generado a partir de "
             f"{e(', '.join(meta['origenes']))}"
             + (f" y {e(os.path.basename(n['dir']))}" if n.get("ips") else "") + ".</div>")
    # El buscador esconde filas y máquinas, y los apartados que se quedan vacíos.
    P.append("""</div><script>document.querySelector('.busca').addEventListener('input',function(){
var t=this.value.trim().toLowerCase(),ve=function(e){return !t||e.textContent.toLowerCase().indexOf(t)>=0};
document.querySelectorAll('.maq').forEach(function(m){m.hidden=!ve(m)});
document.querySelectorAll('.scroll').forEach(function(s){if(s.closest('.maq'))return;var n=0;
s.querySelectorAll('tbody tr').forEach(function(r){r.hidden=!ve(r);if(!r.hidden)n++});s.hidden=!n;
var h=s.previousElementSibling;if(h&&h.tagName==='H3')h.hidden=!n})});</script></body></html>""")
    escribir_atomico(ruta, enlaces.acabar("\n".join(P), propias))


# ============================================================
# main
# ============================================================
def main() -> int:
    ap = argparse.ArgumentParser(description="Inventario unificado multi-dominio")
    ap.add_argument("--fecha", default=dt.date.today().strftime("%d-%m-%Y"),
                    help="Fecha de las ejecuciones a fusionar (DD-MM-AAAA, def: hoy)")
    ap.add_argument("--nmap", default="",
                    help="Directorio con los XML de nmap (def: outputs/nmap_<fecha> o, si no hay, el último anterior)")
    ap.add_argument("--sin-internetdb", action="store_true",
                    help="No contrastar con Shodan InternetDB (sin red)")
    args = ap.parse_args()

    print(f"[*] Buscando ejecuciones del {args.fecha} en outputs/")
    ejecuciones = descubrir_ejecuciones(args.fecha)
    if not ejecuciones:
        print(f"[!] No hay ejecuciones con fecha {args.fecha}", file=sys.stderr)
        return 1
    for dom, slot in ejecuciones.items():
        base, pts = slot["base"], slot.get("puertos")
        print(f"    {dom}: base={base['dir']}  puertos={pts['dir'] if pts else 'NINGUNO'}")

    activos, mapa, meta = fusionar(ejecuciones)
    print(f"[+] {len(activos)} activos · {len(mapa)} IPs en DNS")

    dir_nmap = args.nmap or os.path.join(OUTPUTS, f"nmap_{args.fecha}")
    fecha_nmap = args.fecha
    if args.nmap:
        m = re.search(r"nmap_(\d{2}-\d{2}-\d{4})", args.nmap)
        fecha_nmap = m.group(1) if m else args.fecha
    elif not glob.glob(os.path.join(dir_nmap, "*.xml")):
        anterior, fecha_anterior = nmap_import.ultimo_directorio(OUTPUTS, args.fecha)
        if anterior:
            dir_nmap, fecha_nmap = anterior, fecha_anterior
    meta["nmap"] = integrar_nmap(mapa, dir_nmap, fecha_nmap, fecha_nmap == args.fecha)
    for d in meta["nmap"]["descartados"]:
        print(f"    [!] nmap: {d['fichero']} no se ha podido usar: {d['motivo']}")
    if meta["nmap"]["ips"]:
        print(f"[+] {meta['nmap']['texto']} · "
              f"{meta['nmap']['tcp']} TCP y {meta['nmap']['udp']} UDP abiertos "
              f"({os.path.basename(dir_nmap)})")
    elif meta["nmap"]["leidos"]:
        print(f"    [!] nmap: los XML de {os.path.basename(dir_nmap)} no contienen ninguna máquina de este inventario")
    else:
        print(f"[i] Sin datos de nmap en {dir_nmap}")
    propagar_criticidad(activos, mapa)

    propias = maquinas_propias(mapa)
    print(f"[+] {len(propias)} máquinas propias ({len(mapa) - len(propias)} IPs de terceros)")

    if not args.sin_internetdb:
        print(f"[*] Contrastando {len(propias)} IPs con Shodan InternetDB (sin créditos)")
        datos = consultar_internetdb(propias, os.path.join(OUTPUTS, ".internetdb_cache.json"))
        for ip, d in datos.items():
            mapa[ip]["shodan"] = d.get("puertos") or []
            mapa[ip]["shodan_vulns"] = d.get("vulns") or []
            mapa[ip]["shodan_error"] = "" if d.get("consultado", True) else (d.get("error") or "sin respuesta")
    # Los avisos van con «[!]»: main.py los reenvía a la consola.
    for f in contraste_externo(mapa):
        vistos = ", ".join(f"{p['puerto']} ({', '.join(p['fuentes'])})" for p in f["puertos"])
        if vistos:
            print(f"    [!] {f['ip']}: otras fuentes ven {vistos} y nosotros no"
                  + ("" if f["barrida"] else " (hoy no se ha barrido)"))
        if f["cve"]:
            print(f"    [i] {f['ip']}: Shodan asocia {len(f['cve'])} CVE por versión, sin confirmar")
        if f["fallo"]:
            print(f"    [!] {f['ip']}: InternetDB no contestó ({f['fallo']}): sin contrastar")

    destino = os.path.join(OUTPUTS, f"inventario_unificado_{args.fecha}")
    os.makedirs(destino, exist_ok=True)
    base = os.path.join(destino, f"inventario_unificado_{args.fecha}")
    escribir_csv(base + ".csv", activos, mapa)
    escribir_csv_puertos(os.path.join(destino, f"puertos_servicios_{args.fecha}.csv"), mapa)
    escribir_md(base + ".md", activos, mapa, meta, args.fecha)
    escribir_html(base + ".html", activos, mapa, meta, args.fecha)
    informe_unico.poner_al_dia(OUTPUTS, args.fecha, sorted({a["dominio"] for a in activos}))
    escribir_atomico(os.path.join(destino, "maquinas_a_escanear.txt"), "\n".join([
        f"# Máquinas propias — {args.fecha}",
        f"# {len(mapa)} IPs en DNS menos {len(mapa)-len(propias)} de terceros, IPv6 o privadas.",
        "# Listo para: nmap -iL maquinas_a_escanear.txt", *propias]) + "\n")

    # Higiene DNS unificada: un único .txt para Sistemas con los de todos los
    # dominios del día (cada escaneo deja el suyo en su carpeta).
    ruta_hig = escribir_higiene_unificada(ejecuciones, destino, args.fecha)
    if ruta_hig:
        print(f"[+] Higiene DNS unificada: {os.path.basename(ruta_hig)}")
    ruta_cambios = escribir_cambios_dns(ejecuciones, destino, args.fecha)
    if ruta_cambios:
        print(f"[+] Cambios DNS (nuevos / borrados / qué hacer): {os.path.basename(ruta_cambios)}")
    print(f"[+] Escrito en {destino}/")
    return 0


def escribir_higiene_unificada(ejecuciones: Dict[str, Dict[str, dict]], destino: str, fecha: str) -> str:
    """Concatena los .txt de higiene DNS de cada dominio con un resumen conjunto arriba."""
    piezas: List[Tuple[str, str, dict, dict]] = []
    for dom, slot in ejecuciones.items():
        carpeta = os.path.join(OUTPUTS, slot["base"]["dir"])
        txts = sorted(glob.glob(os.path.join(carpeta, "*_higiene_dns_*.txt")), key=os.path.getmtime)
        if not txts:
            continue
        with open(txts[-1], encoding="utf-8") as fh:
            contenido = fh.read()
        # Resumen rápido a partir del inventario (ya cargado) para la cabecera.
        datos = slot["base"]["datos"]
        hig = (_higiene_guardada(carpeta) or {}).get("resumen") or {}
        piezas.append((dom, contenido, hig, {
            "huerfanos": len(datos.get("huerfanos_balanceador") or []),
            "certs": cifra(len(datos.get("certificados_con_problemas") or []), estado.de_certificados(datos)),
            "caidos": len(datos.get("servicios_caidos") or []),
            "fuera_infra": len(datos.get("fuera_infra_conocida") or []),
            "colgantes": len(datos.get("cnames_colgantes") or []),
        }))
    if not piezas:
        return ""
    ruta = os.path.join(destino, f"higiene_dns_{fecha}.txt")
    L = ["#" * 79, f"#  HIGIENE DNS UNIFICADA — {' + '.join(p[0] for p in piezas)}   ·   {fecha}", "#" * 79, "",
         "QUÉ HAY QUE HACER, POR DOMINIO (el veredicto, el mismo que en cada bloque de abajo):"]
    for dom, _, hig, _r in piezas:
        if hig:
            L.append(f"  {dom:<16} BORRAR={hig.get('borrar', 0):<3} ARREGLAR={hig.get('arreglar', 0):<3} "
                     f"REVISAR={hig.get('revisar', 0):<3} MIGRADOS={hig.get('migrados', 0):<3} OK={hig.get('ok', 0)}")
        else:
            L.append(f"  {dom:<16} (sin análisis en JSON: ver su bloque)")
    L += ["", "QUÉ SE HA VISTO (síntomas; un nombre puede tener varios y NO todos piden acción):"]
    for dom, _, _h, r in piezas:
        L.append(f"  {dom:<16} sin servicio en el balanceador={r['huerfanos']:<3} certificado con problema={r['certs']:<3} "
                 f"caídos={r['caidos']:<3} IP fuera de infra={r['fuera_infra']:<3} CNAME colgantes={r['colgantes']}")
    L += ["  «Sin servicio en el balanceador» cuenta también nombres en uso que no son una web (están declarados",
          "  en la configuración o confirmados por la casa): por eso puede ser mayor que BORRAR.",
          "", "Cada bloque de abajo es el .txt de higiene de un dominio, tal cual lo generó main.py.", ""]
    for dom, contenido, _h, _r in piezas:
        L += ["", "#" * 79, f"#  {dom}", "#" * 79, "", contenido.rstrip("\n")]
    escribir_atomico(ruta, "\n".join(L) + "\n")
    return ruta


def _higiene_guardada(carpeta: str) -> Optional[dict]:
    """El JSON de higiene que dejó main.py en la carpeta del escaneo (None si no hay o no vale)."""
    jsons = sorted(glob.glob(os.path.join(carpeta, "*_higiene_dns_*.json")), key=os.path.getmtime)
    if jsons:
        try:
            with open(jsons[-1], encoding="utf-8") as fh:
                h = json.load(fh)
            if isinstance(h, dict) and h.get("status") == "success":
                return h
        except (OSError, json.JSONDecodeError):
            pass
    return None


def _analisis_higiene(dom: str, slot: dict, dominios: List[str]) -> Optional[dict]:
    """Análisis de higiene del dominio: el JSON guardado por main.py o, si no lo hay, se recalcula."""
    carpeta = os.path.join(OUTPUTS, slot["base"]["dir"])
    guardada = _higiene_guardada(carpeta)
    if guardada:
        return guardada
    try:
        from scripts.modules import dns_hygiene
        from scripts.modules.dns_zone import find_zone_file, load_zone
        rz = find_zone_file(dom)
        zone = load_zone(rz, dom) if rz else None
        return dns_hygiene.analizar(slot["base"]["datos"], dom, OUTPUTS, carpeta, zone=zone, fuentes={},
                                    infra_configurada=bool(slot["base"]["datos"].get("infra_conocida")),
                                    dominios_propios=dominios)
    except Exception as exc:  # noqa: BLE001
        print(f"  [!] No se pudo analizar la higiene de {dom}: {exc}", file=sys.stderr)
        return None


def escribir_cambios_dns(ejecuciones: Dict[str, Dict[str, dict]], destino: str, fecha: str) -> str:
    """El .txt de cambios: qué DNS salen ahora, cuáles se han borrado y qué tiene que hacer Sistemas.

    Una sola lectura, ordenada por dominio y por prioridad. Las listas largas
    (migrados, inactivos) van en líneas compactas para no enterrar lo importante.
    """
    dominios = sorted(ejecuciones)
    piezas: List[Tuple[str, dict, Dict[str, dict]]] = []
    # El dominio con más nombres primero: es el que concentra el trabajo.
    orden = sorted(ejecuciones.items(), key=lambda kv: -len(kv[1]["base"]["datos"].get("activos", [])))
    for dom, slot in orden:
        h = _analisis_higiene(dom, slot, dominios)
        if h:
            por_host = {a["host"]: a for a in slot["base"]["datos"].get("activos", [])}
            piezas.append((dom, h, por_host))
    if not piezas:
        return ""

    L: List[str] = []
    S1, S2 = "#" * 79, "=" * 79
    S3 = "-" * 79

    def linea_host(host: str, por_host: Dict[str, dict], extra: str = "") -> str:
        a = por_host.get(host, {})
        ips = " ".join((a.get("ips") or []) + (a.get("ipv6") or []))
        ips = (ips[:36] + "…") if len(ips) > 37 else ips
        donde = a.get("infra_conocida") or a.get("proveedor") or ""
        est = a.get("estado_web") or a.get("estado_dns") or ""
        fuentes = ",".join(f for f in (a.get("fuentes") or []) if f)[:34]
        return f"  {host:<40} {ips or '-':<38} {donde[:24]:<24} {est:<17} {extra or fuentes}"

    L += [S1, f"#  DNS: QUÉ HA CAMBIADO Y QUÉ HAY QUE HACER — {' + '.join(dominios)}   ·   {fecha}", S1, ""]
    L += ["EN UNA PANTALLA"]
    for dom, h, _ in piezas:
        r, c, ac = h["resumen"], h["comparativa"], h["acciones"]
        base_txt = f"vs {c.get('fecha_anterior', '?')}" if c.get("disponible") else "sin inventario previo"
        L.append(f"  {dom:<12} {r['total']:>3} nombres ({r['resuelven']} resuelven) · {base_txt}: "
                 f"nuevos {len(c.get('nuevos', []))} · borrados {len(c.get('borrados', []))} · "
                 f"limpiados {len(c.get('limpiados', []))} · colgados {len([x for x in ac['borrar'] if 'colgante' in x.get('motivo', '')])}")
        L.append(f"  {'':<12} para Sistemas → BORRAR {r['borrar']} · ARREGLAR {r['arreglar']} · REVISAR {r['revisar']} "
                 f"· migrados {r.get('migrados', 0)} · OK {r['ok']} · inactivos {r['inactivos']} · sin comprobar {r.get('sin_comprobar', 0)}"
                 + (f" · ¡{r['inventariar']} IP propias sin declarar!" if r.get("inventariar") else ""))
    L += ["",
          "Cómo leer esto:",
          "  NUEVO      = existe en DNS y no se conocía en la fecha base. Se indica de qué fuente",
          "               ha salido (zona_dns, lista_interna, crtsh, subfinder…).",
          "  SIN COMPROBAR = el DNS no contestó: no se sabe si existe; no es un borrado.",
          "  BORRADO    = estaba, resolvía, y hoy ya no aparece Y da NXDOMAIN en vivo.",
          "  LIMPIADO   = las fuentes OSINT aún lo recuerdan, pero antes resolvía y hoy es NXDOMAIN.",
          "  COLGADO    = CNAME vivo hacia un destino que no existe: riesgo de secuestro. Borrar YA.",
          "  INACTIVO   = NXDOMAIN; no hay registro que borrar, envejece solo en las fuentes.",
          "  Antes de dar un nombre por borrado se resuelve EN VIVO: el descubrimiento pasivo",
          "  no es determinista y un nombre puede faltar en un escaneo sin haberse borrado.", ""]

    for dom, h, por_host in piezas:
        r, c, ac = h["resumen"], h["comparativa"], h["acciones"]
        L += [S2, f"{dom}", S2]
        if c.get("disponible"):
            L.append(f"Base de comparación: {os.path.basename(os.path.dirname(c.get('anterior', ''))) or c.get('anterior', '')}  "
                     f"({c.get('total_anterior', 0)} → {c.get('total_actual', 0)} nombres)")
        L.append("")

        nuevos = sorted(c.get("nuevos", []))
        L += [S3, f"1. NUEVOS — no estaban en el inventario base  ({len(nuevos)})", S3]
        if nuevos:
            # Agrupados para que se lea: primero lo que pide acción, luego lo que
            # está en servicio, y al final las listas largas en una línea.
            accion_por_host = {}
            for clave, etiqueta in (("borrar", "BORRAR"), ("arreglar", "ARREGLAR"), ("revisar", "REVISAR")):
                for x in ac.get(clave, []):
                    accion_por_host.setdefault(x["host"], (etiqueta, x.get("motivo", "")))
            con_accion = [hst for hst in nuevos if hst in accion_por_host]
            no_resuelven = [hst for hst in nuevos if hst not in accion_por_host
                            and not por_host.get(hst, {}).get("resuelve")]
            migrados = [hst for hst in nuevos if hst not in accion_por_host
                        and por_host.get(hst, {}).get("estado_web") == "migrado"]
            resto = [hst for hst in nuevos if hst not in accion_por_host
                     and hst not in no_resuelven and hst not in migrados]
            fuentes_nuevos = Counter(f for hst in nuevos for f in (por_host.get(hst, {}).get("fuentes") or []))
            L.append("  De dónde han salido: " + ", ".join(f"{k} {v}" for k, v in fuentes_nuevos.most_common(6)))
            L.append("")
            L.append(f"  1a. Nuevos que piden acción (detalle en el punto 5)  ({len(con_accion)})")
            for hst in con_accion:
                et, mot = accion_por_host[hst]
                L.append(f"      {hst:<38} {et:<9} {mot[:90]}")
            L.append("")
            L.append(f"  1b. Nuevos en servicio  ({len(resto)})")
            if resto:
                L.append(f"  {'nombre':<40} {'IP':<38} {'dónde':<24} {'estado web':<17} fuente")
                L += [linea_host(hst, por_host) for hst in resto]
            L.append("")
            L.append(f"  1c. Nuevos que redirigen a otro dominio propio (migrados)  ({len(migrados)})")
            if migrados:
                L.append("      " + ", ".join(migrados))
            L.append("")
            L.append(f"  1d. Nuevos que NO resuelven (nombres que alguien apuntó y ya no existen)  ({len(no_resuelven)})")
            if no_resuelven:
                L.append("      " + ", ".join(no_resuelven))
        else:
            L.append("  (ninguno)")
        L.append("")

        for clave, texto in (("redescubiertos", "Vuelven a aparecer, pero ya se conocían de antes (no son altas)"),
                             ("nuevos_sin_dns", "Mencionados ahora por alguna fuente, pero NO existen en DNS (nada que hacer)"),
                             ("sin_comprobar", "SIN COMPROBAR: el DNS no contestó (no se dan por borrados)")):
            nombres = [x["host"] if isinstance(x, dict) else x for x in c.get(clave) or []]
            if nombres:
                L += [f"  {texto}  ({len(nombres)})", "      " + ", ".join(nombres), ""]

        L += [S3, f"2. BORRADOS CONFIRMADOS — resolvían, hoy NXDOMAIN  ({len(c.get('borrados', []))})", S3]
        for x in c.get("borrados", []):
            L.append(f"  {x['host']:<40} {x.get('antes', ''):<38} [{x.get('proveedor_antes', '')}]")
        if not c.get("borrados"):
            L.append("  (ninguno)")
        L.append("")

        L += [S3, f"3. LIMPIADOS POR SISTEMAS — aún en fuentes OSINT, ya NXDOMAIN  ({len(c.get('limpiados', []))})", S3]
        for x in c.get("limpiados", []):
            L.append(f"  {x['host']:<40} antes {x.get('antes', ''):<32} [{x.get('proveedor_antes', '')}]")
        if not c.get("limpiados"):
            L.append("  (ninguno)")
        L.append("")

        if c.get("ausentes_vivos"):
            L += [S3, f"4. AUSENTES DEL ESCANEO PERO AÚN RESUELVEN — NO son borrados  ({len(c['ausentes_vivos'])})", S3]
            for x in c["ausentes_vivos"]:
                L.append(f"  {x['host']:<40} ahora {x.get('ahora', '')}")
            L.append("")
        if c.get("olvidados"):
            L += [S3, f"   Restos que ya no aparecen (ya eran NXDOMAIN en la base)  ({len(c['olvidados'])})", S3,
                  "  " + ", ".join(x["host"] for x in c["olvidados"]), ""]

        colgados = [x for x in ac["borrar"] if "colgante" in x.get("motivo", "")]
        huerfanos = [x for x in ac["borrar"] if x not in colgados]
        L += [S3, "5. QUÉ TIENE QUE HACER SISTEMAS", S3]
        peligrosos = [x for x in colgados if "sin riesgo" not in x.get("motivo", "")]
        L.append(f"  >>> BORRAR — CNAME colgantes  ({len(colgados)}"
                 + (f", {len(peligrosos)} con riesgo de secuestro" if peligrosos else ", ninguno con riesgo de secuestro") + ")")
        for x in colgados:
            L.append(f"      {x['host']:<38} {x['motivo']}")
        L.append(f"  >>> BORRAR — huérfanos en el balanceador  ({len(huerfanos)})")
        for x in huerfanos:
            L.append(f"      {x['host']:<38} {x.get('donde', '')}: {x['motivo']}")
        L.append(f"  >>> ARREGLAR  ({len(ac['arreglar'])})")
        for x in ac["arreglar"]:
            L.append(f"      {x['host']:<38} {x['motivo']}")
            L.append(f"      {'':<38} → {x.get('accion', '')}")
        L.append(f"  >>> REVISAR  ({len(ac['revisar'])})")
        for x in ac["revisar"]:
            L.append(f"      {x['host']:<38} {x['motivo']}")
            L.append(f"      {'':<38} → {x.get('accion', '')}")
        mig = ac.get("migrados", [])
        L.append(f"  >>> MIGRADOS — redirigen a otro dominio propio; borrables al terminar la migración  ({len(mig)})")
        if mig:
            L.append("      " + ", ".join(x["host"] for x in mig))
        inv_ips = ac.get("inventariar", [])
        if inv_ips:
            L.append(f"  >>> PARA LA HERRAMIENTA — IPs propias sin declarar en infra_conocida.json  ({len(inv_ips)})")
            for e in inv_ips:
                L.append(f"      {e['ip']:<18} {e.get('proveedor', '') or '?':<14} {len(e['hosts'])} nombre(s) · cert {e['certificado']}")
            L.append("      (bloque JSON listo para pegar al final del higiene_dns_*.txt del dominio)")
        L.append("")

        mudos = ac.get("sin_comprobar", [])
        if mudos:
            L += [S3, f"SIN COMPROBAR: el DNS no contestó, no se sabe si existen  ({len(mudos)})", S3,
                  "  " + ", ".join(x["host"] for x in mudos), ""]
        inact = ac.get("inactivos", [])
        L += [S3, f"6. INACTIVOS — NXDOMAIN, nada que borrar  ({len(inact)})", S3]
        if inact:
            L.append("  " + ", ".join(x["host"] for x in inact))
        else:
            L.append("  (ninguno)")
        L.append("")

        z = h.get("zona") or {}
        if z.get("disponible"):
            res = z.get("resumen", {})
            L += [S3, "7. ZONA DNS AUTORITATIVA vs. LO QUE SE VE DESDE FUERA", S3]
            if res.get("parcial"):
                L.append("  ¡OJO! la zona cargada es PARCIAL: falta la exportación completa de Route 53.")
            L.append(f"  Registros de la zona que no resuelven en vivo : {len(z.get('zona_no_resuelve', []))}"
                     + ("  → " + ", ".join(x['host'] for x in z['zona_no_resuelve'][:12]) if z.get('zona_no_resuelve') else ""))
            if z.get("zona_sin_comprobar"):
                L.append(f"  Registros de la zona sin comprobar (no se sabe) : {len(z['zona_sin_comprobar'])}"
                         "  → " + ", ".join(x['host'] for x in z['zona_sin_comprobar'][:12]))
            L.append(f"  Resolución en vivo que discrepa de la zona     : {len(z.get('zona_discrepa', []))}"
                     + ("  → " + ", ".join(x['host'] for x in z['zona_discrepa'][:12]) if z.get('zona_discrepa') else ""))
            L.append(f"  Nombres vivos que NO están en la zona cargada  : {len(z.get('fuera_de_zona_vivos', []))}")
            L.append("")
        elif z.get("ilegible"):
            L += [S3, f"7. ZONA DNS AUTORITATIVA: sin comparar, el fichero {z['ilegible']} no se pudo leer", S3, ""]
        else:
            L += [S3, "7. ZONA DNS AUTORITATIVA: no cargada (pon la exportación en dns_zones/<dominio>.json)", S3, ""]

    ruta = os.path.join(destino, f"dns_salen_y_borrados_{fecha}.txt")
    escribir_atomico(ruta, "\n".join(L) + "\n")
    return ruta


if __name__ == "__main__":
    sys.exit(main())
