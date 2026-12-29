#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Higiene DNS: qué registros sobran, cuáles están rotos y qué ha cambiado.

El inventario (asset_inventory.py) sabe de cada nombre a qué IP va, qué
responde y qué certificado sirve. Este módulo convierte esa foto en una lista
de TRABAJO para el equipo de Sistemas, que es quien borra y arregla DNS:

    BORRAR    → registros que ya no sirven para nada: apuntan a un balanceador
                que no los conoce (página por defecto), o a un CNAME muerto.
                Borrar un nombre en uso es el peor fallo posible: si queda
                cualquier duda (otro puerto abierto, puertos sin mirar, código
                sin consultar, otro registro que lo usa) el nombre va a REVISAR.
    ARREGLAR  → el nombre sigue en uso pero algo falla: certificado caducado o
                que no cubre el nombre, servicio caído, sin HTTPS.
    REVISAR   → no es un error seguro pero huele: IPs que no son de nuestra
                infraestructura conocida, nombres de desarrollo servidos
                desde el balanceador de producción, redirecciones a otro
                dominio (migraciones a medias)…

Si hay exportación de la zona (dns_zone.py), además se cruza lo que DICE la
zona con lo que se VE desde fuera: registros de la zona que no resuelven,
nombres descubiertos que no están en la zona (gestionados en otro sitio o
restos históricos) y registros a los que ninguna fuente externa llega.

Y, como la revisión es semanal, se compara con el inventario anterior:
nombres nuevos, nombres LIMPIADOS (antes resolvían y ahora NXDOMAIN) y nombres
que ya no aparecen. Antes de dar un nombre por borrado se resuelve EN VIVO:
el descubrimiento pasivo no es determinista y un nombre puede faltar en un
escaneo aunque su registro siga existiendo.

Salida: un .txt legible (el que se le pasa a Sistemas) y un dict para que el
informe HTML/Markdown pinte lo mismo.
"""

import glob
import json
import ipaddress
import os
import re
import secrets
import time
from typing import Dict, List, Optional, Sequence

from . import estado
from .asset_inventory import resolve_host
from .cambios_amenazas import certificados, tramo_cert
from .diffing import _momento
from .dns_zone import DnsZone, find_zone_file
from .report_util import cifra
from .utils import escribir_atomico, get_logger, run_parallel

log = get_logger()

# Estados web que significan "este DNS no sirve a nadie".
ESTADOS_HUERFANOS = ("sin_backend",)
# El mismo nombre sin «www.» tiene una web que funciona.
_WEB_VIVA = ("ok", "redirige", "restringido")
# Estados que significan "hay algo pero está mal".
ESTADOS_ROTOS = ("caido", "solo_http", "backend_apagado")
# Nombres de servicio de Microsoft 365 / Exchange Online: existen para el correo
# y la autoconfiguración de clientes, no para servir una web. Que no contesten
# en 443 es lo normal, no un fallo.
_NOMBRES_SERVICIO_M365 = ("autodiscover", "lyncdiscover", "sip", "enterpriseregistration",
                          "enterpriseenrollment", "msoid")
_DESTINOS_M365 = (".microsoft.com", ".windows.net", ".outlook.com", ".office.com", ".lync.com",
                  ".microsoftonline.com", ".office365.com")
_PROVEEDORES_SIN_WEB = ("Microsoft 365", "Exchange Online", "Google Workspace")
# Dominios de fabricante bajo los que un tercero NO puede registrar nombres: un
# CNAME colgante hacia ellos es un registro muerto, no un secuestro posible.
# (S3, Azure websites, GitHub Pages, Heroku… sí son reclamables: se dejan fuera.)
_DOMINIOS_NO_REGISTRABLES = ("lync.com", "outlook.com", "office.com", "office365.com", "microsoft.com",
                             "microsoftonline.com", "google.com", "googlehosted.com", "apple.com",
                             "salesforce.com", "force.com", "zoom.us", "slack.com")


def es_config_infra(origen: str) -> bool:
    """¿El fichero (`repo:ruta`) es configuración que PUBLICA el nombre?

    Solo cuentan las reglas del balanceador (Terraform) y los `server_name` de
    nginx: ahí un nombre declarado es un nombre servido. Que el código lo
    mencione en otro sitio (lista de dominios del certificado, ajustes de una
    app, un README) no demuestra que haya nada detrás.
    """
    ruta = origen.split(":", 1)[-1].lower()
    return ruta.endswith("/lb/terragrunt.hcl") or ("/sites/" in ruta and ruta.endswith(".conf"))


def _ip_normal(ip: str) -> str:
    """La misma IP escrita siempre igual: «2001:DB8:0:0::1» y «2001:db8::1» son la misma."""
    try:
        return str(ipaddress.ip_address(str(ip).strip()))
    except ValueError:
        return str(ip).strip().lower()


def _es_privada(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    # «not is_global» cubre también el rango CGNAT (100.64.0.0/10), que tampoco
    # es alcanzable desde Internet.
    return not addr.is_global


def _cert_cubre_dominio_propio(nombres, propios) -> str:
    """Primer nombre del certificado que pertenece a un dominio propio ('' si ninguno)."""
    for n in nombres or []:
        base = n[2:] if n.startswith("*.") else n
        if any(base == d or base.endswith("." + d) for d in propios):
            return n
    return ""


def ips_propias_por_certificado(activos: List[Dict], propios: Sequence[str]) -> Dict[str, Dict]:
    """IPs que, sin estar en infra_conocida.json, sirven un certificado de un dominio propio.

    Nadie puede presentar un certificado válido de *.ejemplo.com salvo quien
    controla el dominio: una IP desconocida que lo sirve es NUESTRA (una VM, un
    balanceador sin declarar). No hay que apagarla: hay que inventariarla.
    """
    out: Dict[str, Dict] = {}
    for a in activos:
        if a.get("ip_reconocida") or a.get("es_tercero") or a.get("tras_cdn"):
            continue
        tls = a.get("tls") or {}
        if not tls.get("comprobado"):
            continue
        cert = _cert_cubre_dominio_propio(tls.get("nombres"), propios)
        if not cert:
            continue
        for ip in a.get("ips", []):
            e = out.setdefault(ip, {"ip": ip, "hosts": [], "certificado": cert,
                                    "proveedor": a.get("proveedor", ""), "asn": a.get("asn", ""),
                                    "entornos": set()})
            e["hosts"].append(a["host"])
            e["entornos"].add((a.get("entorno_info") or {}).get("entorno", ""))
    for e in out.values():
        e["hosts"] = sorted(set(e["hosts"]))
        ents = {x for x in e["entornos"] if x}
        e["entorno"] = ents.pop() if len(ents) == 1 else ("mixto" if ents else "")
        e["entornos"] = sorted(ents) if len(ents) > 1 else []
    return dict(sorted(out.items(), key=lambda kv: -len(kv[1]["hosts"])))


# ============================================================
# Comparación con el inventario anterior
# ============================================================
def _inventarios_previos(output_dir: str, domain: str, excluir_dir: str = "") -> List[str]:
    """Rutas de los JSON de inventario anteriores de este dominio, más reciente primero."""
    slug = domain.replace(".", "_")
    patrones = [
        os.path.join(output_dir, f"{slug}_*", f"{slug}_inventario_activos_*.json"),
        os.path.join(output_dir, f"{slug}_inventario_activos_*.json"),
    ]
    rutas = []
    for p in patrones:
        rutas += glob.glob(p)
    excluir_dir = os.path.abspath(excluir_dir) if excluir_dir else ""
    rutas = [r for r in rutas
             if not excluir_dir or not os.path.abspath(r).startswith(excluir_dir + os.sep)]
    # Por la fecha de su nombre: la de modificación cambia al copiar la carpeta de salidas.
    return sorted(set(rutas), key=_momento, reverse=True)


def _cargar_inventario(ruta: str) -> Optional[Dict]:
    try:
        with open(ruta, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and isinstance(data.get("activos"), list):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return None


def _fecha_de_ruta(ruta: str) -> str:
    m = re.search(r"(\d{2}-\d{2}-\d{4})(?:_(\d{2})h(\d{2}))?", os.path.basename(ruta))
    if not m:
        return ""
    return m.group(1) + (f" {m.group(2)}:{m.group(3)}" if m.group(2) else "")


def _iso(fecha: str) -> str:
    """02-01-2026 09:00 → 2026-01-02 ('' si no es una fecha)."""
    m = re.match(r"(\d{2})-(\d{2})-(\d{4})", fecha or "")
    return f"{m.group(3)}-{m.group(2)}-{m.group(1)}" if m else ""


def comparar_con_anterior(activos: List[Dict], output_dir: str, domain: str,
                          excluir_dir: str = "", verificar_en_vivo: bool = True,
                          fecha_actual: str = "", base: str = "") -> Dict:
    """Diferencias de nombres frente al inventario anterior, verificadas en vivo.

    Devuelve:
        nuevos            → existen en DNS y no se conocían
        nuevos_sin_dns    → una fuente los menciona ahora, pero no existen en DNS
        redescubiertos    → no estaban en el inventario anterior, pero ya se
                            conocían de antes (primera_vez): no son un alta
        sin_comprobar     → el DNS no contestó: no se sabe si siguen existiendo
        borrados          → estaban, ya no aparecen Y en vivo dan NXDOMAIN
        ausentes_vivos    → estaban, no aparecen, pero SIGUEN resolviendo
                            (fallo de redescubrimiento, no un borrado)
        limpiados         → siguen apareciendo (CT los recuerda) pero antes
                            resolvían y ahora son NXDOMAIN: Sistemas los quitó
        reaparecidos      → antes NXDOMAIN, ahora vuelven a resolver
    """
    out = {"disponible": False, "anterior": "", "fecha_anterior": "", "nuevos": [],
           "borrados": [], "olvidados": [], "ausentes_vivos": [], "limpiados": [], "reaparecidos": [],
           "nuevos_sin_dns": [], "redescubiertos": [], "sin_comprobar": [], "base_ilegible": "",
           "total_anterior": 0, "total_actual": len(activos)}
    previos = _inventarios_previos(output_dir, domain, excluir_dir)
    if base:
        # Base elegida a mano (--higiene-base): puede ser el JSON o su carpeta.
        if os.path.isdir(base):
            previos = sorted(glob.glob(os.path.join(base, "*_inventario_activos_*.json")))
        else:
            previos = [base]
    elif fecha_actual:
        # Base por defecto: el último inventario de OTRO día. Repetir el escaneo
        # la misma mañana (pruebas, reintentos) no debe convertir la comparativa
        # en "cambios desde hace diez minutos": lo que interesa es qué ha
        # cambiado desde la última revisión real. Si solo hay de hoy, el último.
        otros_dias = [r for r in previos if not _fecha_de_ruta(r).startswith(fecha_actual)]
        previos = otros_dias or previos
    anterior = None
    for ruta in previos:
        anterior = _cargar_inventario(ruta)
        if anterior:
            out["anterior"], out["fecha_anterior"] = ruta, _fecha_de_ruta(ruta)
            break
    if not anterior:
        if base:
            out["base_ilegible"] = base
            log.warning(f"[!] Higiene DNS: no se puede comparar con {base}: no existe o no es un inventario")
        return out
    out["disponible"] = True
    prev = {a["host"]: a for a in anterior["activos"]}
    act = {a["host"]: a for a in activos}
    out["total_anterior"] = len(prev)

    # «Nuevo» = existe en DNS y no se conocía. Las fuentes pasivas van y vienen, y
    # con ellas nombres que ya no existen: contarlos como nuevos hacía que Sistemas
    # buscara quién había creado un nombre que nadie ha creado.
    fecha_base = _iso(out["fecha_anterior"])
    for h in sorted(h for h in act if h not in prev):
        a = act[h]
        primera = str(a.get("primera_vez") or "")[:10]
        if a.get("estado_dns") == "sin_respuesta":
            out["sin_comprobar"].append({"host": h, "antes": "no estaba", "motivo": "el DNS no contestó"})
        elif not (a.get("resuelve") or a.get("cnames") or a.get("estado_dns") == "sin_registro_a"):
            out["nuevos_sin_dns"].append(h)
        elif primera and fecha_base and primera <= fecha_base:
            out["redescubiertos"].append(h)
        else:
            out["nuevos"].append(h)
    for h, a in act.items():
        p = prev.get(h)
        if not p:
            continue
        est = a.get("estado_dns", "")
        antes = " ".join(p.get("ips", [])) or "CNAME"
        if p.get("resuelve") and not a.get("resuelve"):
            if est in ("nxdomain", "", "sin_registro_a"):
                fila = {"host": h, "antes": antes, "proveedor_antes": p.get("proveedor", "")}
                if est == "sin_registro_a":
                    fila["ahora"] = "existe, pero ya sin A/AAAA"
                out["limpiados"].append(fila)
            elif est == "sin_respuesta":
                out["sin_comprobar"].append({"host": h, "antes": f"resolvía a {antes}", "motivo": "el DNS no contestó"})
        elif not p.get("resuelve") and a.get("resuelve") and p.get("estado_dns", "") != "sin_respuesta":
            # Si la vez anterior el DNS no contestó, no se sabe que hubiera dejado de existir. Y
            # el que se conocía de oídas pero nunca había existido no vuelve: lo acaban de crear.
            if a.get("es_nuevo"):
                out["nuevos"].append(h)
                continue
            out["reaparecidos"].append({"host": h, "ahora": " ".join(a.get("ips", []))})

    desaparecidos = sorted(h for h in prev if h not in act)
    respuestas: Dict[str, Dict] = {}
    if desaparecidos and verificar_en_vivo:
        for hilos in (20, 5):           # segunda pasada, con calma, para los que no contestaron
            faltan = [h for h in desaparecidos
                      if respuestas.get(h, {}).get("estado_dns", "sin_respuesta") == "sin_respuesta"]
            if not faltan:
                break
            for h, res in run_parallel(resolve_host, faltan, max_workers=hilos,
                                       label="verif_borrados", timeout=max(60, len(faltan))):
                if isinstance(res, dict):
                    respuestas[h] = res
    for h in desaparecidos:
        p, res = prev[h], respuestas.get(h, {})
        estado_antes = ("resolvía a " + (" ".join(p.get("ips", [])) or "un CNAME")) if p.get("resuelve") else (
            "ya no resolvía" if p.get("estado_dns", "") not in ("cname_colgante", "cname_sin_ip") else "CNAME colgante")
        fila = {"host": h, "antes": estado_antes, "proveedor_antes": p.get("proveedor", "")}
        est = res.get("estado_dns") or ("resuelve" if res.get("ips") or res.get("ipv6") or res.get("cnames")
                                        else "nxdomain" if res.get("nxdomain") else "sin_respuesta")
        if res.get("ips") or res.get("ipv6") or res.get("cnames"):
            fila["ahora"] = " ".join(res.get("ips", []) + res.get("ipv6", [])) or ("CNAME → " + res["cnames"][0])
            out["ausentes_vivos"].append(fila)
        elif est == "sin_respuesta":
            # Un timeout no es un NXDOMAIN: darlo por borrado sería inventárselo.
            out["sin_comprobar"].append(dict(fila, motivo="el DNS no contestó" if verificar_en_vivo
                                             else "no se verificó en vivo"))
        elif p.get("resuelve"):
            if est == "sin_registro_a":
                fila["ahora"] = "existe, pero ya sin A/AAAA"
            out["borrados"].append(fila)
        else:
            # Ya era NXDOMAIN la vez anterior: no lo ha borrado nadie ahora,
            # simplemente las fuentes pasivas han dejado de recordarlo.
            out["olvidados"].append(fila)
    return out


# ============================================================
# Cruce con la zona autoritativa
# ============================================================
def cruzar_con_zona(activos: List[Dict], zone: Optional[DnsZone], fuentes: Dict[str, List[str]]) -> Dict:
    """Qué dice la zona frente a lo que se ve desde Internet."""
    out = {"disponible": False}
    if not zone:
        return out
    hosts_zona = zone.host_records()
    act = {a["host"]: a for a in activos}
    out.update({
        "disponible": True,
        "resumen": zone.summary(),
        "en_zona": len(hosts_zona),
        "comodines": [w["name"] + " " + w["type"] + " → " + ", ".join(w["values"]) for w in zone.wildcards],
        "zona_no_resuelve": [],      # registro en la zona que en vivo no resuelve
        "zona_sin_comprobar": [],    # el DNS no contestó por él, o no se le preguntó
        "zona_discrepa": [],         # la zona dice X, en vivo se ve Y
        "solo_en_zona": [],          # ninguna fuente externa lo conoce
        "fuera_de_zona_vivos": [],   # descubiertos, resuelven, pero no están en la zona
        "fuera_de_zona_muertos": [], # descubiertos, no resuelven, no están en la zona (restos)
        "fuera_de_zona_sin_comprobar": [],
    })
    for fqdn, recs in sorted(hosts_zona.items()):
        esperado = zone.expected(fqdn)
        a = act.get(fqdn)
        tipos = "/".join(sorted(set(esperado["tipos"])))
        destino = ", ".join(esperado["ips"] + esperado["cnames"] + esperado["alias"])
        fila = {"host": fqdn, "tipo": tipos, "destino_zona": destino}
        if a is None or not (a.get("resuelve") or a.get("cnames")):
            est = a.get("estado_dns", "") if a else "sin datos"
            mudo = est in ("sin_respuesta", "sin datos")
            fila["detalle"] = {"sin_respuesta": "el DNS no contestó", "sin datos": "no se llegó a preguntar"}.get(est, est)
            out["zona_sin_comprobar" if mudo else "zona_no_resuelve"].append(fila)
        else:
            vivo_ips = {_ip_normal(i) for i in a.get("ips", []) + a.get("ipv6", [])}
            vivo_cn = {c.lower().rstrip(".") for c in a.get("cnames", [])}
            if esperado["ips"] and vivo_ips and not vivo_ips & {_ip_normal(i) for i in esperado["ips"]}:
                fila["detalle"] = f"en vivo resuelve a {' '.join(sorted(vivo_ips))}"
                out["zona_discrepa"].append(fila)
            elif (esperado["cnames"] or esperado["alias"]) and vivo_cn and not (
                    vivo_cn & set(esperado["cnames"] + esperado["alias"])):
                fila["detalle"] = f"en vivo CNAME → {', '.join(sorted(vivo_cn))}"
                out["zona_discrepa"].append(fila)
        src = set(fuentes.get(fqdn, []))
        if a is not None and not (src - {"zona_dns", "apex"}):
            out["solo_en_zona"].append(fqdn)
    for h, a in sorted(act.items()):
        if h in hosts_zona or h == zone.domain:
            continue
        if a.get("resuelve") or a.get("cnames"):
            out["fuera_de_zona_vivos"].append({
                "host": h, "destino": " ".join(a.get("ips", [])) or ("CNAME → " + a["cnames"][0]),
                "proveedor": a.get("proveedor", "")})
        else:
            out["fuera_de_zona_sin_comprobar" if a.get("estado_dns") == "sin_respuesta" else "fuera_de_zona_muertos"].append(h)
    return out


# ============================================================
# Clasificación en acciones
# ============================================================
def apuntados_por_otros(activos: Sequence[Dict], zone: Optional[DnsZone] = None) -> Dict[str, List[str]]:
    """{nombre: [quién lo usa]}: nombres que son DESTINO de otro registro DNS.

    Un nombre puede no servir web y ser el destino del MX, de un CNAME o de un SRV:
    borrarlo rompería algo que no se ve mirando solo ese nombre.
    """
    out: Dict[str, List[str]] = {}

    def _anota(destino: str, quien: str) -> None:
        d = (destino or "").strip().strip('"').lower().rstrip(".")
        if d and quien not in out.setdefault(d, []):
            out[d].append(quien)

    for a in activos:
        for c in (a.get("cadena_cname") or a.get("cnames") or []):
            _anota(c, f"CNAME de {a['host']}")
    for rec in (zone.records if zone else []):
        for v in rec.get("values") or []:
            if rec["type"] in ("CNAME", "ALIAS", "NS", "MX", "SRV"):
                partes = str(v).split()
                _anota(partes[-1] if partes else "", f"{rec['type']} de {rec['name']}")
            elif rec["type"] in ("TXT", "SPF") and "v=spf1" in str(v).lower():
                for m in re.finditer(r"(?:^|\s)[+?~-]?(?:a|mx|include|redirect)[:=]([^\s/\"]+)", str(v), re.I):
                    _anota(m.group(1), f"SPF de {rec['name']}")
    return {d: [q for q in quienes if not q.endswith(" de " + d)] for d, quienes in out.items()
            if any(not q.endswith(" de " + d) for q in quienes)}


def _zonas_de(host: str) -> List[str]:
    """Las zonas de las que cuelga un nombre, de la más cercana a la más alta."""
    partes = host.lower().rstrip(".").split(".")
    return [".".join(partes[i:]) for i in range(1, len(partes) - 1)]


def _destino(nombre) -> str:
    return str(nombre or "").strip().lower().rstrip(".")


def destinos_de_comodines(comodines: Optional[Dict[str, List[str]]]) -> Dict[str, str]:
    """{zona: a dónde apunta su comodín} de los que no dan IP ("" si no se pudo saber).

    Se pregunta por un nombre inventado con la misma función que el inventario, para
    comparar lo mismo: el primer salto, que es lo que está escrito en el registro."""
    return {z: _destino((resolve_host(f"{secrets.token_hex(8)}.{z}").get("cnames") or [""])[0])
            for z, ips in (comodines or {}).items() if not ips}


def dudas_para_borrar(a: Dict, codigo_consultado: bool, apuntado: Sequence[str] = (),
                      barrido_hecho: Optional[bool] = None) -> List[str]:
    """Por qué NO se puede afirmar que un nombre huérfano está muerto (lista vacía = nada en contra).

    El balanceador solo dice que no hay WEB para ese nombre. Una VPN, un punto de
    conexión de equipos o una consola en otro puerto se ven exactamente igual.
    """
    dudas = []
    web = (80, 443)
    abiertos = sorted({p["puerto"] for p in a.get("puertos_abiertos") or [] if p["puerto"] not in web})
    if abiertos:
        dudas.append("la máquina tiene otros puertos abiertos (" + ", ".join(map(str, abiertos[:8])) + ")")
    comprobados = a.get("puertos_comprobados")
    if comprobados is None:
        comprobados = barrido_hecho
    if (any(p["puerto"] == 443 for p in a.get("puertos_abiertos") or [])
            and not any(h["url"].endswith(":443/") for h in a.get("http") or [])):
        dudas.append("el 443 está abierto pero no contestó a la sonda")
    ajenos: Dict[int, List[str]] = {}
    for p in a.get("puertos_externos") or []:
        if p["puerto"] in web or p["puerto"] in abiertos:
            continue
        ajenos[p["puerto"]] = list(p.get("fuentes") or ["otra fuente"])
    if ajenos:
        dudas.append("otras fuentes ven puertos abiertos en esa IP ("
                     + "; ".join(f"{p}: {', '.join(f)}" for p, f in sorted(ajenos.items())[:6]) + ")")
    historicos = sorted({p["puerto"] for p in a.get("puertos_historicos") or [] if p["puerto"] not in web})
    if historicos:
        dudas.append("en el último barrido tenía otros puertos abiertos (" + ", ".join(map(str, historicos[:8])) + ")")
    if not comprobados:
        dudas.append("hoy no se han comprobado sus puertos"
                     + (f" ({a['barrido_motivo']})" if a.get("barrido_motivo") else ""))
    elif a.get("vista_externa") == "fallo":
        dudas.append("hoy no se ha podido contrastar con Shodan InternetDB")
    if apuntado:
        dudas.append("otros registros DNS apuntan a él (" + ", ".join(apuntado[:3]) + ")")
    if not codigo_consultado:
        dudas.append("no se ha consultado el código de la organización")
    return dudas


def clasificar(activos: List[Dict], infra_configurada: bool,
               dominios_propios: Sequence[str] = (),
               declarados: Optional[Dict[str, List[str]]] = None,
               en_uso: Optional[Dict[str, str]] = None,
               apuntados: Optional[Dict[str, List[str]]] = None,
               barrido_hecho: Optional[bool] = None,
               comodines: Optional[Dict[str, List[str]]] = None,
               destinos_comodin: Optional[Dict[str, str]] = None) -> Dict[str, List[Dict]]:
    """Reparte los activos en BORRAR / ARREGLAR / REVISAR / MIGRADOS / OK / INACTIVOS / SIN_COMPROBAR.

    Devuelve además `inventariar`: IPs que no están en infra_conocida.json pero
    sirven nuestro certificado (son nuestras; falta declararlas).

    `declarados`: {nombre: [repo:ruta…]} de los nombres que aparecen en el código
    de la organización (None = no se ha consultado). Es lo único que distingue
    desde fuera un nombre huérfano de un endpoint vivo: el balanceador contesta
    su 403 por defecto en la raíz de AMBOS (una API no sirve web en «/»).

    `en_uso`: {nombre: motivo} de los nombres que la casa ha confirmado en uso
    (`dns_zones/<dominio>.lista_en_uso.tsv`). Nunca se proponen para borrar.

    `apuntados`: {nombre: [registros que lo usan]} (ver apuntados_por_otros).

    `barrido_hecho`: si se barrieron puertos en un inventario ANTIGUO, que no lo
    dice activo por activo. Sin el dato se entiende que no se comprobaron.

    `comodines`: {zona: [ips]} de las zonas que contestan a cualquier nombre. Uno sin
    IP es un comodín colgante: el registro que sobra es `*.zona`, no cada nombre visto.

    `destinos_comodin`: {zona: destino} (ver destinos_de_comodines). Un nombre que apunta a
    otro sitio tiene registro propio, y borrar el comodín no lo quitaría.
    """
    sin_destino = {z.lower() for z, ips in (comodines or {}).items() if not ips}
    apuntados = apuntados if apuntados is not None else apuntados_por_otros(activos)
    borrar, arreglar, revisar, migrados, ok, inactivos, sin_comprobar = [], [], [], [], [], [], []
    propias = ips_propias_por_certificado(activos, dominios_propios)
    vivos = {a["host"] for a in activos if a.get("estado_web") in _WEB_VIVA}
    propios = {str(d).lower().rstrip(".") for d in dominios_propios}
    for a in activos:
        host = a["host"]
        ip = " ".join(a.get("ips", []) + a.get("ipv6", []))
        est_web = a.get("estado_web", "")
        tls = a.get("tls") or {}
        infra = a.get("infra_conocida", "")
        servicio = a.get("servicio_cloud", "") or ""
        donde = infra or (a.get("proveedor", "")
                          + (f" · {servicio}" if servicio and servicio != a.get("proveedor", "") else ""))
        base = {"host": host, "ip": ip, "donde": donde, "entorno": a.get("entorno_info", {}).get("entorno", "")}
        origenes = (declarados or {}).get(host, [])
        en_config = [o for o in origenes if es_config_infra(o)]
        if origenes:
            base["declarado"] = (en_config or origenes)[0]
            base["declarado_en_config"] = bool(en_config)
        nota_declarado = ""

        if a.get("cname_colgante"):
            destino = _destino((a.get("cnames") or ["?"])[0])
            zona_comodin = next((z for z in _zonas_de(host) if z in sin_destino), "")
            del_comodin = _destino((destinos_comodin or {}).get(zona_comodin))
            if zona_comodin and not del_comodin:
                base.update(comodin=f"*.{zona_comodin}", comodin_dudoso=True)
                borrar.append(dict(base, motivo=f"CNAME colgante → {destino} (destino inexistente: riesgo de secuestro de subdominio). "
                                                f"Hay un comodín *.{zona_comodin} que tampoco lleva a ningún sitio y no se sabe cuál de los dos lo causa",
                                   accion=f"borrar YA el registro *.{zona_comodin} y, si este nombre tiene registro propio, borrarlo también"))
                continue
            if zona_comodin and del_comodin != destino:
                base["nota"] = f"el registro es suyo; aparte, el comodín *.{zona_comodin} → {del_comodin} tampoco lleva a ningún sitio y también sobra"
            elif zona_comodin:
                base["comodin"] = f"*.{zona_comodin}"
                borrar.append(dict(base, motivo=f"CNAME colgante → {destino} por el comodín *.{zona_comodin} (contesta a cualquier "
                                                "nombre y su destino no existe: riesgo de secuestro de subdominio)",
                                   accion=f"borrar YA el registro *.{zona_comodin}; este nombre puede no tener registro propio"))
                continue
            if any(destino == d or destino.endswith("." + d) for d in _DOMINIOS_NO_REGISTRABLES):
                # El destino cuelga de un dominio del propio fabricante (lync.com,
                # outlook.com…): nadie ajeno puede registrarlo. Es un registro
                # muerto de un servicio retirado, no un secuestro en ciernes.
                borrar.append(dict(base, motivo=f"CNAME colgante → {destino} (servicio del proveedor retirado; "
                                                "sin riesgo de secuestro, pero registro muerto)",
                                   accion="borrar el registro"))
            else:
                borrar.append(dict(base, motivo=f"CNAME colgante → {destino} "
                                                "(destino inexistente: riesgo de secuestro de subdominio)",
                                   accion="borrar YA el registro"))
            continue
        if a.get("cname_reclamable"):
            # El destino resuelve (por eso no es «colgante»), pero el recurso está
            # borrado y cualquiera puede crearlo con el mismo nombre.
            rec = a["cname_reclamable"]
            arreglar.append(dict(base, motivo=f"CNAME → {rec.get('cname', '?')}: el recurso de "
                                              f"{rec.get('servicio', '?')} ya no existe y otra persona puede crearlo "
                                              "(riesgo de secuestro de subdominio)",
                                 accion="recrear hoy el recurso en el proveedor, o retirar el CNAME si ya no se usa"))
            continue
        if not a.get("resuelve") and not a.get("cnames"):
            est = a.get("estado_dns", "")
            # Sin respuesta no se sabe si existe: contarlo con los borrados sería inventárselo.
            (sin_comprobar if est == "sin_respuesta" else inactivos).append(dict(base, motivo={
                "nxdomain": "NXDOMAIN: ya no está en DNS",
                "sin_registro_a": "existe en DNS pero sin A/AAAA (solo TXT/MX u otros): no es un activo web",
                "sin_respuesta": "el resolver no contestó (timeout/SERVFAIL): repetir la comprobación",
            }.get(est, est or "no resuelve")))
            continue
        if a.get("estado_dns") == "sin_registro_a":
            ok.append(dict(base, motivo="alias que publica la firma del correo, no una web"))
            continue
        if not a.get("resuelve"):
            destino = (a.get("cnames") or ["?"])[0].rstrip(".")
            sin_dato = a.get("estado_dns") == "sin_respuesta"
            revisar.append(dict(base, motivo=(
                f"CNAME → {destino}: el DNS no contestó, no se sabe si funciona" if sin_dato else
                f"CNAME → {destino}: el destino existe pero no tiene ninguna IP, así que el nombre no lleva a ningún sitio"),
                accion=("repetir la comprobación" if sin_dato else
                        "comprobar si el servicio sigue contratado; si no, retirar el registro")))
            continue
        todas_ips = a.get("ips", []) + a.get("ipv6", [])
        privadas = [ip for ip in todas_ips if _es_privada(ip)]
        if privadas and len(privadas) == len(todas_ips):
            # Un registro público que apunta a 10.x no sirve a nadie desde
            # Internet y además cuenta cómo está numerada la red interna.
            arreglar.append(dict(base, motivo=f"IP privada publicada en el DNS público ({' '.join(privadas)}): "
                                              "fuga de direccionamiento interno; inútil desde Internet",
                                 accion="mover el registro a la zona DNS interna (o borrarlo del DNS público)"))
            continue
        if privadas and not a.get("estado_web"):
            revisar.append(dict(base, motivo=f"apunta a la vez a una IP pública y a otra privada ({' '.join(privadas)}): "
                                             "no se ha visitado, no se sabe si funciona",
                                accion="quitar la IP privada del DNS público y repetir la comprobación"))
            continue
        igual_a_todo = a.get("responde_igual_a_todo")     # servidor de un solo sitio (ver asset_inventory)
        # Si /robots.txt confirma que el balanceador no lo conoce, el código está desfasado: a revisar.
        if en_config and not a.get("sin_alta_confirmado") and (est_web in ESTADOS_HUERFANOS
                          or (igual_a_todo and est_web in ("sin_contenido", "restringido"))):
            # Declarado en las reglas del balanceador: el nombre está en uso.
            # Sigue el análisis (certificado, entorno…) como un activo normal.
            est_web = "ok"
            nota_declarado = (f"en uso: declarado en la configuración ({en_config[0]}); no sirve web en la "
                              "raíz (API o conexión de equipos), por eso el balanceador contesta su página por defecto")
        elif est_web in ESTADOS_HUERFANOS and origenes:
            revisar.append(dict(base, motivo=f"el balanceador no tiene servicio para este nombre "
                                             f"({a.get('estado_web_detalle', '')}), pero el código lo menciona "
                                             f"({origenes[0]}): alta o baja a medias",
                                accion="confirmar con el equipo si se está dando de alta; si ya no se usa, borrar el registro"))
            continue
        elif est_web in ESTADOS_HUERFANOS:
            sin_rastro = " · no aparece en ningún repositorio de la organización" if declarados is not None else ""
            # Lo confirmado en uso no se discute aquí: _respetar_en_uso lo pasa a OK.
            dudas = [] if host in (en_uso or {}) else dudas_para_borrar(
                a, declarados is not None, apuntados.get(host.lower(), ()), barrido_hecho)
            if host.lower() in propios and host not in (en_uso or {}):
                dudas.insert(0, "es el dominio principal, no un nombre suelto")
            if dudas:
                revisar.append(dict(base, motivo=f"sin servicio web: {a.get('estado_web_detalle', '')}{sin_rastro}. "
                                                 "NO se propone borrar: " + "; ".join(dudas),
                                    accion="comprobar qué hay en esa máquina y preguntar al responsable; "
                                           "no borrar el DNS hasta confirmarlo",
                                    dudas=dudas))
                continue
            bueno = host.removeprefix("www.")
            if bueno != host and bueno in vivos and host not in (en_uso or {}):
                # No es basura: alguien puede escribirlo o tenerlo guardado.
                arreglar.append(dict(base, www_de=bueno, motivo=(
                    f"es {bueno} con www delante: {bueno} funciona y este no ({a.get('estado_web_detalle', '')}). "
                    "Algún navegador puede saltar solo a la buena; los demás enseñan un error"),
                    accion=f"redirigirlo a {bueno} con un certificado que incluya {host}, o borrar el registro si no se quiere"))
                continue
            igual = ", lo mismo que a un nombre inventado" + (", también en /robots.txt" if a.get("sin_alta_confirmado") else "")
            borrar.append(dict(base, motivo=f"huérfano: {a.get('estado_web_detalle', '')}{igual}. Que dé error no lo retira: "
                                            f"el nombre sigue publicado en el DNS{sin_rastro}",
                               accion="borrar el registro (o configurar el backend si debe existir)"))
            continue
        if est_web == "sitio_por_defecto" and en_config:
            # El servidor contesta igual a cualquier nombre, pero este está en
            # su configuración: no hay motivo para dudar de él.
            est_web = "ok"
            nota_declarado = (f"en uso: declarado en la configuración ({en_config[0]}); el servidor contesta lo "
                              "mismo a cualquier nombre, así que desde fuera no se distingue")
        if est_web == "sitio_por_defecto":
            motivo = f"sin configuración propia: {a.get('estado_web_detalle', '')}"
            accion = "confirmar si el nombre sigue en uso; si no, borrar"
            if tls.get("comprobado") and tls.get("problema"):
                # Si además el certificado no vale para el nombre, que no se pierda:
                # si el nombre sigue en uso habrá que arreglarlo también.
                motivo += f" · certificado {tls['problema']}"
                accion += "; si sigue en uso, renovar/ajustar el certificado"
            revisar.append(dict(base, motivo=motivo, accion=accion))
            continue

        problemas = []
        etiqueta = host.split(".")[0].lower()
        # autodiscover, enterpriseenrollment… son alias hacia Microsoft: el
        # certificado que se ve es el de Microsoft y nunca cubre nuestro nombre.
        # Es así por diseño (el cliente valida el destino del CNAME), no un fallo.
        destinos = [c.lower().rstrip(".") for c in a.get("cnames") or []]
        alias_m365 = etiqueta in _NOMBRES_SERVICIO_M365 and bool(a.get("es_tercero") or any(
            d.endswith(s) for d in destinos for s in _DESTINOS_M365))
        if tls.get("comprobado") and tls.get("problema") and not alias_m365:
            if a.get("es_tercero"):
                problemas.append((f"el servicio de terceros ({donde}) no sirve un certificado válido para este "
                                  f"nombre: {tls['problema']}",
                                  "revisar la configuración en el proveedor o borrar el DNS si ya no se usa"))
            else:
                problemas.append(("certificado " + tls["problema"], "renovar/ajustar el certificado"))
        if est_web == "solo_http" and tls.get("comprobado") and tls.get("valido") and not tls.get("problema"):
            # El 443 negocia TLS con certificado válido: hay HTTPS, solo que la
            # raíz no contestó a la sonda a tiempo (CDN de ficheros, portada pesada).
            est_web = "ok"
            a = dict(a, estado_web="ok",
                     estado_web_detalle="HTTPS operativo (certificado válido); la raíz no contestó a la sonda a tiempo")
        if alias_m365 or (a.get("es_tercero") and est_web in ("solo_http", "sin_web")
                and (etiqueta in _NOMBRES_SERVICIO_M365
                     or a.get("proveedor") in _PROVEEDORES_SIN_WEB
                     or a.get("servicio_cloud") in _PROVEEDORES_SIN_WEB)):
            # autodiscover.* y compañía son endpoints de correo: no sirven web.
            ok.append(dict(base, motivo=f"servicio de terceros ({donde}"
                                        + (f" · {a['servicio_cloud']}" if a.get("servicio_cloud") else "")
                                        + "): endpoint de correo/autoconfiguración, no sirve web (correcto)"))
            continue
        if a.get("es_tercero") and est_web in ("caido", "solo_http", "sin_web"):
            # Un SaaS/CDN que no responde no lo arregla Sistemas: o sigue
            # contratado y es cosa del proveedor, o ya no se usa y sobra el DNS.
            revisar.append(dict(base, motivo=f"servicio de terceros ({donde}) sin respuesta web útil: "
                                             f"{a.get('estado_web_detalle', '')}",
                                accion="confirmar si el servicio sigue contratado; si no, borrar el DNS"))
            continue
        if est_web == "backend_apagado":
            # El balanceador tiene la ruta pero ningún backend con capacidad
            # (503 "unconditional drop overload"). En desarrollo es lo normal
            # de un clúster parado: nada expuesto, nada que arreglar. En
            # producción es un servicio caído para los clientes.
            if a.get("entorno_info", {}).get("no_productivo"):
                ok.append(dict(base, motivo=f"entorno no productivo apagado: {a.get('estado_web_detalle', '')} "
                                            "· el DNS y la ruta del balanceador son correctos; nada expuesto"))
                continue
            problemas.append((f"servicio de producción sin backend activo: {a.get('estado_web_detalle', '')}",
                              "levantar el backend (o mover el nombre al balanceador de desarrollo si no es producción)"))
        elif est_web == "caido":
            problemas.append((f"servicio caído: {a.get('estado_web_detalle', '')}",
                              "levantar el servicio o borrar el DNS si ya no existe"))
        elif est_web == "solo_http":
            problemas.append((f"sin HTTPS: {a.get('estado_web_detalle', '')}", "publicar en 443 con certificado"))
        if problemas:
            arreglar.append(dict(base, motivo=" · ".join(p[0] for p in problemas),
                                 accion=" · ".join(dict.fromkeys(p[1] for p in problemas))))
            continue

        avisos = []
        if est_web == "redirige_fuera":
            avisos.append((f"redirige a un dominio AJENO ({a.get('estado_web_detalle', '')})",
                           "confirmar que la redirección es intencionada"))
        if a.get("entorno_info", {}).get("incoherencia"):
            avisos.append((a["entorno_info"]["incoherencia"], "renombrar o mover al balanceador correcto"))
        if infra_configurada and a.get("resuelve") and not a.get("ip_reconocida") and not a.get("es_tercero"):
            ip_propia = next((propias[ip] for ip in a.get("ips", []) if ip in propias), None)
            if ip_propia:
                # Sirve nuestro certificado: la IP es nuestra, solo falta
                # declararla. No es trabajo de DNS sino de infra_conocida.json.
                base["nota"] = (f"IP propia sin declarar en infra_conocida.json "
                                f"(sirve el certificado {ip_propia['certificado']})")
            else:
                avisos.append((f"IP fuera de la infraestructura conocida ({a.get('proveedor', '?')}"
                               + (f", AS{a['asn']}" if a.get("asn") else "") + ")",
                               "identificar la máquina; si es un servidor antiguo, apagar y borrar DNS"))
        if est_web == "sin_web" and not a.get("puertos_abiertos") and not a.get("tras_cdn"):
            # Un servidor de correo o una VPN no tienen web: sin haber mirado los
            # puertos (o si otros los ven abiertos) no se puede hablar de borrar.
            dudas = [d for d in dudas_para_borrar(a, True, apuntados.get(host.lower(), ()), barrido_hecho)]
            if dudas or host.lower() in propios:
                avisos.append(("no tiene web" + ("; " + "; ".join(dudas) if dudas else ""),
                               "ver si presta otro servicio (correo, VPN, equipos)" if host.lower() not in propios
                               else "confirmar que el dominio no debe tener web"))
            else:
                avisos.append(("resuelve pero no responde a nada (ni web ni otros puertos)",
                               "comprobar si la máquina existe; si no, borrar DNS"))
        if est_web == "sin_contenido":
            avisos.append((f"{a.get('estado_web_detalle', '')} (¿aplicación retirada?)",
                           "confirmar si sigue en uso"))
        if est_web == "restringido" and igual_a_todo == 403:
            # Un 401 es una aplicación pidiendo contraseña; un 403 a todo el mundo
            # puede ser eso o un balanceador que no conoce el nombre.
            avisos.append((a.get("estado_web_detalle", ""), "confirmar si sigue en uso"))
        if est_web == "migrado":
            # Redirección a otro dominio de la casa: una migración, no un
            # problema. Van aparte para no enterrar los dudosos de verdad.
            fila = dict(base, motivo=f"redirige a otro dominio propio ({a.get('estado_web_detalle', '')})",
                        accion="nada: es el dominio principal, conviene conservarlo" if host.lower() in propios else
                               "borrable cuando termine la migración (mantener mientras haya enlaces, "
                               "QR o integraciones que usen el nombre antiguo)")
            if avisos:
                fila["motivo"] += " · " + " · ".join(x[0] for x in avisos)
                fila["accion"] += " · " + " · ".join(dict.fromkeys(x[1] for x in avisos))
            migrados.append(fila)
            continue
        if avisos:
            revisar.append(dict(base, motivo=" · ".join(x[0] for x in avisos),
                                accion=" · ".join(dict.fromkeys(x[1] for x in avisos))))
            continue
        ok.append(dict(base, motivo=nota_declarado or (
            est_web + (f" ({a.get('estado_web_detalle', '')[:50]})" if a.get("estado_web_detalle") else ""))))
    if en_uso:
        borrar = _respetar_en_uso(borrar, arreglar, revisar, migrados, en_uso, ok)
    # Hoy funcionan, pero ya hay tarea de renovarles el certificado: que «OK» no parezca decir lo contrario.
    caducan = {h: c["caduca_el"] for c in certificados({"activos": activos, "dominios_propios": list(propios)})
               if tramo_cert(c["dias"], c["emisor"]) for h in c["hosts"]} if propios else {}
    for x in ok + migrados:
        if x["host"] in caducan:
            x["nota"] = "; ".join(filter(None, (x.get("nota"), f"hay que renovar su certificado, caduca el {caducan[x['host']]}")))
    return {"borrar": borrar, "arreglar": arreglar, "revisar": revisar, "migrados": migrados,
            "ok": ok, "inactivos": inactivos, "sin_comprobar": sin_comprobar, "inventariar": list(propias.values())}


_RE_BORRAR = re.compile(r"\s*\(o borrar[^)]*\)|\s*;\s*si [^·;]*?borrar[^·]*|\s+o borrar[^·]*", re.I)


def sin_borrar(accion: str) -> str:
    """Quita de una acción las alternativas «…o borrar el DNS si ya no se usa»."""
    partes = []
    for parte in (accion or "").split(" · "):
        parte = _RE_BORRAR.sub("", parte).strip()
        if not parte or "borra" in parte.lower() or re.match(r"confirmar si .*sigue", parte, re.I):
            continue
        partes.append(parte)
    return " · ".join(partes)


def _respetar_en_uso(borrar: List[Dict], arreglar: List[Dict], revisar: List[Dict],
                     migrados: List[Dict], en_uso: Dict[str, str],
                     ok: Optional[List[Dict]] = None) -> List[Dict]:
    """Aplica la lista de nombres confirmados en uso: ninguno queda en BORRAR ni
    con «o borrar el DNS» entre sus acciones. Devuelve la lista BORRAR filtrada.

    Un nombre en uso que parecía huérfano solo porque no sirve web (una VPN, un
    endpoint que no contesta en «/») es correcto: pasa a OK. Si lo que tiene es
    un CNAME colgante, está roto de verdad: pasa a ARREGLAR."""
    def marca(x: Dict) -> str:
        motivo = en_uso.get(x["host"], "")
        x["en_uso"] = motivo or "confirmado por la casa"
        return "NO borrar el DNS: en uso confirmado" + (f" ({motivo})" if motivo else "")

    quedan = []
    for x in borrar:
        if x["host"] not in en_uso:
            quedan.append(x)
            continue
        nota = marca(x)
        if "cname colgante" in (x.get("motivo", "") or "").lower() or ok is None:
            x["accion"] = nota + " · corregir el destino del registro"
            arreglar.append(x)
        else:
            x["motivo"] = (f"en uso confirmado ({x['en_uso']}): desde fuera no se ve servicio web, "
                           "que es lo esperado en un servicio que no es una web")
            x.pop("accion", None)
            ok.append(x)
    for lista in (arreglar, revisar, migrados):
        for x in lista:
            if x["host"] in en_uso and "en_uso" not in x:
                nota = marca(x)
                resto = sin_borrar(x.get("accion", ""))
                x["accion"] = nota + (" · " + resto if resto else "")
    return quedan


# ============================================================
# Orquestación + TXT
# ============================================================
def analizar(inventario: Dict, domain: str, output_dir: str, scan_dir: str,
             zone: Optional[DnsZone] = None, fuentes: Dict[str, List[str]] = None,
             infra_configurada: bool = False, dominios_propios: Sequence[str] = (),
             base: str = "", declarados: Optional[Dict[str, List[str]]] = None,
             en_uso: Optional[Dict[str, str]] = None,
             comodines: Optional[Dict[str, List[str]]] = None, ruta_zona: str = "") -> Dict:
    """Construye el análisis de higiene DNS completo (dict serializable).

    `base`: inventario (JSON o carpeta de escaneo) contra el que comparar; si
    no se indica, el último de otro día.

    `ruta_zona`: el fichero de donde tenía que salir `zone`; si no se indica, el de siempre.
    """
    activos = inventario.get("activos", []) or []
    fuentes = fuentes or {}
    propios = sorted({domain, *(dominios_propios or inventario.get("dominios_propios") or [])})
    # Los inventarios anteriores no dicen activo por activo si se miraron los puertos.
    barrido_hecho = bool(inventario.get("puertos_barridos"))
    acciones = clasificar(activos, infra_configurada, propios, declarados, en_uso,
                          apuntados_por_otros(activos, zone), barrido_hecho, comodines,
                          destinos_de_comodines(comodines) if any(a.get("cname_colgante") for a in activos) else None)
    fecha_actual = (_fecha_de_ruta(os.path.basename(scan_dir or "")) or "").split(" ")[0]
    comparativa = comparar_con_anterior(activos, output_dir, domain, excluir_dir=scan_dir,
                                        fecha_actual=fecha_actual, base=base)
    zona = cruzar_con_zona(activos, zone, fuentes)
    sin_leer = "" if zone else os.path.basename(ruta_zona or find_zone_file(domain) or "")
    if sin_leer:        # hay fichero y no hay zona: no es lo mismo que no haberla exportado
        zona["ilegible"] = sin_leer
    resumen = {
        "total": len(activos),
        "resuelven": sum(1 for a in activos if a.get("resuelve")),
        "borrar": len(acciones["borrar"]),
        "arreglar": len(acciones["arreglar"]),
        "revisar": len(acciones["revisar"]),
        "migrados": len(acciones["migrados"]),
        "inventariar": len(acciones["inventariar"]),
        "ok": len(acciones["ok"]),
        "inactivos": len(acciones["inactivos"]),
        "sin_comprobar": len(acciones["sin_comprobar"]),
        "certificados_mal": len(inventario.get("certificados_con_problemas", []) or []),
        "certificados_mal_texto": cifra(len(inventario.get("certificados_con_problemas", []) or []), estado.de_certificados(inventario)),
        "huerfanos": len(inventario.get("huerfanos_balanceador", []) or []),
        "zona_cargada": bool(zone),
        "infra_configurada": infra_configurada,
        "codigo_consultado": declarados is not None,
        "puertos_comprobados": barrido_hecho,
        # «Huérfano» es lo que dice el balanceador; «borrar», lo que se puede afirmar.
        # La diferencia va aquí para que las dos cifras no parezcan contradecirse.
        "huerfanos_con_dudas": sum(1 for x in acciones["revisar"] if x.get("dudas")),
        "sin_respuesta_dns": sum(1 for a in activos if a.get("estado_dns") == "sin_respuesta"),
        "secuestrables": sum(1 for a in activos if a.get("cname_reclamable")),
    }
    motivos = []
    previa = inventario.get("consulta") or {}
    if previa.get("estado") in (estado.PARCIAL, estado.NO_COMPROBADO):
        motivos.append("inventario incompleto: " + (previa.get("motivo") or previa["estado"]))
    if not barrido_hecho:
        motivos.append("sin barrido de puertos: ningún huérfano se propone para borrar")
    if declarados is None:
        motivos.append("sin consultar el código de la organización: ningún huérfano se propone para borrar")
    if sin_leer:
        motivos.append(f"no se pudo leer la zona DNS ({sin_leer})")
    consulta = estado.consulta(estado.PARCIAL if motivos else estado.OK, "; ".join(motivos))
    return {"status": "success", "dominio": domain, "dominios_propios": propios, "consulta": consulta,
            "resumen": resumen, "acciones": acciones,
            "comparativa": comparativa, "zona": zona,
            "por_estado_web": inventario.get("por_estado_web", {}),
            "huellas": inventario.get("huellas_balanceador", {})}


def _linea(h: Dict, ancho: int = 42) -> str:
    ips = (h.get("ip", "") or "").split()
    ip_txt = " ".join(ips[:2]) + (f" +{len(ips) - 2}" if len(ips) > 2 else "")
    return f"  {h['host']:<{ancho}} {ip_txt or '-':<34} {h.get('donde', '') or '-'}"


def escribir_txt(analisis: Dict, scan_dir: str, domain: str, stamp: str,
                 fecha_legible: str = "") -> str:
    """Escribe el .txt de higiene DNS que se le pasa a Sistemas."""
    slug = domain.replace(".", "_")
    ruta = os.path.join(scan_dir, f"{slug}_higiene_dns_{stamp}.txt")
    r, ac, cmp_, zona = analisis["resumen"], analisis["acciones"], analisis["comparativa"], analisis["zona"]
    fecha_legible = fecha_legible or time.strftime("%d-%m-%Y %H:%M")
    L: List[str] = []
    sep = "=" * 79
    sub = "-" * 79
    L += [sep, f"HIGIENE DNS — {domain}", f"Generado: {fecha_legible}", sep, ""]
    L += ["Cómo leer esto:",
          "  BORRAR   = el registro ya no sirve a nadie (balanceador sin backend para ese",
          "             nombre, o CNAME a un destino que no existe) y nada indica lo contrario:",
          "             ni otros puertos abiertos, ni mención en el código, ni otro registro.",
          "  ARREGLAR = el nombre sigue en uso pero falla algo: certificado, servicio caído,",
          "             sin HTTPS.",
          "  REVISAR  = no es un error seguro pero hay que mirarlo: IP que no es de nuestra",
          "             infraestructura, nombre de un entorno en el balanceador de otro,",
          "             redirección a un dominio ajeno…",
          "  MIGRADO  = redirige a otro dominio de la casa (ejemplo.com → ejemplo.net). No es",
          "             un fallo: se borra cuando la migración termine.",
          "  INACTIVO = el nombre ya no está en DNS (NXDOMAIN). Lo recuerdan los logs de",
          "             certificados; no hay nada que borrar, envejece solo.",
          "  SIN COMPROBAR = el DNS no contestó: no se sabe si el nombre existe.", ""]
    L += ["RESUMEN",
          f"  Nombres analizados      : {r['total']}  ({r['resuelven']} resuelven)",
          f"  BORRAR                  : {r['borrar']}",
          f"  ARREGLAR                : {r['arreglar']}  (certificados con problemas: {r.get('certificados_mal_texto', r['certificados_mal'])})",
          f"  REVISAR                 : {r['revisar']}"
          + (f"  ({r['huerfanos_con_dudas']} sin servicio web que NO se proponen borrar: hay dudas)"
             if r.get("huerfanos_con_dudas") else ""),
          f"  MIGRADOS                : {r.get('migrados', 0)}",
          f"  OK                      : {r['ok']}",
          f"  Inactivos (NXDOMAIN)    : {r['inactivos']}",
          f"  Sin comprobar           : {r.get('sin_comprobar', 0)}",
          f"  Zona DNS cargada        : {'sí' if r['zona_cargada'] else 'no (pon la exportación de Route 53 en dns_zones/)'}",
          f"  Infra conocida cargada  : {'sí' if r['infra_configurada'] else 'no (rellena infra_conocida.json)'}"
          + (f"  ¡{r['inventariar']} IP(s) propias sin declarar! (ver bloque al final)" if r.get("inventariar") else ""),
          ""]
    if (analisis.get("consulta") or {}).get("motivo"):
        L += ["  ¡OJO! COMPROBACIÓN PARCIAL: " + analisis["consulta"]["motivo"], ""]
    if analisis.get("por_estado_web"):
        L += ["  Estado del servicio web : " + ", ".join(f"{k}={v}" for k, v in analisis["por_estado_web"].items()), ""]

    def bloque(titulo: str, filas: List[Dict], con_accion: bool = True, vacio: str = "  (ninguno)"):
        L.append(sub)
        L.append(f"{titulo}  ({len(filas)})")
        L.append(sub)
        if not filas:
            L.append(vacio)
        for h in filas:
            L.append(_linea(h))
            L.append(f"      motivo : {h.get('motivo', '')}")
            if con_accion and h.get("accion"):
                L.append(f"      acción : {h['accion']}")
            if h.get("nota"):
                L.append(f"      nota   : {h['nota']}")
        L.append("")

    bloque(">>> BORRAR — registros DNS que ya no sirven", ac["borrar"])
    bloque(">>> ARREGLAR — en uso pero con fallo", ac["arreglar"])
    bloque(">>> REVISAR — dudosos", ac["revisar"])
    bloque(">>> MIGRADOS — redirigen a otro dominio propio (borrables al terminar la migración)",
           ac.get("migrados", []))

    # Comparativa con el escaneo anterior
    L.append(sub)
    if cmp_.get("disponible"):
        L.append(f"CAMBIOS DESDE EL INVENTARIO ANTERIOR ({cmp_['fecha_anterior']}): "
                 f"{cmp_['total_anterior']} → {cmp_['total_actual']} nombres")
        L.append(sub)
        L.append(f"  Base de comparación: {os.path.basename(os.path.dirname(cmp_.get('anterior', ''))) or cmp_.get('anterior', '')}"
                 "  (el último inventario de otro día; cámbiala con --higiene-base)")
        L.append(f"  Limpiados por Sistemas (antes resolvían, ahora NXDOMAIN) : {len(cmp_['limpiados'])}")
        for x in cmp_["limpiados"]:
            L.append(f"      {x['host']:<42} antes {x['antes']}  [{x.get('proveedor_antes', '')}]")
        L.append(f"  Borrados confirmados (ya no aparecen y NXDOMAIN en vivo) : {len(cmp_['borrados'])}")
        for x in cmp_["borrados"]:
            L.append(f"      {x['host']:<42} {x['antes']}  [{x.get('proveedor_antes', '')}]")
        if cmp_.get("olvidados"):
            L.append(f"  Restos que ya no aparecen (ya eran NXDOMAIN entonces)    : {len(cmp_['olvidados'])}")
            L.append("      " + ", ".join(x["host"] for x in cmp_["olvidados"]))
        L.append(f"  Nuevos (existen en DNS y no se conocían)                 : {len(cmp_['nuevos'])}")
        for x in cmp_["nuevos"]:
            L.append(f"      {x}")
        if cmp_.get("redescubiertos"):
            L.append(f"  Vuelven a aparecer, pero ya se conocían (no son altas)   : {len(cmp_['redescubiertos'])}")
            L.append("      " + ", ".join(cmp_["redescubiertos"]))
        if cmp_.get("nuevos_sin_dns"):
            L.append(f"  Mencionados por alguna fuente, pero NO existen en DNS    : {len(cmp_['nuevos_sin_dns'])}")
            L.append("      " + ", ".join(cmp_["nuevos_sin_dns"]))
        if cmp_.get("sin_comprobar"):
            L.append(f"  Sin comprobar (el DNS no contestó; NO se dan por borrados): {len(cmp_['sin_comprobar'])}")
            for x in cmp_["sin_comprobar"]:
                L.append(f"      {x['host']:<42} {x.get('antes', '')}")
        L.append(f"  Ausentes del escaneo pero AÚN resuelven (NO borrados)    : {len(cmp_['ausentes_vivos'])}")
        for x in cmp_["ausentes_vivos"]:
            L.append(f"      {x['host']:<42} ahora {x.get('ahora', '')}")
        if cmp_["reaparecidos"]:
            L.append(f"  Reaparecidos (antes NXDOMAIN, ahora resuelven)           : {len(cmp_['reaparecidos'])}")
            for x in cmp_["reaparecidos"]:
                L.append(f"      {x['host']:<42} ahora {x['ahora']}")
        L.append("  NOTA: el descubrimiento pasivo no es determinista; un nombre ausente se")
        L.append("        resuelve en vivo antes de darlo por borrado.")
    else:
        L.append("CAMBIOS DESDE EL INVENTARIO ANTERIOR: "
                 + (f"SIN COMPARAR: la base pedida ({cmp_['base_ilegible']}) no existe o no es un inventario."
                    if cmp_.get("base_ilegible") else "no hay inventario previo de este dominio."))
        L.append(sub)
    L.append("")

    # Zona autoritativa
    L.append(sub)
    if zona.get("disponible"):
        res = zona["resumen"]
        L.append(f"ZONA DNS AUTORITATIVA vs. LO QUE SE VE DESDE FUERA  "
                 f"({res['total_registros']} registros, {zona['en_zona']} hosts — {os.path.basename(res['ruta'])})")
        L.append(sub)
        if res.get("parcial"):
            L.append(f"  ¡OJO! El fichero de zona es PARCIAL ({res.get('falta') or 'JSON incompleto o pegado a medias'}):")
            L.append("        'fuera de la zona' solo es fiable cuando se cargue la exportación completa.")
        if zona["comodines"]:
            L.append("  Comodines en la zona: " + "; ".join(zona["comodines"]))
        L.append(f"  Registros de la zona que NO resuelven en vivo            : {len(zona['zona_no_resuelve'])}")
        for x in zona["zona_no_resuelve"]:
            L.append(f"      {x['host']:<42} {x['tipo']:<7} zona → {x['destino_zona']}   ({x.get('detalle', '')})")
        L.append(f"  Registros de la zona SIN COMPROBAR (no se sabe)          : {len(zona['zona_sin_comprobar'])}")
        for x in zona["zona_sin_comprobar"]:
            L.append(f"      {x['host']:<42} {x['tipo']:<7} zona → {x['destino_zona']}   ({x['detalle']})")
        L.append(f"  Registros cuya resolución en vivo DISCREPA de la zona    : {len(zona['zona_discrepa'])}")
        for x in zona["zona_discrepa"]:
            L.append(f"      {x['host']:<42} {x['tipo']:<7} zona → {x['destino_zona']}   {x.get('detalle', '')}")
        L.append(f"  Nombres en la zona que ninguna fuente externa conoce     : {len(zona['solo_en_zona'])}")
        for x in zona["solo_en_zona"]:
            L.append(f"      {x}")
        L.append(f"  Descubiertos y VIVOS pero fuera de la zona (otro DNS)    : {len(zona['fuera_de_zona_vivos'])}")
        for x in zona["fuera_de_zona_vivos"]:
            L.append(f"      {x['host']:<42} {x['destino']}  [{x.get('proveedor', '')}]")
        L.append(f"  Descubiertos, muertos y fuera de la zona (restos CT)     : {len(zona['fuera_de_zona_muertos'])}")
        for x in zona["fuera_de_zona_muertos"]:
            L.append(f"      {x}")
        if zona["fuera_de_zona_sin_comprobar"]:
            L.append(f"  Descubiertos, fuera de la zona y SIN COMPROBAR           : {len(zona['fuera_de_zona_sin_comprobar'])}")
            L += [f"      {x}" for x in zona["fuera_de_zona_sin_comprobar"]]
    elif zona.get("ilegible"):
        L.append(f"ZONA DNS AUTORITATIVA: SIN COMPARAR. El fichero {zona['ilegible']} no se pudo leer:")
        L.append("revisa que sea la exportación de este dominio (ver dns_zones/README.md).")
        L.append(sub)
    else:
        L.append("ZONA DNS AUTORITATIVA: no cargada. Exporta la zona de Route 53 a dns_zones/<dominio>.json")
        L.append("para que cada registro se compruebe uno a uno (ver dns_zones/README.md).")
        L.append(sub)
    L.append("")

    if ac.get("sin_comprobar"):
        bloque("SIN COMPROBAR — el DNS no contestó (no se sabe si existen)", ac["sin_comprobar"], con_accion=False)
    bloque("INACTIVOS — ya no están en DNS (no hay nada que borrar)", ac["inactivos"], con_accion=False)
    bloque("OK — en uso y sin problemas detectados", ac["ok"], con_accion=False)

    # IPs nuestras que faltan en infra_conocida.json: no es para Sistemas-DNS,
    # es para quien mantiene la herramienta. Con el bloque listo para pegar.
    inventariar = ac.get("inventariar", [])
    if inventariar:
        L.append(sub)
        L.append(f"IPs PROPIAS SIN DECLARAR EN infra_conocida.json  ({len(inventariar)})")
        L.append(sub)
        L.append("  Sirven un certificado de un dominio nuestro: son máquinas de la casa que")
        L.append("  la herramienta no tiene inventariadas. Mientras no se declaren, sus nombres")
        L.append("  no pueden comprobarse contra el entorno que les toca.")
        for e in inventariar:
            hosts = e["hosts"]
            L.append(f"  {e['ip']:<18} {e.get('proveedor', '') or '?':<14} {len(hosts)} nombre(s): "
                     + ", ".join(hosts[:4]) + (f" +{len(hosts) - 4}" if len(hosts) > 4 else "")
                     + f"   [cert {e['certificado']}]")
        L.append("")
        L.append("  Pega esto en infra_conocida.json → \"ips\" (ajusta nombre, entorno y tipo):")
        for e in inventariar:
            tipo = "balanceador" if len(e["hosts"]) >= 3 else "vm"
            entorno = e.get("entorno") if e.get("entorno") in ("produccion", "preproduccion", "desarrollo") else "produccion"
            nombre = f"<?> ({e['hosts'][0]}" + (f" +{len(e['hosts']) - 1}" if len(e["hosts"]) > 1 else "") + ")"
            L.append(f'    "{e["ip"]}": {{"nombre": "{nombre}", "entorno": "{entorno}", '
                     f'"tipo": "{tipo}", "proveedor": "{e.get("proveedor", "")}", "dominio": "{domain}"}},')
        L.append("")

    if analisis.get("huellas"):
        L.append(sub)
        L.append("HUELLA POR DEFECTO DE LOS BALANCEADORES (respuesta a un host inexistente)")
        L.append(sub)
        for k, h in analisis["huellas"].items():
            L.append(f"  {k:<22} HTTP {h['status']} «{h.get('titulo', '')}» {h['longitud']} bytes"
                     + (f" → {h['redirect']}" if h.get("redirect") else ""))
        L.append("  Un nombre que recibe exactamente esta respuesta no tiene backend: es huérfano. No vale si")
        L.append("  es un error 5xx (servicio caído) ni si la IP responde igual a todos sus nombres.")
        L.append("")

    escribir_atomico(ruta, "\n".join(L) + "\n")
    log.info(f"[✓] Higiene DNS (TXT): {ruta}")
    return ruta
