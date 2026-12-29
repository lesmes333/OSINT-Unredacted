#!/usr/bin/env python3
"""
Resumen DNS para Sistemas: UN Excel y UN .txt con todo lo que se pregunta cada semana.

Unifica, para todos los dominios escaneados en una fecha:
  - qué nombres (DNS) ha encontrado la herramienta y de qué fuente han salido,
  - qué certificados están caducados o no cubren el nombre,
  - qué ha cambiado respecto al escaneo anterior (nuevos, borrados confirmados,
    limpiados, ausentes pero vivos),
  - lo accionable (BORRAR / ARREGLAR / REVISAR) con motivo y acción propuesta,
  - las IPs que son nuestras pero no están declaradas en infra_conocida.json.

Fuente de datos: los JSON que deja cada ejecución de main.py en outputs/<dominio>_<fecha>_<hora>/
  *_higiene_dns_*.json        veredictos y comparativa con el escaneo anterior
  *_inventario_activos_*.json un registro por nombre (IP, TLS, estado web, fuentes…)
  *_activos_*.json            descubrimiento (qué fuente aportó cada nombre)

Salidas en outputs/inventario_unificado_<fecha>/:
  resumen_dns_<fecha>.xlsx    una pestaña por pregunta, con filtros
  resumen_dns_<fecha>.txt     lo mismo en texto plano, para pegar en un correo o ticket

Uso:
  python scripts/resumen_dns.py                  # ejecuciones de hoy
  python scripts/resumen_dns.py --fecha 01-02-2026
"""
from __future__ import annotations

import argparse
import datetime as dt
import glob
import json
import os
import re
import sys
import textwrap
from collections import Counter
from typing import Dict, List, Tuple

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.table import Table, TableStyleInfo

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)
if __name__ == "__main__":       # antes de importar lo demás: varios módulos leen el entorno al cargarse
    from scripts.modules.arranque import preparar
    preparar()
from scripts.modules import estado, informe_unico, mapa_dns  # noqa: E402
from scripts.modules.utils import escribir_atomico  # noqa: E402
OUTPUTS = os.path.join(RAIZ, "outputs")

# Textos legibles para quien no conoce la herramienta
ESTADO_WEB = {
    "ok": "OK, sirve web",
    "redirige": "redirige dentro del dominio",
    "migrado": "redirige a otro dominio nuestro (migrado)",
    "redirige_fuera": "redirige a un dominio ajeno",
    "sin_backend": "HUÉRFANO: el balanceador no lo conoce",
    "sitio_por_defecto": "sin configuración propia (responde lo mismo que un nombre inventado)",
    "restringido": "pide autenticación / 403 propio",
    "sin_contenido": "404 en la raíz",
    "caido": "CAÍDO (error 5xx)",
    "backend_apagado": "backend apagado (el balanceador lo conoce, sin servicio detrás)",
    "solo_http": "solo HTTP, sin HTTPS",
    "sin_web": "resuelve pero sin servicio web",
    "": "sin comprobar",
    "no_resuelve": "no resuelve (NXDOMAIN)",
}


def estado_web(a: dict) -> str:
    """El estado web en palabras. Un nombre sin IP solo es NXDOMAIN si el DNS lo dijo."""
    est = a.get("estado_web", "")
    if est == "no_resuelve" and a.get("estado_dns") in mapa_dns.SIN_IP:
        return mapa_dns.SIN_IP[a["estado_dns"]]
    return ESTADO_WEB.get(est, est)


VEREDICTO = {
    "borrar": "BORRAR",
    "arreglar": "ARREGLAR",
    "revisar": "REVISAR",
    "migrados": "MIGRADO (borrable al acabar la migración)",
    "ok": "OK",
    "inactivos": "INACTIVO (ya no está en DNS)",
}
# El mismo veredicto que el mapa (mapa_dns.construir). Antes este fichero volvía a
# clasificar por su cuenta y daba otro número de tareas para los mismos nombres.
VEREDICTO_MAPA = {
    "BORRAR": VEREDICTO["borrar"], "CERT": "CERTIFICADO", "ARREGLAR": VEREDICTO["arreglar"],
    "REVISAR": VEREDICTO["revisar"], "MIGRADO": VEREDICTO["migrados"], "OK": VEREDICTO["ok"],
    "NO_EXISTE": VEREDICTO["inactivos"],
}
PARA_SISTEMAS = ("BORRAR", "CERTIFICADO", "ARREGLAR", "REVISAR")
# Fuentes que NO son descubrimiento propio: nos las pasó Sistemas o salen de la zona
FUENTES_INTERNAS = ("lista_interna", "zona_dns")


# ============================================================
# 1. Localizar y cargar las ejecuciones de la fecha
# ============================================================
def descubrir_ejecuciones(fecha: str) -> Dict[str, str]:
    """Devuelve {dominio: carpeta} con la ejecución MÁS RECIENTE de cada dominio en esa
    fecha que tenga JSON de higiene DNS (con --no-higiene o --no-inventario no se genera)."""
    patron = re.compile(r"^(?P<dom>.+)_(?P<fecha>\d{2}-\d{2}-\d{4})_(?P<hora>\d{2}h\d{2})$")
    por_dominio: Dict[str, str] = {}
    for nombre in sorted(os.listdir(OUTPUTS)) if os.path.isdir(OUTPUTS) else []:
        m = patron.match(nombre)
        if not m or m.group("fecha") != fecha:
            continue
        carpeta = os.path.join(OUTPUTS, nombre)
        if not glob.glob(os.path.join(carpeta, "*_higiene_dns_*.json")):
            continue
        if not glob.glob(os.path.join(carpeta, "*_inventario_activos_*.json")):
            continue
        por_dominio[m.group("dom").replace("_", ".")] = carpeta  # sorted → gana la última hora
    return por_dominio


def _leer_json(patron: str) -> dict:
    rutas = sorted(glob.glob(patron))
    if not rutas:
        raise FileNotFoundError(patron)
    with open(rutas[-1], encoding="utf-8") as fh:
        return json.load(fh)


def cargar(carpeta: str) -> Tuple[dict, dict, dict]:
    inv = _leer_json(os.path.join(carpeta, "*_inventario_activos_*.json"))
    hig = _leer_json(os.path.join(carpeta, "*_higiene_dns_*.json"))
    rutas_act = [r for r in glob.glob(os.path.join(carpeta, "*_activos_*.json"))
                 if "_inventario_activos_" not in os.path.basename(r)]
    act = {}
    if rutas_act:
        with open(sorted(rutas_act)[-1], encoding="utf-8") as fh:
            act = json.load(fh)
    return inv, hig, act


# ============================================================
# 2. Construir las filas (las mismas para el Excel y el .txt)
# ============================================================
def cert_txt(a: dict) -> Tuple[str, str]:
    """Resume el certificado de un activo: (texto, fecha de caducidad)."""
    if not a.get("resuelve"):
        return "—", ""
    t = a.get("tls") or {}
    if not t.get("comprobado"):
        return "no comprobado", ""
    problema = t.get("problema") or ""
    if problema:
        p = problema.lower()
        if p.startswith("caducado"):
            return "CADUCADO", t.get("caduca_el", "")
        if "no cubre" in p:
            return "NO CUBRE EL NOMBRE (" + ", ".join(t.get("nombres", [])[:3]) + ")", t.get("caduca_el", "")
        if "sin tls" in p or "sin respuesta" in p:
            return "sin HTTPS en 443", ""
        return problema, t.get("caduca_el", "")
    return "válido", t.get("caduca_el", "")


def construir(ejecuciones: Dict[str, str]) -> dict:
    """Devuelve un diccionario con todas las tablas y el resumen por dominio."""
    d = {"activos": [], "certs": [], "cambios": [], "sistemas": [], "fuentes": [], "ips_propias": [],
         "resumen": {}, "dominios": list(ejecuciones), "mapa": [], "novedades": [], "sin_certs": set()}
    for dom, carpeta in ejecuciones.items():
        inv, hig, act = cargar(carpeta)
        if ((inv.get("cobertura") or {}).get("tls") or {}).get("estado") == estado.OMITIDO:
            d["sin_certs"].add(dom)
        # Veredicto en lenguaje llano (las mismas filas que el informe HTML de cada dominio).
        filas_mapa = mapa_dns.construir(inv, hig, dom)
        d["mapa"] += filas_mapa
        d["novedades"] += mapa_dns.novedades(hig, filas_mapa, dom)
        veredictos: Dict[str, Tuple[str, str, str]] = {
            f["host"]: (VEREDICTO_MAPA[f["codigo"]], f["tecnico"], f["accion"]) for f in filas_mapa}
        por_caducar = {f["host"]: f["cert_texto"] for f in filas_mapa if f["codigo"] == "CERT" and f["cert"]["tipo"] == "pronto"}
        cmp_ = hig.get("comparativa") or {}
        nuevos = set(cmp_.get("nuevos", []))
        no_estaban = nuevos | set(cmp_.get("nuevos_sin_dns") or []) | set(cmp_.get("redescubiertos") or [])
        fuentes_disc = (act.get("discovery") or {}).get("subdomain_sources", {})

        # --- Activos: un nombre por fila
        for a in sorted(inv["activos"], key=lambda a: a["host"]):
            veredicto, motivo, accion = veredictos.get(a["host"], ("", "", ""))
            ctxt, cfecha = cert_txt(a)
            ctxt = por_caducar.get(a["host"], ctxt)
            fuentes = ", ".join(a.get("fuentes") or fuentes_disc.get(a["host"], []))
            d["activos"].append([
                dom, a["host"], "sí" if a.get("resuelve") else "no",
                " ".join(a.get("ips", []) + a.get("ipv6", [])),
                a.get("infra_conocida") or a.get("proveedor", ""),
                estado_web(a),
                ctxt, cfecha, veredicto, motivo, accion,
                "no" if a["host"] in no_estaban else "sí", fuentes,
            ])
            # --- Certificados con problema (solo nombres propios que resuelven)
            if ctxt not in ("válido", "—", "no comprobado") and a.get("resuelve") and not a.get("es_tercero"):
                t = a.get("tls") or {}
                d["certs"].append([
                    dom, a["host"], " ".join(a.get("ips", [])),
                    a.get("infra_conocida") or a.get("proveedor", ""),
                    ctxt, cfecha, t.get("emisor", ""), ", ".join(t.get("nombres", [])[:4]),
                    veredicto,
                ])

        # --- Cambios respecto al escaneo anterior
        por_host = {a["host"]: a for a in inv["activos"]}
        for h in sorted(nuevos):
            a = por_host.get(h, {})
            d["cambios"].append([
                dom, "NUEVO", h,
                ("resuelve a " + " ".join(a.get("ips", []))) if a.get("resuelve") else "no resuelve",
                estado_web(a), ", ".join(a.get("fuentes") or []),
            ])
        for x in cmp_.get("borrados", []):
            d["cambios"].append([dom, "BORRADO CONFIRMADO", x["host"],
                                 x.get("antes", "") + " → hoy " + x.get("ahora", "NXDOMAIN"), "",
                                 x.get("proveedor_antes", "")])
        for x in cmp_.get("limpiados", []):
            d["cambios"].append([dom, "LIMPIADO", x["host"],
                                 "antes " + x.get("antes", "") + " → hoy " + x.get("ahora", "NXDOMAIN")
                                 + " (las fuentes OSINT aún lo recuerdan)",
                                 "", x.get("proveedor_antes", "")])
        for x in cmp_.get("ausentes_vivos", []):
            d["cambios"].append([dom, "AUSENTE PERO VIVO", x["host"],
                                 "no salió en el escaneo pero resuelve a " + x.get("ahora", ""), "", ""])

        for x in cmp_.get("sin_comprobar") or []:
            d["cambios"].append([dom, "SIN COMPROBAR", x["host"],
                                 f"antes {x.get('antes', '')} → hoy el DNS no contestó: no se da por borrado", "",
                                 x.get("proveedor_antes", "")])
        for h in cmp_.get("redescubiertos") or []:
            d["cambios"].append([dom, "REDESCUBIERTO", h, "no salió la vez anterior, pero ya se conocía: no es un alta",
                                 "", ", ".join(por_host.get(h, {}).get("fuentes") or [])])
        for h in cmp_.get("nuevos_sin_dns") or []:
            d["cambios"].append([dom, "SOLO MENCIONADO", h, "alguna fuente lo nombra, pero no existe en DNS: nada que hacer",
                                 "", ", ".join(por_host.get(h, {}).get("fuentes") or [])])

        # --- Para Sistemas: solo lo accionable, con el mismo veredicto que el mapa
        for f in filas_mapa:
            if f["codigo"] in mapa_dns.ACCIONABLES:
                d["sistemas"].append([dom, VEREDICTO_MAPA[f["codigo"]], f["host"], f["ip"], f["donde"],
                                      f["tecnico"], f["accion"]])

        # --- IPs propias sin declarar (sirven certificado nuestro pero no están en infra_conocida.json)
        for x in hig["acciones"].get("inventariar", []):
            d["ips_propias"].append([dom, x.get("ip", ""), x.get("proveedor", ""), x.get("entorno", ""),
                                     x.get("certificado", ""), len(x.get("hosts", [])), ", ".join(x.get("hosts", []))])

        # --- Fuentes: qué encontró cada una y cuántos nombres solo los conocía ella
        por_fuente: Counter = Counter()
        exclusivos: Counter = Counter()
        for host, fs in fuentes_disc.items():
            por_fuente.update(fs)
            if len(fs) == 1:
                exclusivos[fs[0]] += 1
        for f, n in por_fuente.most_common():
            d["fuentes"].append([dom, f, n, exclusivos.get(f, 0)])

        sin_lista = {h for h, fs in fuentes_disc.items() if any(f not in FUENTES_INTERNAS for f in fs)}
        con_lista = {h for h, fs in fuentes_disc.items() if "lista_interna" in fs}
        d["resumen"][dom] = {
            "carpeta": os.path.basename(carpeta),
            "anterior": cmp_.get("total_anterior", 0),
            "fecha_anterior": (cmp_.get("fecha_anterior") or "").split(" ")[0] or "sin base",
            "sin_lista": len(sin_lista), "con_lista": len(con_lista),
        }
    # El dominio con más nombres va primero (ejemplo.com antes que ejemplo.io)
    d["dominios"].sort(key=lambda x: -sum(1 for f in d["activos"] if f[0] == x))
    orden = {dom: i for i, dom in enumerate(d["dominios"])}
    for clave in ("activos", "certs", "cambios", "sistemas", "fuentes", "ips_propias", "novedades"):
        d[clave].sort(key=lambda f: orden[f[0]])  # orden estable: solo reagrupa por dominio
    d["mapa"].sort(key=lambda f: (mapa_dns.ESTADOS[f["codigo"]][0], mapa_dns.PRIORIDADES[f["prioridad"]],
                                  orden[f["dominio"]], f["host"]))
    return d


def preguntas(d: dict) -> List[Tuple[str, Dict[str, int], str]]:
    """Las cifras del resumen, calculadas desde las mismas filas que van a las tablas."""
    doms = d["dominios"]

    def n_act(col, val):
        return {x: sum(1 for f in d["activos"] if f[0] == x and f[col] == val) for x in doms}

    def n_sin_ip(textos):
        return {x: sum(1 for f in d["activos"] if f[0] == x and f[2] == "no" and f[5] in textos) for x in doms}

    def n_cmb(tipo):
        return {x: sum(1 for f in d["cambios"] if f[0] == x and f[1] == tipo) for x in doms}

    def n_cert(solo_cad=False):
        return {x: "sin mirar" if x in d["sin_certs"] else sum(1 for f in d["certs"] if f[0] == x and (not solo_cad or f[4] == "CADUCADO")) for x in doms}

    def n_cert_accion():
        return {x: "sin mirar" if x in d["sin_certs"] else sum(1 for f in d["certs"] if f[0] == x and f[8] in ("CERTIFICADO", "ARREGLAR")) for x in doms}

    tareas = Counter(t["dominio"] for t in mapa_dns.tareas(d["mapa"]))
    fechas_ant = " / ".join(sorted({d["resumen"][x]["fecha_anterior"] for x in doms}))
    return [
        ("Nombres (DNS) encontrados hoy", {x: sum(1 for f in d["activos"] if f[0] == x) for x in doms}, "Activos"),
        ("   de los que resuelven (existen en DNS)", n_act(2, "sí"), "Activos, columna Resuelve = sí"),
        ("   que ya no están en DNS (NXDOMAIN)", n_sin_ip([ESTADO_WEB["no_resuelve"]]), "Activos, columna Estado web"),
        ("   que siguen en DNS sin llevar a ninguna IP",
         n_sin_ip([t for e, t in mapa_dns.SIN_IP.items() if e != "sin_respuesta"]), "Activos, columna Estado web"),
        ("   sin comprobar: el DNS no contestó", n_sin_ip([mapa_dns.SIN_IP["sin_respuesta"]]), "Activos, columna Estado web"),
        (f"Nombres en el escaneo anterior ({fechas_ant})", {x: d["resumen"][x]["anterior"] for x in doms}, "—"),
        ("Nuevos respecto al anterior", n_cmb("NUEVO"), "Cambios, tipo NUEVO"),
        ("Borrados confirmados (resolvían, hoy NXDOMAIN)", n_cmb("BORRADO CONFIRMADO"), "Cambios, tipo BORRADO CONFIRMADO"),
        ("Limpiados por Sistemas (aún en fuentes OSINT, ya NXDOMAIN)", n_cmb("LIMPIADO"), "Cambios, tipo LIMPIADO"),
        ("Ausentes del escaneo pero vivos (NO son borrados)", n_cmb("AUSENTE PERO VIVO"), "Cambios, tipo AUSENTE PERO VIVO"),
        ("Cambios sin comprobar: el DNS no contestó (NO son borrados)", n_cmb("SIN COMPROBAR"), "Cambios, tipo SIN COMPROBAR"),
        ("Nombres afectados por un problema de certificado o sin HTTPS", n_cert(), "Certificados"),
        ("   de ellos, los que hay que corregir (el resto: por borrar o confirmar)", n_cert_accion(),
         "Certificados, Veredicto = CERTIFICADO o ARREGLAR"),
        ("   de ellos, CADUCADOS", n_cert(True), "Certificados, columna Certificado = CADUCADO"),
        ("TAREAS en total (un certificado compartido cuenta como una)", {x: tareas[x] for x in doms}, "Tareas del Excel"),
        ("Para Sistemas: BORRAR", n_act(8, "BORRAR"), "Para Sistemas"),
        ("Para Sistemas: CERTIFICADO (renovarlo, cambiarlo o completarlo)", n_act(8, "CERTIFICADO"), "Para Sistemas"),
        ("Para Sistemas: ARREGLAR", n_act(8, "ARREGLAR"), "Para Sistemas"),
        ("Para Sistemas: REVISAR", n_act(8, "REVISAR"), "Para Sistemas"),
        ("Migrados (redirigen a otro dominio nuestro)", n_act(8, VEREDICTO["migrados"]), "Activos, columna Veredicto"),
        ("OK (en uso y sin problemas)", n_act(8, "OK"), "Activos, columna Veredicto"),
        ("IPs propias sin declarar en infra_conocida.json",
         {x: sum(1 for f in d["ips_propias"] if f[0] == x) for x in doms}, "IPs sin declarar"),
        ("Nombres que la herramienta encuentra SOLA (sin la lista interna ni la zona)",
         {x: d["resumen"][x]["sin_lista"] for x in doms}, "Fuentes"),
        ("Nombres que se conocen por la lista interna de Sistemas",
         {x: d["resumen"][x]["con_lista"] for x in doms}, "Fuentes"),
    ]


NOTAS = [
    "Cómo leer las pestañas:",
    "• Activos: TODOS los nombres de todos los dominios, uno por fila, con IP, dónde se sirve, estado web, certificado y el veredicto. Filtra por la columna Veredicto o Certificado.",
    "• Certificados: solo los nombres cuyo certificado tiene algún problema (caducado, no cubre el nombre, sin HTTPS).",
    "• Cambios: qué es nuevo respecto al escaneo anterior y qué se ha borrado. 'Borrado confirmado' = antes resolvía y hoy da NXDOMAIN en vivo. 'Limpiado' = igual, pero los logs de certificados aún lo recuerdan. 'Ausente pero vivo' = no salió esta vez pero sigue resolviendo: NO es un borrado.",
    "• Para Sistemas: solo lo accionable (BORRAR / CERTIFICADO / ARREGLAR / REVISAR) con el motivo y la acción. Una fila por nombre: si un certificado lo comparten muchos, es una sola tarea.",
    "• IPs sin declarar: IPs que sirven un certificado de dominio nuestro pero no están en infra_conocida.json. Son nuestras: hay que darles nombre y entorno.",
    "• Fuentes: de dónde ha salido cada nombre (CT logs, subfinder, zona DNS, lista interna…). 'Exclusivos' = nombres que solo esa fuente conoce. Mide qué es capaz de encontrar la herramienta sola.",
    "Ojo: un nombre huérfano del balanceador cuyo certificado comodín no lo cubre sale en Certificados, pero lo primero es BORRAR el DNS, no renovar nada.",
]

# Columnas de cada tabla: (cabeceras, anchos Excel, índice de la columna a colorear)
TABLAS = {
    "Activos": (["Dominio", "Nombre", "Resuelve", "IP", "Dónde", "Estado web", "Certificado", "Caduca el",
                 "Veredicto", "Motivo", "Acción propuesta", "En anterior", "Fuentes (de dónde salió el nombre)"],
                [12, 38, 9, 30, 26, 38, 30, 12, 24, 60, 50, 10, 40], 8),
    "Certificados": (["Dominio", "Nombre", "IP", "Dónde", "Certificado", "Caduca el", "Emisor",
                      "Nombres del certificado", "Veredicto"], [12, 36, 18, 26, 44, 12, 22, 40, 24], 4),
    "Cambios": (["Dominio", "Tipo", "Nombre", "Detalle", "Estado web hoy", "Fuente / proveedor"],
                [12, 22, 40, 60, 40, 30], 1),
    "Para Sistemas": (["Dominio", "Qué hacer", "Nombre", "IP", "Dónde", "Motivo", "Acción propuesta"],
                      [12, 12, 36, 18, 26, 70, 60], 1),
    "IPs sin declarar": (["Dominio", "IP", "Proveedor", "Entorno", "Certificado que sirve", "Nº nombres", "Nombres"],
                         [12, 16, 14, 12, 24, 10, 90], None),
    "Fuentes": (["Dominio", "Fuente", "Nombres", "Exclusivos"], [12, 24, 10, 11], None),
}
TITULOS = {
    "Activos": ("Todos los nombres encontrados",
                "Una fila por nombre. 'Dónde' = balanceador declarado en infra_conocida.json o, si no, el proveedor de la IP. "
                "'En anterior' = si ya estaba en el escaneo anterior.\nFiltra por Veredicto, Certificado o Estado web con los desplegables de la cabecera."),
    "Certificados": ("Certificados con problema",
                     "Solo los nombres propios cuyo certificado falla al conectar con el nombre (como lo vería un navegador). "
                     "Un nombre huérfano del balanceador también sale aquí si el comodín no lo cubre: en ese caso lo primero es BORRAR el DNS, no renovar nada."),
    "Cambios": ("Cambios respecto al escaneo anterior",
                "NUEVO = existe en DNS y no se conocía. BORRADO CONFIRMADO = estaba, resolvía y hoy da NXDOMAIN (se comprueba en vivo, no solo por ausencia). "
                "LIMPIADO = igual pero las fuentes OSINT aún lo recuerdan. AUSENTE PERO VIVO = no salió esta vez pero sigue resolviendo (NO es un borrado). "
                "SIN COMPROBAR = el DNS no contestó: no se sabe."),
    "Para Sistemas": ("Lo accionable: BORRAR / CERTIFICADO / ARREGLAR / REVISAR",
                      "BORRAR = el registro ya no sirve a nadie (huérfano en el balanceador o CNAME a un destino muerto). "
                      "CERTIFICADO = en uso, solo falla el certificado. ARREGLAR = en uso pero con otro fallo (servicio caído, sin HTTPS). REVISAR = dudoso: hay que confirmar con quien lo use."),
    "IPs sin declarar": ("IPs propias sin declarar en infra_conocida.json",
                         "Sirven un certificado de un dominio nuestro, así que son máquinas nuestras aunque nadie las haya declarado. "
                         "Confirmar nombre y entorno con Sistemas y añadirlas a infra_conocida.json para que el siguiente escaneo las reconozca."),
    "Fuentes": ("Qué fuente encontró cada nombre (capacidad de la herramienta)",
                "Nombres = cuántos nombres aportó esa fuente. Exclusivos = cuántos NO conocía ninguna otra fuente. "
                "'lista_interna' es la lista de limpieza de Sistemas y 'zona_dns' la exportación de Route 53: no son descubrimiento, son referencia. "
                "El resto es lo que la herramienta saca sola desde fuera."),
}
CLAVE_TABLA = {"Activos": "activos", "Certificados": "certs", "Cambios": "cambios",
               "Para Sistemas": "sistemas", "IPs sin declarar": "ips_propias", "Fuentes": "fuentes"}


# ============================================================
# 3. Excel
# ============================================================
FUENTE = "Arial"
H_FILL = PatternFill("solid", fgColor="1F3864")
H_FONT = Font(name=FUENTE, bold=True, color="FFFFFF", size=10)
B_FONT = Font(name=FUENTE, size=10)
T_FONT = Font(name=FUENTE, bold=True, size=13)
N_FONT = Font(name=FUENTE, italic=True, size=9, color="555555")
COLOR = {"BORRAR": "F8CBAD", "ARREGLAR": "FFE699", "REVISAR": "FFF2CC", "CADUCADO": "F8CBAD", "NO": "FFE699",
         "CERTIFICADO": "FFD966",
         "NUEVO": "DDEBF7", "BORRADO": "C6E0B4", "LIMPIADO": "C6E0B4", "AUSENTE": "FFF2CC"}


def hoja(wb: Workbook, nombre: str, filas: List[list]) -> None:
    titulo, nota = TITULOS[nombre]
    cabeceras, anchos, color_col = TABLAS[nombre]
    ws = wb.create_sheet(nombre)
    ws["A1"] = titulo
    ws["A1"].font = T_FONT
    ws["A2"] = nota
    ws["A2"].font = N_FONT
    ws["A2"].alignment = Alignment(wrap_text=True, vertical="top")
    ws.merge_cells(start_row=2, start_column=1, end_row=2, end_column=max(3, len(cabeceras)))
    ws.row_dimensions[2].height = 15 * (nota.count("\n") + 2)
    r0 = 4
    for j, h in enumerate(cabeceras, 1):
        c = mapa_dns._celda(ws, row=r0, column=j, value=h)
        c.font, c.fill = H_FONT, H_FILL
        c.alignment = Alignment(wrap_text=True, vertical="center")
    for i, fila in enumerate(filas, r0 + 1):
        for j, v in enumerate(fila, 1):
            c = mapa_dns._celda(ws, row=i, column=j, value=v)
            c.font = B_FONT
            c.alignment = Alignment(vertical="top")
        if color_col is not None:
            clave = str(fila[color_col]).split(" ")[0]
            if clave in COLOR:
                ws.cell(row=i, column=color_col + 1).fill = PatternFill("solid", fgColor=COLOR[clave])
    for j, w in enumerate(anchos, 1):
        ws.column_dimensions[get_column_letter(j)].width = w
    ws.freeze_panes = ws.cell(row=r0 + 1, column=1)
    if filas:
        ref = f"A{r0}:{get_column_letter(len(cabeceras))}{r0 + len(filas)}"
        t = Table(displayName=nombre.replace(" ", "_"), ref=ref)
        t.tableStyleInfo = TableStyleInfo(name="TableStyleLight9", showRowStripes=True)
        ws.add_table(t)


def escribir_xlsx(ruta: str, d: dict, fecha: str) -> None:
    """Excel unificado: primero las pestañas para todos los públicos (mapa_dns) y,
    al final, dos de apoyo para Sistemas (IPs sin declarar y fuentes)."""
    wb = mapa_dns.libro_excel(d["mapa"], f"Mapa DNS de {' + '.join(d['dominios'])} — escaneo del {fecha}",
                              d["novedades"], OUTPUTS)
    for nombre in ("IPs sin declarar", "Fuentes"):
        hoja(wb, nombre, d[CLAVE_TABLA[nombre]])
    mapa_dns.guardar_excel(wb, ruta)


# ============================================================
# 4. Texto plano (mismas secciones, para pegar en correo o ticket)
# ============================================================
ANCHO = 150


def _recorta(v, n: int) -> str:
    s = "" if v is None else str(v).replace("\n", " ")
    return s if len(s) <= n else s[: n - 1] + "…"


def _tabla_txt(cabeceras: List[str], filas: List[list], anchos: List[int]) -> List[str]:
    """Tabla de ancho fijo. Las columnas con ancho 0 van al final, completas y sin recortar."""
    fijas = [i for i, w in enumerate(anchos) if w]
    libres = [i for i, w in enumerate(anchos) if not w]
    out = []

    def linea(fila):
        partes = [_recorta(fila[i], anchos[i]).ljust(anchos[i]) for i in fijas]
        partes += ["" if fila[i] in (None, "") else str(fila[i]) for i in libres]
        return "  " + "  ".join(partes).rstrip()

    out.append(linea(cabeceras))
    out.append("  " + "  ".join("-" * anchos[i] for i in fijas) + ("  " + "-" * 20 if libres else ""))
    out.extend(linea(f) for f in filas)
    return out


def _cab(texto: str, nivel: int = 1) -> List[str]:
    sep = "=" if nivel == 1 else "-"
    return ["", sep * ANCHO, texto, sep * ANCHO]


def escribir_txt(ruta: str, d: dict, fecha: str) -> None:
    doms = d["dominios"]
    L: List[str] = []
    L.append("#" * ANCHO)
    L.append(f"#  RESUMEN DNS — {' + '.join(doms)}   ·   escaneo del {fecha}")
    L.append("#  Mismo contenido que resumen_dns_{0}.xlsx (una sección por pestaña)".format(fecha))
    L.append("#" * ANCHO)
    for dom in doms:
        r = d["resumen"][dom]
        L.append(f"  {dom:<14} ejecución {r['carpeta']}  ·  comparado con el escaneo del {r['fecha_anterior']}")

    # --- Lo importante, en lenguaje llano (mismo contenido que la pestaña Resumen del Excel)
    r = mapa_dns.resumen(d["mapa"])
    L += _cab("0. LO IMPORTANTE")
    L.extend("  • " + f for f in r["frases"])
    if r["urgentes"]:
        L.append("")
        L.append(f"  LO PRIMERO ({len(r['urgentes'])}):")
        for t in r["urgentes"]:
            L.extend(textwrap.wrap(f"[{mapa_dns.NOMBRE_PRIORIDAD[t['prioridad']]}] {t['que_hacer'].upper()} — {t['host']}: {t['frase']}",
                                   width=ANCHO, initial_indent="   - ", subsequent_indent="     "))
            L.extend(textwrap.wrap("Qué hacer: " + t["accion"], width=ANCHO,
                                   initial_indent="       ", subsequent_indent="       "))
    L.append("")
    L.append("  NOMBRES MUERTOS POR BORRAR:")
    muertos = [f for f in d["mapa"] if f["codigo"] == "BORRAR"]
    L.extend(f"   - {f['host']:<42} {f['frase']}" for f in muertos)
    if not muertos:
        L.append("   (ninguno propuesto)")

    # --- Resumen
    L += _cab("1. RESUMEN EN CIFRAS")
    cab = ["Pregunta"] + doms + ["Dónde está el detalle"]
    filas = [[p] + [v[x] for x in doms] + [donde] for p, v, donde in preguntas(d)]
    L += _tabla_txt(cab, filas, [72] + [12] * len(doms) + [0])
    L.append("")
    L.extend("  " + n for n in NOTAS)

    # --- Para Sistemas (lo primero que se lee)
    n_tareas = len(r["tareas"])
    L += _cab(f"2. PARA SISTEMAS: {' / '.join(PARA_SISTEMAS)}  ({mapa_dns._cuenta(len(d['sistemas']), 'nombre', 'nombres')}, "
              f"{mapa_dns._cuenta(n_tareas, 'tarea', 'tareas')})")
    L.append("  " + TITULOS["Para Sistemas"][1])
    L.append("")
    for dom in doms:
        for que in PARA_SISTEMAS:
            filas = [f for f in d["sistemas"] if f[0] == dom and f[1] == que]
            if not filas:
                continue
            L += _cab(f"{dom} · {que}  ({len(filas)})", 2)
            for f in filas:
                L.append(f"  {f[2]:<40} {_recorta(f[3], 18):<18} {_recorta(f[4], 28):<28}")
                L.append(f"      motivo : {f[5]}")
                L.append(f"      acción : {f[6]}")

    # --- Certificados
    corregir = sum(1 for f in d["certs"] if f[8] in ("CERTIFICADO", "ARREGLAR"))
    L += _cab(f"3. CERTIFICADOS CON PROBLEMA  ({mapa_dns._cuenta(len(d['certs']), 'nombre afectado', 'nombres afectados')}, "
              f"{corregir} que corregir)")
    L.append("  " + TITULOS["Certificados"][1])
    L.append("")
    if d["certs"]:
        L += _tabla_txt(TABLAS["Certificados"][0], d["certs"], [12, 34, 16, 26, 44, 11, 18, 0, 0])
    else:
        L.append("  (ninguno)")

    # --- Cambios
    L += _cab(f"4. CAMBIOS RESPECTO AL ESCANEO ANTERIOR  ({len(d['cambios'])})")
    L.append("  " + TITULOS["Cambios"][1])
    for dom in doms:
        for tipo in ("BORRADO CONFIRMADO", "LIMPIADO", "AUSENTE PERO VIVO", "SIN COMPROBAR", "NUEVO",
                     "REDESCUBIERTO", "SOLO MENCIONADO"):
            filas = [f for f in d["cambios"] if f[0] == dom and f[1] == tipo]
            if not filas:
                continue
            L += _cab(f"{dom} · {tipo}  ({len(filas)})", 2)
            if tipo == "NUEVO":
                # Los nuevos se agrupan por estado web para que 200 filas no tapen lo importante
                por_estado: Dict[str, List[list]] = {}
                for f in filas:
                    por_estado.setdefault(f[4] or "(sin estado)", []).append(f)
                for estado, lst in sorted(por_estado.items(), key=lambda kv: -len(kv[1])):
                    L.append(f"  · {estado}  ({len(lst)})")
                    L.extend(textwrap.wrap(", ".join(f[2] for f in lst), width=ANCHO,
                                           initial_indent="    ", subsequent_indent="    "))
            else:
                L += _tabla_txt(["Nombre", "Detalle", "Proveedor"], [[f[2], f[3], f[5]] for f in filas], [40, 80, 0])

    # --- IPs propias sin declarar
    L += _cab(f"5. IPs PROPIAS SIN DECLARAR EN infra_conocida.json  ({len(d['ips_propias'])})")
    L.append("  " + TITULOS["IPs sin declarar"][1])
    L.append("")
    if d["ips_propias"]:
        L += _tabla_txt(TABLAS["IPs sin declarar"][0], d["ips_propias"], [12, 16, 14, 12, 24, 10, 0])
    else:
        L.append("  (ninguna)")

    # --- Fuentes
    L += _cab("6. QUÉ FUENTE ENCONTRÓ CADA NOMBRE (capacidad de la herramienta)")
    L.append("  " + TITULOS["Fuentes"][1])
    L.append("")
    L += _tabla_txt(TABLAS["Fuentes"][0], d["fuentes"], [12, 24, 8, 10])

    # --- Activos completos
    L += _cab(f"7. TODOS LOS NOMBRES  ({len(d['activos'])})")
    L.append("  " + TITULOS["Activos"][1].split("\n")[0])
    for dom in doms:
        filas = [f for f in d["activos"] if f[0] == dom]
        L += _cab(f"{dom}  ({mapa_dns._cuenta(len(filas), 'nombre', 'nombres')})", 2)
        cab = ["Nombre", "Res.", "IP", "Dónde", "Estado web", "Certificado", "Caduca", "Veredicto", "Ant.", "Fuentes"]
        L += _tabla_txt(cab, [[f[1], f[2], f[3], f[4], f[5], f[6], f[7], f[8], f[11], f[12]] for f in filas],
                        [40, 4, 22, 24, 34, 26, 10, 24, 4, 0])

    escribir_atomico(ruta, "\n".join(L) + "\n")


# ============================================================
# 5. Programa principal
# ============================================================
def main() -> int:
    ap = argparse.ArgumentParser(description="Resumen DNS (Excel + txt) a partir de los escaneos de una fecha")
    ap.add_argument("--fecha", default=dt.date.today().strftime("%d-%m-%Y"), help="DD-MM-AAAA (def: hoy)")
    ap.add_argument("--destino", default="", help="Carpeta de salida (def: outputs/inventario_unificado_<fecha>)")
    args = ap.parse_args()

    ejecuciones = descubrir_ejecuciones(args.fecha)
    if not ejecuciones:
        print(f"[!] No hay ejecuciones del {args.fecha} con JSON de higiene DNS en outputs/ "
              "(hace falta un escaneo de ese día sin --no-higiene ni --no-inventario).", file=sys.stderr)
        return 1
    for dom, carpeta in ejecuciones.items():
        print(f"[*] {dom}: {os.path.basename(carpeta)}")

    d = construir(ejecuciones)
    destino = args.destino or os.path.join(OUTPUTS, f"inventario_unificado_{args.fecha}")
    os.makedirs(destino, exist_ok=True)
    xlsx = os.path.join(destino, f"resumen_dns_{args.fecha}.xlsx")
    txt = os.path.join(destino, f"resumen_dns_{args.fecha}.txt")
    html = os.path.join(destino, f"mapa_dns_{args.fecha}.html")
    escribir_xlsx(xlsx, d, args.fecha)
    escribir_txt(txt, d, args.fecha)
    escribir_atomico(html, mapa_dns.html_pagina(
        d["mapa"], f"Mapa DNS de {' + '.join(d['dominios'])}",
        f"Escaneo del {args.fecha} · qué hay que hacer con cada nombre, explicado para cualquiera"))
    if not args.destino:
        informe_unico.poner_al_dia(OUTPUTS, args.fecha, d["dominios"])
    print(f"[+] {xlsx}")
    print(f"[+] {html}")
    print(f"[+] {txt}")
    print(f"    activos {len(d['activos'])} · nombres con problema de certificado {len(d['certs'])} · cambios {len(d['cambios'])} "
          f"· para Sistemas {mapa_dns._cuenta(len(d['sistemas']), 'nombre', 'nombres')} en "
          f"{mapa_dns._cuenta(len(mapa_dns.tareas(d['mapa'])), 'tarea', 'tareas')} · IPs sin declarar {len(d['ips_propias'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
