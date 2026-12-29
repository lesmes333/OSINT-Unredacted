#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Qué ha cambiado en AMENAZAS desde el último escaneo.

La comparación clásica (`diffing.py`) solo miraba subdominios, CVEs y puertos.
Un escaneo podía traer una IP propia denunciada como atacante, una credencial
de empleado nueva o tres infostealers más y nada de eso salía como «cambio»:
quedaba como una cifra más en mitad del informe.

Este módulo reduce cada informe a una foto por sección (reputación de IPs,
infostealers, incidentes, leak sites, correos en brechas, versiones con CVE,
certificados, servicios caídos) y compara foto con foto.

Reglas para no dar falsas alarmas:

  - Cada sección se compara con el último escaneo de OTRO DÍA en el que esa
    sección SÍ se ejecutó. Si el escaneo anterior se lanzó sin dark web, la
    sección de dark web se compara con el anterior a ese, no con «nada».
  - Sin base de comparación no hay cambio: se dice «sin referencia».
  - Algo es NUEVO si no está en NINGUNO de los escaneos anteriores que se pasan,
    no solo en el último: una fuente que falla un día y vuelve al siguiente no
    convierte en noticia lo que ya se sabía.
  - «Mejora» solo se dice cuando hoy se ha vuelto a mirar y ya no está.

No hace peticiones de red: solo lee los JSON de `outputs/`.
"""

import re
from typing import Dict, List, Optional

from . import estado
from .fingerprint import revisar_caida

SEVERIDADES = ("critica", "alta", "media", "info", "mejora")


# ============================================================
# Foto de cada sección (None = la sección no se ejecutó)
# ============================================================
def _descartada(res: Dict) -> bool:
    """True si la fuente dice expresamente que hoy no se pudo consultar."""
    c = (res or {}).get("consulta")
    return isinstance(c, dict) and c.get("estado") in (estado.NO_COMPROBADO, estado.NO_CONFIGURADO, estado.OMITIDO)


_MESES = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct",
                                      "nov", "dec"), 1)}
_RE_APACHE = re.compile(r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d:\d\d:\d\d(?:\.\d+)?)\s+(\d{4})")
_RE_CLF = re.compile(r"\b(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d\d:\d\d:\d\d)")
_RE_ISO = re.compile(r"\b(\d{4}-\d{2}-\d{2})[T ](\d\d:\d\d:\d\d(?:\.\d+)?)")
_RE_SYSLOG = re.compile(r"\b([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d:\d\d:\d\d)\b")
_RE_PID = re.compile(r"\bpid[ =:]*(\d+)", re.IGNORECASE)
_RE_PUERTO_ORIGEN = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}:(\d{2,5})\b")


def _marca_de_tiempo(texto: str, anio: str) -> str:
    """Fecha y hora que lleva DENTRO la línea de registro citada en una denuncia."""
    m = _RE_APACHE.search(texto)
    if m and m.group(1).lower() in _MESES:
        return f"{m.group(4)}-{_MESES[m.group(1).lower()]:02d}-{int(m.group(2)):02d} {m.group(3)}"
    m = _RE_CLF.search(texto)
    if m and m.group(2).lower() in _MESES:
        return f"{m.group(3)}-{_MESES[m.group(2).lower()]:02d}-{m.group(1)} {m.group(4)}"
    m = _RE_ISO.search(texto)
    if m:
        return f"{m.group(1)} {m.group(2)}"
    m = _RE_SYSLOG.search(texto)
    if m and m.group(1).lower() in _MESES and anio:
        return f"{anio}-{_MESES[m.group(1).lower()]:02d}-{int(m.group(2)):02d} {m.group(3)}"
    return ""


def huella_suceso(denuncia: Dict) -> str:
    """Identifica el SUCESO que cuenta una denuncia, no la denuncia.

    Quien denuncia de forma automática reenvía durante semanas la misma línea de su
    registro. Si la línea trae su hora, el proceso y el puerto de origen, ese trío
    es el suceso. Si no, manda el texto y el día de la denuncia: ante la duda se
    cuenta como suceso distinto, porque callar un ataque es peor que repetirlo.
    """
    texto = " ".join(str(denuncia.get("comentario") or "").split())
    fecha = str(denuncia.get("fecha") or "")
    marca = _marca_de_tiempo(texto, fecha[:4])
    if marca:
        pid, puerto = _RE_PID.search(texto), _RE_PUERTO_ORIGEN.search(texto)
        return f"{marca}|{pid.group(1) if pid else ''}|{puerto.group(1) if puerto else ''}"
    return f"{fecha[:10]}|{texto.lower()[:120]}"


def sucesos(denuncias: List[Dict]) -> List[Dict]:
    """Agrupa denuncias por suceso: [{huella, cuando, veces, primera, ultima, comentario}],
    del más reciente al más antiguo. `cuando` es la hora real del suceso si la
    denuncia la trae; si no, la de la denuncia."""
    grupos: Dict[str, Dict] = {}
    for d in denuncias or []:
        if not isinstance(d, dict):
            continue
        h, fecha = huella_suceso(d), str(d.get("fecha") or "")
        g = grupos.get(h)
        if g is None:
            marca = _marca_de_tiempo(str(d.get("comentario") or ""), fecha[:4])
            grupos[h] = {"huella": h, "cuando": (marca or fecha.replace("T", " "))[:19], "veces": 1, "primera": fecha,
                         "ultima": fecha, "comentario": str(d.get("comentario") or "")}
        else:
            g["veces"] += 1
            g["primera"], g["ultima"] = min(g["primera"], fecha), max(g["ultima"], fecha)
    return sorted(grupos.values(), key=lambda g: g["cuando"], reverse=True)


def texto_suceso(g: Dict) -> str:
    """Línea de evidencia de un suceso."""
    veces = f" (la misma línea, denunciada {g['veces']} veces, la última el {g['ultima'][:10]})" if g["veces"] > 1 else ""
    return f"{g['cuando']}{veces} — {g['comentario']}"


def _reputacion(threat: Dict) -> Optional[Dict]:
    ab = threat.get("abuseipdb") or {}
    if ab.get("status") != "ok" or _descartada(ab):
        return None
    por_ip = ab.get("ips") or ({ab["ip"]: ab} if ab.get("ip") else {})
    # Una IP cuya consulta falló no tiene «0 denuncias»: no entra en la foto.
    return {ip: {"nota": int(r.get("abuse_score") or 0),
                 "reportes": int(r.get("total_reports") or 0),
                 "hosts": list(r.get("hosts") or [])[:4],
                 "ultimo": r.get("last_reported", ""),
                 "reports": list(r.get("reports") or [])}
            for ip, r in por_ip.items()
            if isinstance(r, dict) and r.get("status", "ok") == "ok" and not _descartada(r)}


def _dark(threat: Dict) -> Optional[Dict]:
    dw = threat.get("darkweb") or {}
    if dw.get("status") not in ("success", "partial") or _descartada(dw):
        return None
    ds = dw.get("dark_sources") or {}
    return None if ds.get("status") in ("timeout", "error", "skipped") else ds


def _infostealer(threat: Dict) -> Optional[Dict]:
    ds = _dark(threat)
    info = (ds or {}).get("infostealer") or {}
    if ds is None or info.get("status") != "success" or _descartada(info):
        return None
    from .darkweb_sources import url_sin_secretos
    urls: Dict[str, int] = {}
    for u in info.get("urls_todas") or info.get("urls") or []:
        if isinstance(u, dict):
            # Sin parámetros: los escaneos anteriores guardaban la dirección entera y cortada a 200
            # caracteres, y con ellos la misma de siempre saldría como nueva.
            limpia = re.split(r"\?|#[^/]*=", url_sin_secretos(u.get("url", "")))[0]
            urls[limpia] = urls.get(limpia, 0) + int(u.get("ocurrencias") or 0)
    return {"empleados": int(info.get("employees") or 0),
            "usuarios": int(info.get("users") or 0),
            # `completa`: el escaneo guardó TODAS las URL y no solo las 30 primeras;
            # solo entonces una URL que no estaba se puede llamar «nueva».
            "completa": bool(info.get("urls_todas")),
            "urls": urls}


def _vigilancia(threat: Dict) -> Optional[Dict]:
    v = threat.get("vigilancia") or {}
    if v.get("status") != "ok":
        return None
    from .vigilancia import donde
    return {"fecha": str(v.get("fecha") or "")[:10],
            "coincidencias": {h.get("id", ""): {"termino": h.get("termino", ""), "fuente": h.get("fuente", ""),
                                                "donde": donde(h),
                                                "fecha": h.get("fecha", ""), "grado": h.get("grado", ""),
                                                "tipo": h.get("tipo", ""),
                                                "verificado": bool(h.get("verificado")),
                                                "clave": bool(h.get("incluye_contrasena"))}
                              for h in v.get("coincidencias") or [] if isinstance(h, dict)},
            "ips": {ip: {"denuncias": int((f.get("resumen") or {}).get("denuncias") or 0),
                         "campanas": len((f.get("resumen") or {}).get("campanas") or [])}
                    for ip, f in ((v.get("ips") or {}).get("fichas") or {}).items()}}


def _incidentes(threat: Dict) -> Optional[Dict]:
    sr = threat.get("socradar") or {}
    inc = sr.get("incidents") or {}
    if sr.get("status") not in ("success", "partial") or inc.get("status") != "ok" or _descartada(inc):
        return None
    fotos = {}
    for i in inc.get("incidents") or []:
        if not isinstance(i, dict) or i.get("alarm_id") is None:
            continue
        activos = [str(a.get("value")) for a in i.get("alarm_related_assets") or []
                   if isinstance(a, dict) and a.get("value")]
        texto = " ".join(str(i.get("alarm_text") or "").split())
        fotos[str(i["alarm_id"])] = {
            "riesgo": str(i.get("alarm_risk_level") or "").upper(),
            "fecha": str(i.get("date") or "")[:10],
            "activos": activos[:5],
            "texto": texto[:260],
        }
    return fotos


def _leaksites(threat: Dict) -> Optional[Dict]:
    ds = _dark(threat)
    # La comprobación diaria no mira los leak sites: sin la clave no hay foto.
    if ds is None or "leaksites_hits" not in ds:
        return None
    return {str(h.get("grupo") or h.get("onion") or "?"): str(h.get("contexto") or "")[:160]
            for h in ds.get("leaksites_hits") or [] if isinstance(h, dict)}


_CLASES_MENCION = ("tor_search_hits", "paste_hits", "telegram_hits", "forum_hits", "ransomlook_hits")


def _menciones(threat: Dict) -> Optional[Dict]:
    ds = _dark(threat)
    if ds is None:
        return None
    clases = [c for c in _CLASES_MENCION if c in ds]
    if not clases:
        return None
    fotos = {}
    for clave in clases:
        for h in ds.get(clave) or []:
            if isinstance(h, dict):
                ident = str(h.get("enlace") or h.get("url") or h.get("canal") or h.get("texto")
                            or f"{h.get('foro', '')} {h.get('termino', '')}")[:120]
                fotos[f"{clave}|{ident}"] = str(h.get("texto") or h.get("extracto") or "")[:160]
    return {"clases": clases, "items": fotos}


def _correos(threat: Dict) -> Optional[Dict]:
    dw = threat.get("darkweb") or {}
    br = dw.get("breaches") or {}
    if dw.get("status") not in ("success", "partial") or "results" not in br or _descartada(br):
        return None
    return {r.get("email", ""): list(r.get("breaches") or [])[:6]
            for r in br.get("results") or [] if isinstance(r, dict) and r.get("found")}


def _vulnerabilidades(threat: Dict) -> Optional[Dict]:
    vu = threat.get("vulnerabilities") or {}
    if vu.get("status") not in ("success", "partial") or _descartada(vu):
        return None
    fotos = {}
    fuentes = vu.get("fuentes") or {}
    miradas = {campo: (fuentes.get(f) or {}).get("estado") == estado.OK for campo, f in (("kev", "kev"), ("exploit", "exploitdb"))}
    for t in vu.get("results") or []:
        cves = t.get("cves") or []
        posibles = t.get("cves_posibles") or []
        if not cves and not posibles:
            continue
        fotos[f"{t.get('technology')} {t.get('version')}"] = {
            "cves": [c.get("id") for c in cves],
            "posibles": [c.get("id") for c in posibles],
            "criticos": [c.get("id") for c in cves + posibles if c.get("severity") == "CRITICAL"],
            "total": int(t.get("total_cves_tecnologia") or len(cves)),
            "peor": min((c.get("severity") or "UNKNOWN" for c in cves), default="UNKNOWN",
                        key=lambda s: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(s, 4)),
            "kev": [c.get("id") for c in cves + posibles if c.get("explotada_activamente")],
            "exploit": [c.get("id") for c in cves + posibles if c.get("exploit_available")],
            "miradas": miradas,
            "hosts": list(t.get("hosts") or []),
        }
    return fotos


# Tramos de aviso de un certificado: (días, severidad, plazo).
TRAMOS_CERT = ((7, "alta", "HOY"), (21, "media", "ESTA SEMANA"), (45, "info", "ESTE MES"))
# Autoridades cuyos certificados se renuevan solos (ACME) cuando quedan unos 30
# días: avisar a 45 sería avisar siempre. Si a 21 no se ha renovado, algo falla.
_CA_AUTOMATICAS = ("let's encrypt", "zerossl", "google trust services", "buypass")


def tramo_cert(dias: Optional[int], emisor: str = "") -> Optional[int]:
    """Tramo de aviso (7, 21 o 45) en el que está un certificado vigente, o None."""
    if not isinstance(dias, int) or dias < 0:
        return None
    for tope, _, _ in TRAMOS_CERT:
        if dias <= tope:
            if tope == 45 and any(ca in (emisor or "").lower() for ca in _CA_AUTOMATICAS):
                return None
            return tope
    return None


def certificados(inventario: Dict) -> List[Dict]:
    """Certificados PROPIOS que sirven los activos, uno por certificado y no uno por
    nombre: [{clave, cn, caduca_el, dias, emisor, hosts, ips}].

    Fuera quedan los que no cubren ningún dominio propio (el de una plataforma de
    terceros a la que apunta un CNAME): no los renovamos nosotros.
    """
    propios = [str(d).lower() for d in (inventario.get("dominios_propios") or [inventario.get("dominio", "")]) if d]
    grupos: Dict[str, Dict] = {}
    for a in inventario.get("activos") or []:
        t = (a.get("tls") or {}) if isinstance(a, dict) else {}
        if not t.get("caduca_el") or not isinstance(t.get("dias_restantes"), int):
            continue
        nombres = [str(n).lower().lstrip("*.") for n in [t.get("cn")] + list(t.get("nombres") or []) if n]
        if propios and not any(n == d or n.endswith("." + d) for n in nombres for d in propios):
            continue
        cn = t.get("cn") or (nombres[0] if nombres else "?")
        g = grupos.setdefault(f"{cn}:{t['caduca_el']}", {
            "clave": f"{cn}:{t['caduca_el']}", "cn": cn, "caduca_el": t["caduca_el"], "dias": t["dias_restantes"],
            "emisor": t.get("emisor") or "", "hosts": [], "ips": set()})
        g["dias"] = min(g["dias"], t["dias_restantes"])
        g["hosts"].append(a.get("host", ""))
        g["ips"].update(a.get("ips") or [])
    return [{**g, "hosts": sorted(g["hosts"]), "ips": sorted(g["ips"])} for g in grupos.values()]


def _inventario(discovery: Dict) -> Optional[Dict]:
    inv = discovery.get("inventario") or {}
    if inv.get("status") not in ("success", "partial") or _descartada(inv):
        return None
    activos = [a for a in inv.get("activos") or [] if isinstance(a, dict)]
    return {
        "caidos": sorted(inv.get("servicios_caidos") or []),
        "caducados": {c.get("host"): c.get("problema", "") for c in inv.get("certificados_con_problemas") or []
                      if isinstance(c, dict) and (c.get("dias_restantes") or 0) < 0},
        "por_caducar": {c["clave"]: {**c, "tramo": tramo_cert(c["dias"], c["emisor"])} for c in certificados(inv)
                        if tramo_cert(c["dias"], c["emisor"])},
        # Para no llamar «resuelto» a lo que hoy no se ha mirado.
        "web": {a.get("host"): a.get("estado_web", "") for a in activos},
        "tls_vigente": sorted(a.get("host", "") for a in activos
                              if (a.get("tls") or {}).get("comprobado")
                              and isinstance(a["tls"].get("dias_restantes"), int) and a["tls"]["dias_restantes"] >= 0),
        # Todo nombre que sirve un certificado caducado, salga o no como problema: según el
        # estado del servicio la lista de problemas lo incluye o no, y el certificado es el mismo.
        "tls_caducado": sorted(a.get("host", "") for a in activos
                               if isinstance((a.get("tls") or {}).get("dias_restantes"), int)
                               and a["tls"]["dias_restantes"] < 0),
        "no_resuelven": sorted(a.get("host", "") for a in activos
                               if a.get("resuelve") is False and a.get("estado_dns") != "sin_respuesta"),
    }


def foto(data: Dict) -> Dict[str, Optional[Dict]]:
    """Reduce un informe completo a las secciones comparables."""
    threat = data.get("threat_intel") or {}
    discovery = data.get("discovery") or {}
    return {
        "reputacion": _reputacion(threat),
        "infostealer": _infostealer(threat),
        "incidentes": _incidentes(threat),
        "leaksites": _leaksites(threat),
        "menciones": _menciones(threat),
        "correos": _correos(threat),
        "vulnerabilidades": _vulnerabilidades(threat),
        "inventario": _inventario(discovery),
        "vigilancia": _vigilancia(threat),
    }


# ============================================================
# Comparación sección a sección
# ============================================================
def _recortar(items: List[str], n: int = 8) -> List[str]:
    items = list(items or [])
    return items[:n] + ([f"… y {len(items) - n} más"] if len(items) > n else [])


def _c(severidad: str, categoria: str, titulo: str, detalle: str = "", evidencia: List[str] = None,
       clave: str = "") -> Dict:
    return {"severidad": severidad, "categoria": categoria, "titulo": titulo,
            "detalle": detalle, "evidencia": _recortar(evidencia), "clave": clave}


# Cada comparador recibe la foto de referencia (`ant`), la de hoy (`act`) y TODAS
# las anteriores que hay (`previas`, con `ant` la primera).
def _cmp_reputacion(ant: Dict, act: Dict, previas: List[Dict]) -> List[Dict]:
    out = []
    for ip, r in act.items():
        a = ant.get(ip, {"nota": 0, "reportes": 0})
        if not (r["reportes"] > a["reportes"] or r["nota"] > a["nota"]):
            continue
        conocidas = {huella_suceso(x) for f in previas for x in (f.get(ip) or {}).get("reports") or []}
        todos = sucesos(r.get("reports"))
        nuevos = [g for g in todos if g["huella"] not in conocidas]
        nombres = ", ".join(r.get("hosts") or []) or "sin nombre asociado"
        cifras = (f"{nombres}. Denuncias en AbuseIPDB: {a['reportes']} → {r['reportes']}; "
                  f"nota {a['nota']} % → {r['nota']} %.")
        if todos:
            cifras += (f" Entre las {len(r['reports'])} últimas hay {len(todos)} suceso(s) distinto(s); "
                       f"el más reciente es del {todos[0]['cuando'][:10]}.")
        # Sin el detalle de las denuncias no se puede descartar que sean nuevas.
        # Tampoco si han entrado más de las que la fuente nos enseña.
        sin_detalle = r["reportes"] - a["reportes"] > len(r.get("reports") or [])
        if nuevos or sin_detalle:
            out.append(_c(
                "critica", "Reputación de IPs propias",
                f"La IP propia {ip} ha sido denunciada como origen de ataques",
                f"{cifras} {len(nuevos) or 'Sin detalle de los'} suceso(s) que no constaban. Terceros han visto "
                f"ataques saliendo de esa máquina: indicio de equipo comprometido.",
                [texto_suceso(g) for g in nuevos], clave=f"ip_atacante:{ip}"))
        elif r["reportes"] > a["reportes"]:
            out.append(_c(
                "info", "Reputación de IPs propias",
                f"Suben las denuncias contra {ip}, pero son reenvíos de sucesos ya conocidos",
                f"{cifras} No hay ningún ataque nuevo. La investigación de la máquina sigue pendiente si no se "
                f"ha cerrado.", [texto_suceso(g) for g in todos if g["veces"] > 1], clave=f"ip_atacante_reenvio:{ip}"))
    for ip, a in ant.items():
        r = act.get(ip)
        if r and a["reportes"] > 0 and r["reportes"] == 0:
            out.append(_c("mejora", "Reputación de IPs propias",
                          f"La IP {ip} ya no tiene denuncias vigentes",
                          f"Antes {a['reportes']} denuncia(s), nota {a['nota']} %."))
    return out


def _cmp_infostealer(ant: Dict, act: Dict, previas: List[Dict]) -> List[Dict]:
    out = []
    if act["empleados"] > ant["empleados"]:
        out.append(_c("critica", "Credenciales robadas (infostealer)",
                      f"Equipos de EMPLEADOS infectados: {ant['empleados']} → {act['empleados']}",
                      "Un infostealer en el equipo de un empleado entrega sesiones y contraseñas "
                      "corporativas. Hay que identificar el equipo y rotar todo lo que guardaba.",
                      clave="infostealer_empleados"))
    if act["usuarios"] > ant["usuarios"]:
        nuevas = [f"{u}: {ant['urls'].get(u, 0)} → {n}" for u, n in act["urls"].items()
                  if n > ant["urls"].get(u, 0)]
        out.append(_c("alta", "Credenciales robadas (infostealer)",
                      f"Usuarios/clientes con credenciales robadas: {ant['usuarios']} → {act['usuarios']}",
                      "Son cuentas de clientes capturadas en equipos infectados, no una brecha del "
                      "servicio; aun así esas cuentas pueden usarse.", nuevas,
                      clave="infostealer_usuarios"))
    else:
        # El total no sube, pero puede cambiar POR DÓNDE: una URL de acceso que no
        # estaba (la API de la app, un panel) o una que crece mientras otra baja.
        suben = [f"{u}: {ant['urls'].get(u, 0)} → {n}" for u, n in act["urls"].items()
                 if n > ant["urls"].get(u, 0) and (u in ant["urls"] or (ant.get("completa") and act.get("completa")))]
        if suben:
            out.append(_c("media", "Credenciales robadas (infostealer)",
                          f"Cambian las URL de acceso con credenciales robadas ({len(suben)})",
                          "El número total de cuentas no sube, pero sí estas direcciones de inicio de sesión.",
                          suben, clave="infostealer_urls"))
    return out


def _cmp_vigilancia(ant: Dict, act: Dict, previas: List[Dict]) -> List[Dict]:
    out = []
    vistas = {k for f in previas for k in f["coincidencias"]}
    nuevas = [h for k, h in act["coincidencias"].items() if k not in vistas and h["verificado"]]
    por_termino: Dict[str, List[Dict]] = {}
    for h in nuevas:
        por_termino.setdefault(h["termino"], []).append(h)
    for termino, hs in por_termino.items():
        con_clave = any(h["clave"] for h in hs)
        de_actor = all(h.get("tipo") in ("ip", "ja3") for h in hs)     # contexto del actor, no fuga nuestra
        detalle = ("Coincidencia nueva de un elemento de la lista de vigilancia"
                   + (" que incluye contraseñas." if con_clave else "."))
        if de_actor and not con_clave:
            detalle = ("Contexto sobre el atacante, no una fuga nuestra."
                       + (" Una huella JA3 la comparten todos los programas hechos con la misma biblioteca: "
                          "por sí sola no identifica a nadie." if any(h["tipo"] == "ja3" for h in hs) else ""))
        # Lo fechado antes de la pasada anterior ya existía: sale ahora porque se busca más,
        # no porque haya actividad nueva. Sin fecha no se puede saber y no se descarta.
        antiguas = [h for h in hs if ant.get("fecha") and h["fecha"] and h["fecha"][:10] < ant["fecha"]]
        titulo = f"«{termino}» aparece en {len(hs)} sitio(s) nuevo(s)"
        if antiguas:
            detalle += (f" {len(antiguas)} de {len(hs)} ya existía(n) antes del {ant['fecha']}: no constaba(n), "
                        "pero no es actividad nueva.")
            if de_actor and len(antiguas) == len(hs):
                titulo = f"«{termino}»: {len(hs)} referencia(s) antigua(s) que no constaba(n)"
        out.append(_c("critica" if con_clave else ("info" if de_actor else "alta"), "Lista de vigilancia",
                      titulo, detalle,
                      [f"{h['fuente']} · {h['fecha'] or 'sin fecha'} · grado {h['grado']}"
                       + (f" · {h['donde']}" if h.get("donde") and h["donde"] != h["fuente"] else "") for h in hs],
                      clave=f"vigilancia:{termino.lower()}"))
    for ip, r in act["ips"].items():
        a = ant["ips"].get(ip)
        if a and (r["denuncias"] > a["denuncias"] or r["campanas"] > a["campanas"]):
            out.append(_c("info", "Lista de vigilancia", f"La IP vigilada {ip} acumula más actividad",
                          f"Denuncias {a['denuncias']} → {r['denuncias']}; campañas que la citan "
                          f"{a['campanas']} → {r['campanas']}.", clave=f"vigilancia_ip:{ip}"))
    return out


def _cmp_incidentes(ant: Dict, act: Dict, previas: List[Dict]) -> List[Dict]:
    out = []
    for ident, i in act.items():
        if any(ident in f for f in previas):
            continue
        sev = "critica" if i["riesgo"] == "CRITICAL" else ("alta" if i["riesgo"] == "HIGH" else "media")
        quien = f" — {', '.join(i['activos'])}" if i["activos"] else ""
        out.append(_c(sev, "Incidentes (SOCRadar)",
                      f"Alarma nueva {ident} ({i['riesgo'] or 's/n'}){quien}",
                      f"{i['fecha']} · {i['texto']}", clave=f"incidente:{ident}"))
    cerrados = [i for i in ant if i not in act]
    if cerrados:
        out.append(_c("mejora", "Incidentes (SOCRadar)",
                      f"{len(cerrados)} alarma(s) ya no aparece(n) como abierta(s)",
                      ", ".join(_recortar(cerrados, 10))))
    return out


def _cmp_leaksites(ant: Dict, act: Dict, previas: List[Dict]) -> List[Dict]:
    return [_c("critica", "Ransomware", f"Mención nueva en el leak site de «{g}»",
               "La organización aparece nombrada en el sitio de filtraciones de un grupo de "
               "ransomware. Verificar a mano antes de escalar.", [ctx], clave=f"leaksite:{g}")
            for g, ctx in act.items() if not any(g in f for f in previas)]


def _cmp_menciones(ant: Dict, act: Dict, previas: List[Dict]) -> List[Dict]:
    # Una clase de fuente que nunca se había mirado no tiene con qué compararse.
    clases = {c for f in previas for c in f["clases"]}
    nuevas = [(k, v) for k, v in act["items"].items()
              if k.split("|", 1)[0] in clases and not any(k in f["items"] for f in previas)]
    if not nuevas:
        return []
    return [_c("media", "Dark web y Telegram", f"{len(nuevas)} mención(es) nueva(s)",
               "Resultados que nombran el dominio y no estaban en los escaneos anteriores.",
               [f"{k.split('|', 1)[0]}: {v or k.split('|', 1)[1]}" for k, v in nuevas],
               clave="menciones_dark")]


def _cmp_correos(ant: Dict, act: Dict, previas: List[Dict]) -> List[Dict]:
    nuevos = {e: b for e, b in act.items() if not any(e in f for f in previas)}
    if not nuevos:
        return []
    return [_c("alta", "Correos en brechas", f"{len(nuevos)} correo(s) corporativo(s) nuevo(s) en brechas",
               "Aparecen en filtraciones de terceros. Cambiar la contraseña allí donde se reutilice.",
               [f"{e}: {', '.join(b)}" for e, b in nuevos.items()], clave="correos_brecha")]


def _explotacion_nueva(tech: str, v: Dict, previas: List[Dict], nuevos: List[str], donde: str) -> List[Dict]:
    """Los CVE que ya se conocían en esta versión y que ahora se explotan o tienen exploit público."""
    casos: Dict[tuple, List[str]] = {}
    for campo in ("kev", "exploit"):
        for cve in v[campo]:
            con = [f for f in previas if cve in f["cves"] + f["posibles"]]
            if cve in nuevos or not con or any(cve in f[campo] for f in con):
                continue
            consta = any(f["miradas"][campo] for f in con)
            # Si ya se avisa de que se explota, el exploit no añade nada; y si no consta, no es noticia.
            if campo == "exploit" and (cve in v["kev"] or not consta):
                continue
            casos.setdefault((campo, cve in v["criticos"], cve not in v["cves"], consta), []).append(cve)
    out = []
    for (campo, critico, posible, consta), cves in casos.items():
        que = "se está(n) explotando" if campo == "kev" else "ya tiene(n) un exploit público"
        titulo = (f"{tech}: {len(cves)} CVE(s) ya conocido(s) {'ahora ' if consta and campo == 'kev' else ''}{que}"
                  + (", si la versión instalada es la afectada" if posible else "")
                  + ("" if consta else "; no consta si ya se explotaba(n) antes"))
        grave = campo == "kev" and critico and not posible
        leve = campo == "exploit" and posible           # el mismo plazo que su ficha
        out.append({**_c("critica" if grave else "media" if leve else "alta", "Software vulnerable", titulo, donde,
                         [f"{c}: {'explotación activa (catálogo CISA KEV)' if campo == 'kev' else 'exploit público'}" for c in cves],
                         clave=f"software:{tech}"), "plazo": "HOY" if grave else "ESTE MES" if leve else "ESTA SEMANA"})
    return out


def _cmp_vulnerabilidades(ant: Dict, act: Dict, previas: List[Dict]) -> List[Dict]:
    out = []
    for tech, v in act.items():
        # Contra todos los escaneos anteriores: si la detección de versiones falló
        # en el último, la versión de siempre no es una novedad.
        vistos = {c for f in previas for c in (f.get(tech) or {}).get("cves") or []}
        nuevos = [c for c in v["cves"] if c not in vistos]
        hosts = v["hosts"]
        donde = (f"{len(hosts)} host(s): {', '.join(hosts[:6])}" + ("…" if len(hosts) > 6 else "")) if hosts else ""
        out += _explotacion_nueva(tech, v, [f[tech] for f in previas if tech in f], nuevos, donde)
        if not nuevos:
            continue
        kev, exploit = ([c for c in v[k] if c in v["cves"]] for k in ("kev", "exploit"))
        sev = ("critica" if v["peor"] == "CRITICAL"
               else "alta" if kev or v["peor"] == "HIGH" or exploit else "media")
        extra = []
        if kev:
            extra.append(f"explotación activa conocida: {', '.join(kev)}")
        if exploit:
            extra.append(f"exploit público: {', '.join(exploit)}")
        out.append(_c(sev, "Software vulnerable",
                      f"{tech}: {len(nuevos)} CVE(s) no visto(s) antes" if vistos
                      else f"{tech} detectado con {v['total']} CVE(s) conocido(s)",
                      " · ".join(x for x in [donde] + extra if x), nuevos,
                      clave=f"software:{tech}"))
    return out


def _como_estaba(h: str, previas: List[Dict], mal, mirado) -> str:
    """Cómo estaba un nombre la última vez que se miró: «mal», «bien», «nuevo» si no salía en
    ningún escaneo anterior o «no consta»."""
    for f in previas:
        if mal(f, h):
            return "mal"
        if mirado(f, h):
            return "bien"
    return "nuevo" if previas[0]["web"] and not any(h in f["web"] for f in previas) else "no consta"


_WEB_BIEN = ("ok", "redirige", "migrado", "redirige_fuera", "restringido", "sin_contenido", "solo_http")


def _cmp_inventario(ant: Dict, act: Dict, previas: List[Dict]) -> List[Dict]:
    out = []
    # Solo se dice «antes no fallaba» de lo que antes se miró.
    antes = {h: _como_estaba(h, previas, lambda f, h: h in f["caidos"], lambda f, h: f["web"].get(h) in _WEB_BIEN) for h in act["caidos"]}
    for como, texto in (("bien", "servicio(s) que antes no fallaba(n) ahora devuelve(n) error"),
                        ("nuevo", "nombre(s) visto(s) por primera vez devuelve(n) error"),
                        ("no consta", "servicio(s) devuelve(n) error y no consta cómo estaba(n) antes")):
        caidos = [h for h in act["caidos"] if antes[h] == como]
        if caidos:
            out.append(_c("alta", "Disponibilidad", f"{len(caidos)} {texto}", "", caidos, clave="servicios_caidos"))
    antes = {h: _como_estaba(h, previas, lambda f, h: h in f["caducados"] or h in f["tls_caducado"], lambda f, h: h in f["tls_vigente"])
             for h in act["caducados"]}
    for como, texto in (("bien", "nombre(s) con el certificado caducado que antes no lo estaba(n)"),
                        ("nuevo", "nombre(s) visto(s) por primera vez con el certificado caducado"),
                        ("no consta", "nombre(s) con el certificado caducado; no consta cómo estaba(n) antes")):
        caducados = [f"{h}: {p}" for h, p in act["caducados"].items() if antes[h] == como]
        if caducados:
            out.append(_c("alta", "Certificados", f"{len(caducados)} {texto}", "", caducados, clave="cert_caducado"))
            if como == "bien":          # recién caducado corre la misma prisa que la víspera, como en su ficha
                out[-1]["plazo"] = "HOY"
    for clave, c in sorted(act["por_caducar"].items(), key=lambda kv: kv[1]["dias"]):
        antes = (ant["por_caducar"].get(clave) or {}).get("tramo")
        if antes is not None and antes <= c["tramo"]:
            continue            # ya se avisó en este tramo
        sev, plazo = next((s, p) for tope, s, p in TRAMOS_CERT if tope == c["tramo"])
        out.append({**_c(sev, "Certificados", f"El certificado «{c['cn']}» caduca en {c['dias']} día(s) ({c['caduca_el']})",
                         f"Lo sirven {len(c['hosts'])} nombre(s) en {len(c['ips'])} IP(s).", c["hosts"],
                         clave=f"cert:{clave}"), "plazo": plazo})
    # Resuelto = hoy se ha visto un certificado vigente en ese nombre (o el nombre se
    # ha dado de baja). Si hoy no se pudo mirar, no se dice nada.
    renovados = [h for h in ant["caducados"] if h not in act["caducados"] and h not in act["tls_caducado"]
                 and (h in act["tls_vigente"] or h in act["no_resuelven"] or not act["web"])]
    if renovados:
        out.append(_c("mejora", "Certificados", f"{len(renovados)} certificado(s) caducado(s) ya resuelto(s)",
                      "", renovados))
    recuperados = [h for h in ant["caidos"] if h not in act["caidos"]
                   and act["web"].get(h) in ("ok", "redirige", "restringido", "solo_http", "migrado", "redirige_fuera")]
    if recuperados:
        out.append(_c("mejora", "Disponibilidad", f"{len(recuperados)} servicio(s) vuelve(n) a responder",
                      "", recuperados))
    return out


# Riesgo del puerto -> (gravedad, plazo), con los mismos plazos que la ficha de puertos.
_RIESGO_PUERTO = {"critico": ("critica", "HOY"), "alto": ("alta", "ESTA SEMANA"), "medio": ("media", "ESTE MES")}


def puertos_abiertos_nuevos(inventario: Dict) -> List[Dict]:
    """Cambios por los puertos que intel_store ha marcado como nuevos, para los avisos.

    En el informe ya salen con los cambios del inventario, así que `comparar` no los
    incluye: aquí solo se les da la forma de un cambio. Uno por IP y puerto, no uno por
    nombre. Cuentan también los de un activo nuevo, salvo que esa misma puerta ya
    estuviera abierta bajo otro nombre. El riesgo es el de su entorno, como en la ficha.
    """
    from .recomendaciones import _nivel_en_su_entorno
    activos = [a for a in (inventario or {}).get("activos") or [] if isinstance(a, dict)]

    def _puertas(a: Dict):
        for p in a.get("puertos_abiertos") or []:
            yield p, (p.get("ip") or (a.get("ips") or ["?"])[0], int(p["puerto"]))

    conocidas = {k for a in activos if not a.get("es_nuevo") for p, k in _puertas(a) if not p.get("es_nuevo")}
    grupos: Dict = {}
    for a in activos:
        ajeno = bool(a.get("es_tercero") or a.get("tras_cdn"))
        for p, k in _puertas(a):
            riesgo = _nivel_en_su_entorno(a, k[1], str(p.get("riesgo_base") or ""))
            if riesgo not in _RIESGO_PUERTO or (ajeno and riesgo != "critico"):
                continue
            if p.get("es_nuevo") or (a.get("es_nuevo") and k not in conocidas):
                g = grupos.setdefault(k, {"riesgo": riesgo, "servicio": p.get("servicio") or "desconocido", "hosts": [],
                                          "ajeno": True, "cerrado_el": "", "antes": False})
                g["antes"] = g["antes"] or bool(p.get("es_nuevo"))
                g["cerrado_el"] = max(g["cerrado_el"], str(p.get("cerrado_el") or ""))
                g["riesgo"] = min(g["riesgo"], riesgo, key=list(_RIESGO_PUERTO).index)
                g["ajeno"] = g["ajeno"] and ajeno
                g["hosts"].append(str(a.get("host") or ""))
    out = []
    for (ip, puerto), g in sorted(grupos.items()):
        sev, plazo = _RIESGO_PUERTO[g["riesgo"]]
        if g["ajeno"]:
            plazo = "ESTE MES"          # no se puede cerrar desde aquí: se pregunta al proveedor
        out.append({**_c(sev, "Puertos expuestos", f"Puerto {puerto} ({g['servicio']}) abierto a Internet en {ip}, "
                         + ("que antes no lo estaba" if g["antes"] else "en un nombre visto por primera vez"),
                         "", sorted(set(g["hosts"])), clave=f"puerto:{ip}:{puerto}"), "plazo": plazo,
                    **({"cerrado_el": g["cerrado_el"]} if g["cerrado_el"] else {})})
    return sorted(out, key=lambda c: SEVERIDADES.index(c["severidad"]))


_COMPARADORES = {
    "reputacion": _cmp_reputacion, "infostealer": _cmp_infostealer, "incidentes": _cmp_incidentes,
    "leaksites": _cmp_leaksites, "menciones": _cmp_menciones, "correos": _cmp_correos,
    "vulnerabilidades": _cmp_vulnerabilidades, "inventario": _cmp_inventario,
    "vigilancia": _cmp_vigilancia,
}

NOMBRES = {
    "reputacion": "Reputación de IPs", "infostealer": "Infostealers", "incidentes": "Incidentes",
    "leaksites": "Leak sites", "menciones": "Menciones dark web", "correos": "Correos en brechas",
    "vulnerabilidades": "Software vulnerable", "inventario": "Certificados y servicios",
    "vigilancia": "Lista de vigilancia",
}


def _parcial(data: Dict, seccion: str) -> bool:
    """¿La fuente de esta sección dice que solo se consultó en parte? Entonces lo
    hallado vale, pero lo que falta no se puede dar por desaparecido."""
    threat = data.get("threat_intel") or {}
    dw = threat.get("darkweb") or {}
    ds = dw.get("dark_sources") or {}
    res = {
        "reputacion": [threat.get("abuseipdb")], "infostealer": [ds.get("infostealer")],
        "incidentes": [(threat.get("socradar") or {}).get("incidents")], "leaksites": [ds], "menciones": [ds],
        "correos": [dw.get("breaches")], "vulnerabilidades": [threat.get("vulnerabilities"), threat.get("fingerprinting")],
        "inventario": [(data.get("discovery") or {}).get("inventario")], "vigilancia": [threat.get("vigilancia")],
    }.get(seccion) or []
    for r in res:
        c = (r or {}).get("consulta") if isinstance(r, dict) else None
        if isinstance(c, dict) and c.get("estado") not in (None, estado.OK):
            return True
    return False


def comparar(actual: Dict, anteriores: List[Dict]) -> Dict:
    """Compara el escaneo actual con una lista de informes anteriores (del más
    reciente al más antiguo, ya filtrados a otros días).

    Devuelve {"cambios": [...ordenados por gravedad...], "bases": {sección: fecha},
    "sin_referencia": [secciones], "no_ejecutadas": [secciones], "parciales": [secciones]}.

    Si las tecnologías han caído a cero, `actual` pasa a decir que no se comprobaron.
    """
    caida = revisar_caida(actual.get("threat_intel") or {}, anteriores)
    foto_actual = foto(actual)
    fotos_ant = [(str(d.get("timestamp", ""))[:10], foto(d)) for d in anteriores]
    cambios, bases, sin_ref, no_ejec, parciales = [], {}, [], [], []
    for seccion, comparador in _COMPARADORES.items():
        act = foto_actual[seccion]
        if act is None:
            no_ejec.append(NOMBRES[seccion])
            continue
        parcial = _parcial(actual, seccion)
        if parcial:
            parciales.append(NOMBRES[seccion])
        previas = [(fecha, f[seccion]) for fecha, f in fotos_ant if f[seccion] is not None]
        if not previas:
            sin_ref.append(NOMBRES[seccion])
            continue
        base = previas[0]
        bases[NOMBRES[seccion]] = base[0]
        for c in comparador(base[1], act, [f for _, f in previas]):
            if parcial and c["severidad"] == "mejora":
                continue
            c["base"] = base[0]
            cambios.append(c)
    if caida:
        cambios.append({**_c("media", "Detección de tecnologías",
                             f"Hoy no se detecta ninguna tecnología y el {caida['fecha']} había {caida['antes']}",
                             "Las webs contestan: lo más probable es que un WAF bloquee la máquina del escaneo. "
                             "Este cero no se da por comprobado, ni tampoco el de sus CVE.",
                             clave="tecnologias_a_cero"), "base": caida["fecha"]})
    cambios.sort(key=lambda c: SEVERIDADES.index(c["severidad"]))
    return {"cambios": cambios, "bases": bases, "sin_referencia": sin_ref, "no_ejecutadas": no_ejec,
            "parciales": parciales}
