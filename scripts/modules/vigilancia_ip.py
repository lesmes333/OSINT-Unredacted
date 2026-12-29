"""Qué se sabe de una IP o de una huella JA3 de la lista de vigilancia."""
import os
import re
import time
from typing import Dict, List, Optional
import requests

from . import estado
from .utils import motivo_de_red, ocultar_secretos
from .vigilancia_cache import Cache
from .utils import get_logger

log = get_logger()


UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"


HUDSON = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"


def _hudson(ruta: str, params: Dict, cache: "Cache") -> Optional[List[Dict]]:
    """Consulta gratuita de infostealers. Devuelve los equipos (sin contraseñas,
    sin usuarios y sin nombre de equipo) o None si el servicio no contestó."""
    clave = "|".join(f"{k}={v}" for k, v in sorted(params.items()))
    ya = cache.leer("hudson:" + ruta, clave) if cache is not None else None
    if ya is not None:
        return ya
    from .personas import turno_hudson
    try:
        with turno_hudson():        # un solo turno para todo el proceso: correos, dominios y vigilancia
            r = requests.get(f"{HUDSON}/{ruta}", params=params, headers={"User-Agent": UA}, timeout=20)
    except Exception as e:  # noqa: BLE001
        log.debug("Hudson Rock: %s", ocultar_secretos(e)[:80])
        return None
    # «No infectado» se contesta con 200 y la lista vacía. Un 404 es que esa dirección de la
    # API ya no existe, y una página de aviso con código 200 tampoco dice nada.
    try:
        d = r.json() if r.status_code == 200 else None
    except ValueError:
        return None
    if not isinstance(d, dict) or not isinstance(d.get("stealers"), list):
        return None
    equipos = [{"fecha": str(e.get("date_compromised") or "")[:10],
                "sistema": str(e.get("operating_system") or "")[:60],
                "malware": str(e.get("stealer_family") or "")[:40],
                "servicios_corporativos": e.get("total_corporate_services"),
                "servicios_personales": e.get("total_user_services")}
               for e in d["stealers"] if isinstance(e, dict)]
    if cache is not None:
        cache.guardar("hudson:" + ruta, clave, equipos)
    return equipos


# ============================================================
# IP de actores y huellas
# ============================================================
def enriquecer_ip(ip: str, cache: Cache = None) -> Dict:
    """Todo lo que las fuentes ya contratadas saben de una IP ajena: denuncias,
    operador, si es proxy/VPN/Tor, puertos vistos y campañas que la citan."""
    if cache is not None:
        ya = cache.leer("ip", ip)
        if ya is not None and not ya.get("sin_datos"):      # con una fuente a medias se vuelve a intentar
            return ya
    out: Dict = {"ip": ip, "fuentes": [], "sin_datos": []}

    def _get(nombre, url, **kw):
        try:
            r = requests.get(url, timeout=15, **kw)
            if r.status_code == 200:
                d = r.json()
                out["fuentes"].append(nombre)
                return d
            out["sin_datos"].append(f"{nombre}: HTTP {r.status_code}")
        except Exception as e:  # noqa: BLE001
            out["sin_datos"].append(f"{nombre}: {motivo_de_red(e, 50)}")
        return None

    k = os.getenv("ABUSEIPDB_API_KEY", "")
    if k:
        d = (_get("AbuseIPDB", "https://api.abuseipdb.com/api/v2/check", headers={"Key": k, "Accept": "application/json"},
                  params={"ipAddress": ip, "maxAgeInDays": "180", "verbose": ""}) or {}).get("data") or {}
        if d:
            out["abuseipdb"] = {
                "nota": d.get("abuseConfidenceScore", 0), "denuncias": d.get("totalReports", 0) or 0,
                "denunciantes": d.get("numDistinctUsers", 0), "ultima": str(d.get("lastReportedAt") or "")[:19],
                "pais": d.get("countryCode", ""), "operador": d.get("isp", ""), "uso": d.get("usageType", ""),
                "tor": bool(d.get("isTor")), "dominio": d.get("domain", ""),
                "reportes": [{"fecha": str(r.get("reportedAt") or "")[:19], "categorias": r.get("categories") or [],
                              "comentario": re.sub(r"\s+", " ", r.get("comment") or "")[:220]}
                             for r in (d.get("reports") or [])[:8]]}
    k = os.getenv("IPINFO_API_KEY", "")
    if k:
        d = _get("IPinfo", f"https://ipinfo.io/{ip}", params={"token": k}) or {}
        if d:
            priv = d.get("privacy") or {}
            out["ipinfo"] = {"ciudad": d.get("city", ""), "region": d.get("region", ""), "pais": d.get("country", ""),
                             "org": d.get("org", ""), "nombre": d.get("hostname", ""),
                             "privacidad": {x: priv.get(x) for x in ("vpn", "proxy", "tor", "relay", "hosting")
                                            if x in priv}}
    k = os.getenv("IPDATA_API_KEY", "")
    if k:
        d = _get("IPdata", f"https://api.ipdata.co/{ip}", params={"api-key": k}) or {}
        if d:
            th, asn = d.get("threat") or {}, d.get("asn") or {}
            out["ipdata"] = {"pais": d.get("country_name", ""), "ciudad": d.get("city", ""),
                             "asn": asn.get("asn", ""), "operador": asn.get("name", ""), "tipo_red": asn.get("type", ""),
                             "movil": (d.get("carrier") or {}).get("name", ""),
                             "amenaza": {x: th.get(x) for x in ("is_tor", "is_vpn", "is_proxy", "is_datacenter",
                                                                "is_anonymous", "is_known_attacker", "is_known_abuser",
                                                                "is_threat", "is_bogon", "is_icloud_relay") if x in th},
                             "listas": [b.get("name", "") for b in th.get("blocklists") or [] if isinstance(b, dict)][:8]}
    d = _get("Shodan InternetDB", f"https://internetdb.shodan.io/{ip}")
    if d:
        out["internetdb"] = {"puertos": sorted(d.get("ports") or []), "nombres": sorted(d.get("hostnames") or [])[:10],
                             "etiquetas": d.get("tags") or [], "vulns": sorted(d.get("vulns") or [])[:10],
                             "cpes": (d.get("cpes") or [])[:10]}
    elif any(s.startswith("Shodan InternetDB: HTTP 404") for s in out["sin_datos"]):
        out["sin_datos"] = [s for s in out["sin_datos"] if not s.startswith("Shodan InternetDB")]
        out["fuentes"].append("Shodan InternetDB")
        out["internetdb"] = {"puertos": [], "nombres": [], "etiquetas": [], "vulns": [], "cpes": [],
                             "nota": "Shodan no tiene nada de esta IP"}
    k = os.getenv("ALIENVAULT_API_KEY", "")
    if k:
        d = _get("AlienVault OTX", f"https://otx.alienvault.com/api/v1/indicators/{'IPv6' if ':' in ip else 'IPv4'}/{ip}/general",
                 headers={"X-OTX-API-KEY": k}) or {}
        if d:
            pulsos = (d.get("pulse_info") or {}).get("pulses") or []
            out["otx"] = {"pulsos": len(pulsos), "reputacion": d.get("reputation"),
                          "campanas": [{"nombre": str(p.get("name") or "")[:120], "creado": str(p.get("created") or "")[:10],
                                        "etiquetas": (p.get("tags") or [])[:6],
                                        "familias": [m.get("display_name", "") for m in p.get("malware_families") or []
                                                     if isinstance(m, dict)][:4],
                                        "adversario": p.get("adversary", "")}
                                       for p in pulsos[:8]]}
    equipos = _hudson("search-by-ip", {"ip": ip}, cache)
    if equipos is not None:
        out["fuentes"].append("Hudson Rock")
        out["infostealer"] = {"equipos": len(equipos), "fechas": sorted({e["fecha"] for e in equipos if e["fecha"]})}
    else:
        out["sin_datos"].append("Hudson Rock: no contestó")
    # Una fuente que hoy no contesta no es «cero denuncias»: se conserva lo último que
    # dijo, con su fecha. Si no, mañana parecería que la IP acaba de empezar a atacar.
    if cache is not None and out["sin_datos"]:
        cuando, previa = cache.ultimo("ip", ip)
        for bloque in ("abuseipdb", "ipinfo", "ipdata", "internetdb", "otx", "infostealer"):
            if bloque not in out and isinstance(previa, dict) and previa.get(bloque):
                out[bloque] = previa[bloque]
                out.setdefault("conservado", {})[bloque] = ((previa.get("conservado") or {}).get(bloque)
                                                           or time.strftime("%Y-%m-%d", time.localtime(cuando)))
    out["resumen"] = resumen_ip(out)
    if cache is not None and out["fuentes"]:
        cache.guardar("ip", ip, out)
    return out


def resumen_ip(e: Dict) -> Dict:
    """Lo que se lee de un vistazo: dónde, de quién, de qué tipo y qué se le atribuye."""
    ab, ii, idt, idb, otx = (e.get(k) or {} for k in ("abuseipdb", "ipinfo", "ipdata", "internetdb", "otx"))
    am, pr = idt.get("amenaza") or {}, ii.get("privacidad") or {}
    marcas = []
    if am.get("is_tor") or pr.get("tor") or ab.get("tor"):
        marcas.append("Tor")
    if am.get("is_vpn") or pr.get("vpn"):
        marcas.append("VPN")
    if am.get("is_proxy") or pr.get("proxy"):
        marcas.append("proxy")
    if am.get("is_datacenter") or pr.get("hosting") or "data center" in str(ab.get("uso", "")).lower():
        marcas.append("centro de datos")
    uso = str(ab.get("uso") or "")
    tipo_red = str(idt.get("tipo_red") or "")
    # El campo «móvil» de IPdata es el NOMBRE del operador móvil del grupo, no una
    # prueba de que la IP sea de la red móvil: solo se afirma si la fuente de uso lo dice.
    if "mobile" in uso.lower():
        marcas.append("red móvil")
    elif "fixed line" in uso.lower() or tipo_red == "isp":
        marcas.append("línea de operador (fija" + (" o móvil: el operador da ambos servicios)" if idt.get("movil") else ")"))
    if am.get("is_known_attacker") or am.get("is_known_abuser"):
        marcas.append("en listas de atacantes")
    return {
        "pais": ab.get("pais") or ii.get("pais") or idt.get("pais") or "",
        "ciudad": ii.get("ciudad") or idt.get("ciudad") or "",
        "operador": min((o for o in (ab.get("operador"), idt.get("operador")) if o), key=len, default="") or ii.get("org") or "",
        "rdns": ii.get("nombre") or "",
        "asn": idt.get("asn") or (str(ii.get("org") or "").split(" ")[0] if str(ii.get("org") or "").startswith("AS") else ""),
        "tipo": ", ".join(dict.fromkeys(marcas)) or "sin clasificar",
        "denuncias": ab.get("denuncias", 0), "nota": ab.get("nota", 0), "ultima_denuncia": ab.get("ultima", ""),
        "puertos": idb.get("puertos") or [], "nombres": idb.get("nombres") or [],
        "campanas": [c["nombre"] for c in otx.get("campanas") or []],
        "listas": idt.get("listas") or [],
        "denuncias_comprobadas": bool(ab),      # False = «0 denuncias» significa que no se pudo preguntar
        # Equipos infectados que salieron a Internet por esta IP (en una IP de
        # proxy residencial son VÍCTIMAS usadas como salida, no el atacante).
        "equipos_infectados": (e.get("infostealer") or {}).get("equipos", 0),
        "infecciones": (e.get("infostealer") or {}).get("fechas") or [],
    }


def enriquecer_ips(ips: List[str], cache: Cache = None, tope: int = 40) -> Dict:
    fichas, todas = {}, list(dict.fromkeys(ips))
    for ip in todas[:tope]:
        fichas[ip] = enriquecer_ip(ip, cache)
        time.sleep(0.3)
    completas = sum(1 for f in fichas.values() if not f.get("sin_datos"))
    fallan = sorted({s.split(":", 1)[0] for f in fichas.values() for s in f.get("sin_datos") or []})
    return {"fichas": fichas, "sin_consultar": todas[tope:], "redes_comunes": redes_comunes(fichas),
            "consulta": estado.por_cobertura(completas, len(todas), "no contestaron para alguna IP: " + ", ".join(fallan)
                                             if fallan else f"tope de {tope} IP")
            if completas or not fichas else estado.consulta(estado.PARCIAL, "no contestaron: " + ", ".join(fallan), 0, len(todas))}


def redes_comunes(fichas: Dict[str, Dict]) -> List[Dict]:
    """IP que comparten operador o red /16: sugiere un mismo actor o un mismo proveedor de proxies."""
    grupos: Dict[str, List[str]] = {}
    for ip, f in fichas.items():
        r = f.get("resumen") or {}
        clave = r.get("asn") or r.get("operador")
        if clave:
            grupos.setdefault(f"{clave} · {r.get('operador', '')} ({r.get('pais', '')})".strip(), []).append(ip)
    return [{"red": k, "ips": v} for k, v in sorted(grupos.items(), key=lambda x: -len(x[1])) if len(v) > 1]


SSLBL_JA3 = "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv"


def comprobar_ja3(huellas: List[str], cache: Cache = None) -> Dict:
    """Busca cada JA3 en la lista pública de huellas de malware de abuse.ch.
    Que no esté NO dice que sea benigna: solo que no es de una familia catalogada."""
    out = {"fuente": "abuse.ch SSLBL", "estado": "ok", "coincidencias": {}, "comprobadas": list(huellas),
           "consulta": estado.consulta(estado.OK)}
    if not huellas:
        return out

    def _sin_lista(motivo: str) -> Dict:
        out["estado"] = f"no disponible ({motivo})"
        out["consulta"] = estado.consulta(estado.NO_COMPROBADO, motivo)
        return out
    tabla = cache.leer("sslbl", "ja3") if cache is not None else None
    if tabla is None:
        try:
            r = requests.get(SSLBL_JA3, headers={"User-Agent": UA}, timeout=25)
            if r.status_code != 200:
                return _sin_lista(f"HTTP {r.status_code}")
            tabla = {}
            for linea in r.text.splitlines():
                if linea.startswith("#") or "," not in linea:
                    continue
                p = linea.split(",")
                if len(p) >= 4:
                    tabla[p[0].strip().lower()] = {"primera": p[1].strip(), "ultima": p[2].strip(), "familia": p[3].strip()}
            if not tabla:               # 200 con otra cosa dentro (página de aviso): no es una lista vacía
                return _sin_lista("la descarga no trae ninguna huella")
            if cache is not None:
                cache.guardar("sslbl", "ja3", tabla)
        except Exception as e:  # noqa: BLE001
            return _sin_lista(motivo_de_red(e, 50))
    out["tamano_lista"] = len(tabla)
    for h in huellas:
        if h.lower() in tabla:
            out["coincidencias"][h] = tabla[h.lower()]
    return out


# Programas corrientes que se nombran junto a una huella en las listas públicas.
_RE_CLIENTE_COMUN = re.compile(
    r"(?i)\b(python[ \-]?requests|python[ \-]?urllib\d?|urllib3?|aiohttp|httpx|curl|wget|okhttp|go-http-client|golang|"
    r"node(?:\.?js)?|axios|postman|chrome|chromium|firefox|safari|edge|java|libcurl)\b")


def herramientas_ja3(huella_: str, hits: List[Dict]) -> List[str]:
    """Programas de uso común a los que otros atribuyen esa huella, según el código
    público hallado. Una huella de «curl» o de «python requests» la comparten miles de
    clientes legítimos: sirve para filtrar, no para decir que es el mismo atacante."""
    cuenta: Dict[str, int] = {}
    for h in hits:
        if h.get("termino", "").lower() != huella_.lower():
            continue
        texto = h.get("extracto", "")
        pos = texto.lower().find(huella_.lower())
        cerca = texto[max(0, pos - 100): pos + len(huella_) + 100] if pos >= 0 else ""
        for m in {re.sub(r"[ \-]", " ", x.lower()) for x in _RE_CLIENTE_COMUN.findall(cerca)}:
            cuenta[m] = cuenta.get(m, 0) + 1
    return [n for n, _k in sorted(cuenta.items(), key=lambda kv: (-kv[1], kv[0]))]


def texto_ja3(ja3: Dict, huella_: str) -> str:
    """Qué se sabe de una huella, en una frase (la misma en todos los informes)."""
    c = (ja3.get("coincidencias") or {}).get(huella_)
    if c:
        frase = f"catalogada como {c['familia']} (vista {c['primera']} → {c['ultima']})"
    elif str(ja3.get("estado", "ok")) != "ok":
        frase = f"no se ha podido cotejar con la lista de huellas de malware de abuse.ch: {ja3['estado']}"
    else:
        frase = (f"no está entre las {ja3.get('tamano_lista', '?')} huellas de malware de abuse.ch SSLBL; "
                 "eso no la hace benigna, solo dice que no es de una familia catalogada")
    comunes = (ja3.get("herramientas_comunes") or {}).get(huella_) or []
    if comunes:
        frase += (f". Otros la atribuyen a programas corrientes ({', '.join(comunes[:4])}): la comparten muchos clientes "
                  "legítimos y por sí sola no identifica a nadie")
    return frase
