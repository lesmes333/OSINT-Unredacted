#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Inteligencia Shodan «premium-aware».

A diferencia de la consulta básica de threat_intel (una sola IP, 4 campos), este
módulo aprovecha lo que desbloquea una clave de pago de Shodan:

  · /api-info           → plan, créditos restantes y reseteo  (GRATIS, no gasta)
  · /shodan/host/count  → nº de resultados de una búsqueda     (GRATIS, no gasta)
  · /shodan/host/search → DESCUBRE todos los activos expuestos de un dominio por
                          `hostname:` y `ssl.cert.subject.cn:`  (requiere plan de
                          pago; el plan `oss` responde «Requires membership»)
  · /shodan/host/{ip}   → banner COMPLETO de cada host: producto/versión por
                          puerto, SSL, HTTP, org/ISP/ASN, SO, geo, vulns…
                          (con plan `oss` da 403 → se cae a InternetDB, gratis)

El consumo de créditos se MIDE de verdad (api-info antes/después), no se estima.

Se usa tanto en el escaneo normal (query_shodan lo reutiliza para el enriquecido)
como en el modo de comparación de claves (`--shodan-compare`).
"""

import datetime
import re
import socket
from typing import Dict, List, Optional

from . import estado
from .utils import get_logger, make_session, motivo_de_red, ocultar_secretos

log = get_logger()

SHODAN_API = "https://api.shodan.io"
INTERNETDB = "https://internetdb.shodan.io"

# IMPORTANTE: la API de Shodan está tras Cloudflare, que aplica un «managed
# challenge» a los User-Agent que se hacen pasar por NAVEGADOR (Chrome/Firefox…)
# — el UA por defecto de utils.make_session es uno de esos y provoca HTTP 403
# («Just a moment…») en /shodan/host/search. Con un UA de cliente de API normal
# (como el de curl o este) Cloudflare deja pasar. NO usar un UA de navegador aquí.
SHODAN_UA = "osint-unredacted/1.0 (Shodan API client)"


# ============================================================
# Utilidades
# ============================================================
def mask_key(key: str) -> str:
    """Enmascara una clave para poder mostrarla en logs/informes sin filtrarla."""
    if not key:
        return "(vacía)"
    if len(key) <= 8:
        return key[:2] + "…"
    return f"{key[:4]}…{key[-2:]}"


def next_credit_reset() -> Dict:
    """
    Los *query credits* de Shodan se resetean el día 1 de cada mes (UTC). La API
    no expone la fecha, así que la calculamos. Devuelve fecha ISO y días restantes.
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    year = now.year + (1 if now.month == 12 else 0)
    month = 1 if now.month == 12 else now.month + 1
    reset = datetime.datetime(year, month, 1, tzinfo=datetime.timezone.utc)
    return {
        "fecha": reset.strftime("%Y-%m-%d"),
        "dias_restantes": (reset.date() - now.date()).days,
        "nota": "Los query/scan credits de Shodan se recargan el día 1 de cada mes (UTC).",
    }


def _detalle_vulns(vulns) -> List[Dict]:
    """CVE que Shodan asocia a un servicio, con la marca de si los COMPROBÓ.

    Shodan deduce casi todos del nombre del producto, sin mirar la versión ni la
    configuración (`verified: false`): son indicios, no vulnerabilidades. Solo los
    verificados se han probado contra el servicio.
    """
    if not vulns:
        return []
    datos = vulns if isinstance(vulns, dict) else {v: {} for v in vulns}
    return [{"cve": cve, "verificada": bool((d or {}).get("verified")) if isinstance(d, dict) else False,
             "cvss": (d or {}).get("cvss") if isinstance(d, dict) else None}
            for cve, d in sorted(datos.items())]


def _service_from_banner(item: Dict) -> Dict:
    """Extrae los campos ricos de un servicio (un elemento de host['data'] o match)."""
    shodan_meta = item.get("_shodan", {}) or {}
    ssl = item.get("ssl", {}) or {}
    cert = ssl.get("cert", {}) or {}
    http = item.get("http", {}) or {}
    svc = {
        "port": item.get("port"),
        "transport": item.get("transport"),
        "product": item.get("product"),
        "version": item.get("version"),
        "module": shodan_meta.get("module"),
        "cpe": item.get("cpe23") or item.get("cpe") or [],
        # Cuándo lo vio Shodan: puede ser de hace semanas.
        "visto": (item.get("timestamp") or "")[:19] or None,
    }
    if ssl:
        subject = cert.get("subject", {}) or {}
        issuer = cert.get("issuer", {}) or {}
        svc["ssl"] = {
            "cn": subject.get("CN"),
            "issuer": issuer.get("CN") or issuer.get("O"),
            "expires": cert.get("expires"),
            "versions": ssl.get("versions", []),
        }
    if http:
        svc["http"] = {
            "server": http.get("server"),
            "title": http.get("title"),
            "status": http.get("status"),
        }
    if item.get("vulns"):
        # Puede ser dict {cve: {...}} o lista.
        v = item["vulns"]
        svc["vulns"] = sorted(v.keys()) if isinstance(v, dict) else sorted(v)
        svc["vulns_detalle"] = _detalle_vulns(v)
    return {k: val for k, val in svc.items() if val not in (None, [], {})}


def _extract_host(data: Dict, source: str = "shodan") -> Dict:
    """Normaliza un host lookup completo de Shodan a nuestra estructura rica."""
    vulns = data.get("vulns", [])
    if isinstance(vulns, dict):
        vulns = sorted(vulns.keys())
    services = [_service_from_banner(d) for d in data.get("data") or [] if isinstance(d, dict)]
    verificadas = sorted({v["cve"] for s in services for v in s.get("vulns_detalle", []) if v["verificada"]})
    return {
        "source": source,
        "ip": data.get("ip_str") or data.get("ip"),
        "ports": sorted(data.get("ports", [])),
        "hostnames": sorted(data.get("hostnames", [])),
        "domains": sorted(data.get("domains", [])),
        "org": data.get("org"),
        "isp": data.get("isp"),
        "asn": data.get("asn"),
        "os": data.get("os"),
        "country": data.get("country_name"),
        "city": data.get("city"),
        "last_update": data.get("last_update"),
        "tags": data.get("tags", []),
        "vulns": sorted(vulns),
        "vulns_verificadas": verificadas,
        "vulns_sin_verificar": sorted(set(vulns) - set(verificadas)),
        "services": services,
    }


def tecnologias_de_shodan(*resultados: Dict) -> List[Dict]:
    """Productos con versión que Shodan vio en los servicios, para `CveExploitScanner.scan`.

    Así la versión pasa por el mismo filtro de rangos que todo lo demás, en vez de
    fiarse de los CVE que Shodan asocia por el nombre del producto. Admite el
    resultado de `run_domain` (con «hosts») y el de una sola IP (con «services»).
    """
    from .cve_exploit import _CABECERAS_IGNORADAS, productos_de_cabecera

    vistos, salida = set(), []
    for res in resultados:
        if not isinstance(res, dict):
            continue
        for h in res.get("hosts") or ([res] if res.get("services") else []):
            for s in h.get("services") or []:
                hallados = productos_de_cabecera((s.get("http") or {}).get("server") or "")
                if s.get("product") and s.get("version"):
                    hallados.append((s["product"], str(s["version"])))
                cpes = s.get("cpe") or []
                for cpe in [cpes] if isinstance(cpes, str) else cpes:
                    m = re.match(r"cpe:(?:2\.3:|/)a:[^:]+:([^:]+):(\d[^:]*)", str(cpe))
                    if m:
                        hallados.append((m.group(1).replace("\\", ""), m.group(2)))
                for nombre, version in hallados:
                    clave = (h.get("ip"), nombre.lower(), version)
                    if not h.get("ip") or clave in vistos or nombre.lower().startswith(_CABECERAS_IGNORADAS):
                        continue
                    vistos.add(clave)
                    salida.append({"url": f"https://{h['ip']}:{s.get('port')}", "technology": nombre[0].upper() + nombre[1:],
                                   "version": version, "origen": "Shodan", "ips": [h["ip"]]})
    return salida


# ============================================================
# Cliente
# ============================================================
class ShodanIntel:
    """
    Cliente Shodan orientado a inteligencia de un dominio. Respeta un presupuesto
    de créditos (`credit_budget`) para las llamadas que pueden gastarlos.
    """

    # Facetas de búsqueda por dominio (las que mejor descubren activos).
    def _search_queries(self, domain: str) -> List[str]:
        return [
            f'hostname:{domain}',
            f'ssl.cert.subject.cn:"{domain}"',
        ]

    def __init__(self, api_key: str, label: str = "", credit_budget: int = 15,
                 session=None):
        self.api_key = api_key or ""
        self.label = label
        self.credit_budget = credit_budget
        # UA de cliente de API (no de navegador) para no toparse con el reto de
        # Cloudflare en la Search API. Ver nota en SHODAN_UA.
        self.session = session or make_session(user_agent=SHODAN_UA)
        self._spent_estimate = 0          # llamadas que PUEDEN gastar crédito
        self.unlocked = False

    # -------- llamadas base --------
    def _get(self, path: str, params: Dict = None, timeout: int = 25):
        params = dict(params or {})
        params["key"] = self.api_key
        return self.session.get(f"{SHODAN_API}{path}", params=params, timeout=timeout)

    def api_info(self) -> Dict:
        """Plan y créditos. GRATIS (no consume). Fija self.unlocked."""
        if not self.api_key:
            return {"status": "no_api_key"}
        try:
            r = self._get("/api-info", timeout=15)
            if r.status_code == 200:
                d = r.json()
                self.unlocked = bool(d.get("unlocked"))
                return {
                    "status": "ok",
                    "plan": d.get("plan"),
                    "unlocked": self.unlocked,
                    "query_credits": d.get("query_credits", 0),
                    "scan_credits": d.get("scan_credits", 0),
                    "monitored_ips": d.get("monitored_ips", 0),
                    "usage_limits": d.get("usage_limits", {}),
                    "https": d.get("https", False),
                }
            if r.status_code == 401:
                return {"status": "error", "error_type": "invalid_key",
                        "message": "Clave API de Shodan inválida"}
            return {"status": "error", "code": r.status_code, "message": f"api-info: HTTP {r.status_code}"}
        except Exception as e:  # noqa: BLE001
            return {"status": "error", "message": motivo_de_red(e, 300)}

    def host_count(self, query: str) -> Optional[int]:
        """Nº de resultados de una búsqueda. GRATIS (no consume créditos)."""
        try:
            r = self._get("/shodan/host/count", params={"query": query}, timeout=20)
            if r.status_code == 200:
                return r.json().get("total")
            log.debug(f"   [!] Shodan count: HTTP {r.status_code}")
        except Exception as e:  # noqa: BLE001
            log.debug(f"   [!] Shodan count: {ocultar_secretos(e)}")
        return None

    def _budget_left(self) -> bool:
        return self._spent_estimate < self.credit_budget

    def search(self, query: str) -> Dict:
        """
        Búsqueda 1 página (hasta 100 resultados). Requiere plan de pago; el plan
        `oss` devuelve «Requires membership». Puede consumir 1 query credit.
        """
        if not self.unlocked:
            return {"status": "locked",
                    "message": "El plan de esta clave no permite la Search API (requiere membresía)"}
        if not self._budget_left():
            return {"status": "budget", "message": "Presupuesto de créditos agotado"}
        try:
            self._spent_estimate += 1
            r = self._get("/shodan/host/search", params={"query": query}, timeout=30)
            if r.status_code == 200:
                d = r.json()
                if d.get("matches") is None and d.get("total") is None:
                    return {"status": "error", "message": "respuesta ilegible"}
                return {"status": "ok", "total": d.get("total") or 0,
                        "matches": d.get("matches") or []}
            if r.status_code == 401:
                return {"status": "error", "error_type": "invalid_key", "message": "Clave API de Shodan inválida"}
            if r.status_code == 403:
                # El 403 también lo da Cloudflare con su reto: eso no es falta de plan.
                if "just a moment" in (getattr(r, "text", "") or "")[:2000].lower():
                    return {"status": "error", "message": "HTTP 403: Cloudflare cortó la petición"}
                return {"status": "locked", "message": "Requiere membresía/plan superior"}
            if r.status_code == 429:
                return {"status": "error", "error_type": "quota", "message": "Cuota agotada"}
            return {"status": "error", "code": r.status_code, "message": f"HTTP {r.status_code}"}
        except Exception as e:  # noqa: BLE001
            return {"status": "error", "message": motivo_de_red(e, 300)}

    def host_lookup(self, ip: str) -> Dict:
        """
        Banner completo de una IP. Con plan `oss` da 403 → InternetDB (gratis).
        Puede consumir 1 query credit en planes de pago.
        """
        motivo = ""
        if self.unlocked and not self._budget_left():
            motivo = "presupuesto de créditos agotado"
        elif self.unlocked:
            try:
                self._spent_estimate += 1
                r = self._get(f"/shodan/host/{ip}", timeout=25)
                if r.status_code == 200:
                    return {"status": "ok", **_extract_host(r.json(), source="shodan")}
                if r.status_code == 404:
                    # Respuesta válida: Shodan no ha visto nada en esa IP.
                    return {"status": "ok", "source": "shodan", "ip": ip, "ports": [], "hostnames": [],
                            "vulns": [], "services": [], "message": "Shodan no tiene datos de esta IP"}
                motivo = "cuota agotada" if r.status_code == 429 else f"HTTP {r.status_code}"
            except Exception as e:  # noqa: BLE001
                motivo = motivo_de_red(e, 120)
        res = self.internetdb(ip)
        if motivo:
            # InternetDB da puertos y CVE, pero no productos ni versiones.
            res["degradado"] = f"ficha completa no disponible ({motivo})"
        return res

    def internetdb(self, ip: str) -> Dict:
        """InternetDB: dataset gratis de Shodan, sin clave ni créditos."""
        try:
            r = self.session.get(f"{INTERNETDB}/{ip}", timeout=15)
            if r.status_code == 200:
                d = r.json()
                return {
                    "status": "ok", "source": "internetdb", "ip": ip,
                    "ports": sorted(d.get("ports", [])),
                    "hostnames": sorted(d.get("hostnames", [])),
                    "vulns": sorted(d.get("vulns", [])),
                    # InternetDB no dice cuáles comprobó: ninguna cuenta como verificada.
                    "vulns_verificadas": [], "vulns_sin_verificar": sorted(d.get("vulns", [])),
                    "tags": d.get("tags", []),
                    "services": [], "org": None, "isp": None, "asn": None,
                    "os": None, "country": None, "city": None,
                    "cpes": d.get("cpes", []),
                }
            if r.status_code == 404:
                return {"status": "ok", "source": "internetdb", "ip": ip,
                        "ports": [], "hostnames": [], "vulns": [], "services": [],
                        "message": "Shodan no tiene datos de esta IP"}
            return {"status": "error", "code": r.status_code, "ip": ip, "message": f"InternetDB: HTTP {r.status_code}"}
        except Exception as e:  # noqa: BLE001
            return {"status": "error", "message": motivo_de_red(e, 300), "ip": ip}

    # -------- orquestación por dominio --------
    def run_domain(self, domain: str, max_hosts: int = 12) -> Dict:
        """
        Inteligencia Shodan completa de un dominio con esta clave:
          1. api-info (créditos antes)
          2. count + search por facetas → descubre IPs y activos
          3. host lookup de las IPs descubiertas (+ apex resuelto), con tope
          4. api-info (créditos después) → consumo REAL medido
        """
        info = self.api_info()
        credits_before = info.get("query_credits", 0)

        # Resolver la IP del apex (siempre, para que ambas claves miren algo común).
        apex_ip = None
        try:
            apex_ip = socket.gethostbyname(domain)
        except Exception:  # noqa: BLE001
            pass

        # --- Descubrimiento vía Search API (por facetas) ---
        search_out: Dict[str, Dict] = {}
        discovered_ips: List[str] = []
        avisos: List[str] = []
        busquedas_ok = 0
        for q in self._search_queries(domain):
            entry: Dict = {"total_disponible": self.host_count(q)}  # gratis
            res = self.search(q)
            entry["estado"] = res.get("status")
            if res.get("status") == "ok":
                hosts = []
                for m in res.get("matches", []):
                    ip = m.get("ip_str")
                    if ip and ip not in discovered_ips:
                        discovered_ips.append(ip)
                    hosts.append({
                        "ip": ip,
                        "port": m.get("port"),
                        "hostnames": m.get("hostnames", []),
                        "product": m.get("product"),
                        "ssl_cn": (((m.get("ssl") or {}).get("cert") or {}).get("subject") or {}).get("CN"),
                        "org": m.get("org"),
                    })
                entry["encontrados"] = hosts
                busquedas_ok += 1
                # Se lee una página (100 resultados); lo que quede fuera se dice.
                entry["sin_leer"] = max(0, int(res.get("total") or 0) - len(hosts))
                if entry["sin_leer"]:
                    avisos.append(f"{entry['sin_leer']} resultado(s) de búsqueda sin leer (solo se pide la primera página)")
            else:
                entry["mensaje"] = res.get("message")
                avisos.append(f"búsqueda sin hacer: {res.get('message') or res.get('status')}")
            search_out[q] = entry

        # --- IPs a inspeccionar: apex + descubiertas, deduplicadas y con tope ---
        ips: List[str] = []
        for ip in ([apex_ip] if apex_ip else []) + discovered_ips:
            if ip and ip not in ips:
                ips.append(ip)
        fuera_de_tope, ips = ips[max_hosts:], ips[:max_hosts]
        if fuera_de_tope:
            avisos.append(f"{len(fuera_de_tope)} IP(s) descubiertas sin inspeccionar (tope de {max_hosts})")
        if not apex_ip:
            avisos.append("el dominio principal no resolvió")

        consultas = [self.host_lookup(ip) for ip in ips]
        hosts = [h for h in consultas if h.get("status") == "ok"]
        fallidas = [{"ip": h.get("ip"), "motivo": h.get("message") or "error"} for h in consultas if h.get("status") != "ok"]
        if fallidas:
            avisos.append(f"{len(fallidas)} IP(s) sin consultar: {fallidas[0]['motivo']}")
        degradadas = [h for h in hosts if h.get("degradado")]
        if degradadas:
            avisos.append(f"{len(degradadas)} IP(s) solo con datos básicos: {degradadas[0]['degradado']}")

        info_after = self.api_info()
        credits_after = info_after.get("query_credits", credits_before)

        # --- Resumen agregado ---
        all_ports, all_products, all_vulns, all_hostnames = set(), set(), set(), set()
        verificadas = {v for h in hosts for v in h.get("vulns_verificadas") or []}
        for h in hosts:
            all_ports.update(h.get("ports", []))
            all_vulns.update(h.get("vulns", []))
            all_hostnames.update(h.get("hostnames", []))
            for s in h.get("services", []):
                # Producto/versión explícito de Shodan…
                if s.get("product"):
                    all_products.add(s["product"] + (f" {s['version']}" if s.get("version") else ""))
                # …y, si no, la pista del servidor HTTP o del título (nginx, Plesk,
                # Python/websockets…), que es donde Shodan suele ponerlo.
                http = s.get("http", {}) or {}
                if http.get("server"):
                    all_products.add(http["server"])
                title = (http.get("title") or "").strip()
                if title and title.lower() not in ("none", "403", "web server's default page"):
                    all_products.add(title)

        # Cobertura: las búsquedas que descubren activos más las IP inspeccionadas.
        previstas = len(search_out) + len(ips) + len(fuera_de_tope)
        hechas = busquedas_ok + len(hosts) - len(degradadas)
        if info.get("status") == "no_api_key":
            consulta = estado.consulta(estado.NO_CONFIGURADO, "falta SHODAN_API_KEY")
        elif info.get("status") != "ok":
            # Sin api-info no se sabe el plan: no es que la clave no permita buscar.
            avisos.insert(0, f"no se pudo comprobar la clave: {info.get('message') or info.get('status')}")
            consulta = estado.consulta(estado.PARCIAL if hosts else estado.NO_COMPROBADO, "; ".join(dict.fromkeys(avisos)))
        else:
            consulta = estado.por_cobertura(hechas, previstas, "; ".join(dict.fromkeys(avisos)))
            if avisos and consulta["estado"] == estado.OK:
                consulta.update(estado=estado.PARCIAL, motivo="; ".join(dict.fromkeys(avisos)))

        return {
            "consulta": consulta,
            "ips_sin_inspeccionar": fuera_de_tope,
            "ips_con_error": fallidas,
            "domain": domain,
            "key_label": self.label,
            "key_masked": mask_key(self.api_key),
            "plan": info,
            "credits": {
                "query_antes": credits_before,
                "query_despues": credits_after,
                "consumidos": max(0, credits_before - credits_after),
                "reset": next_credit_reset(),
            },
            "apex_ip": apex_ip,
            "search": {
                "disponible": self.unlocked,
                "facetas": search_out,
                "ips_descubiertas": discovered_ips,
            },
            "hosts": hosts,
            "resumen": {
                "ips_inspeccionadas": len(hosts),
                "ips_descubiertas_por_search": len(discovered_ips),
                "puertos": sorted(all_ports),
                "productos": sorted(all_products),
                "vulnerabilidades": sorted(all_vulns),
                # Shodan asocia CVE por el nombre del producto. Solo los verificados
                # se han probado; el resto son indicios que hay que contrastar.
                "vulnerabilidades_verificadas": sorted(verificadas),
                "vulnerabilidades_sin_verificar": sorted(all_vulns - verificadas),
                "hostnames": sorted(all_hostnames),
                "fuentes": sorted({h.get("source") for h in hosts if h.get("source")}),
            },
        }
