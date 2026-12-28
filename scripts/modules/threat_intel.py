#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Módulo de Threat Intelligence - Versión COMPLETA con TODAS las APIs.
APIs incluidas: Shodan, Censys, VirusTotal, AlienVault, IPinfo, IPdata,
Hunter, Netlas, urlscan, AbuseIPDB, BeVigil, GitHub, GitLab.
Además incluye guías para herramientas sin API pública (Wappalyzer, BuiltWith).

Cada consulta devuelve, además de sus datos, el bloque «consulta» (ver estado.py):
un error, una cuota agotada o una lista recortada nunca pasan por «0 resultados».
Ningún mensaje de error sale sin pasar por `ocultar_secretos`: varias de estas
APIs llevan la clave en la URL, y la excepción de red incluye la URL entera.
"""

import functools
import re
import os
import socket
import time
from typing import Dict, List

from . import estado
from .utils import get_logger, make_session, motivo_de_red, ocultar_secretos, run_named_parallel, run_parallel

log = get_logger()

# Tope de toda la fase. Las sesiones HTTP respetan el «Retry-After» del servidor,
# que puede ser de una hora: sin tope, una sola API parada para el escaneo.
_TIMEOUT_FASE = 300


def _con_consulta(res: Dict) -> Dict:
    """Completa el resultado de una API con su motivo de error y su bloque «consulta»."""
    if not isinstance(res, dict):
        res = {"status": "error", "message": "resultado con un formato inesperado"}
    st = res.get("status")
    if st != "ok" and not res.get("message") and res.get("code"):
        res["message"] = f"HTTP {res['code']}"
    if "consulta" not in res:
        motivo = str(res.get("message") or "")
        if st == "ok":
            res["consulta"] = estado.consulta(estado.OK)
        elif st in ("no_api_key", "locked"):
            res["consulta"] = estado.consulta(estado.NO_CONFIGURADO, motivo)
        else:
            res["consulta"] = estado.consulta(estado.NO_COMPROBADO, motivo or f"estado «{st}»")
    return res


def _fuente(func):
    """Envuelve la consulta a una API: sus fallos salen sin claves y con «consulta»."""
    @functools.wraps(func)
    def envuelta(self, *args, **kw):
        try:
            res = func(self, *args, **kw)
        except Exception as e:  # noqa: BLE001
            res = {"status": "error", "message": motivo_de_red(e, 300)}
        return _con_consulta(res)
    return envuelta


def _entero(nombre: str, defecto: int) -> int:
    try:
        return int(os.getenv(nombre, "") or defecto)
    except ValueError:
        return defecto


_RE_SOLO_DOMINIO = re.compile(r"^[\s\"',;|\d.)]*(?:https?://)?(?:[a-z0-9_-]+\.)+[a-z]{2,24}/?[\s\"',;|\d]*$", re.I)


def _es_listado(fragmentos: List[str]) -> bool:
    """True si el fichero es una lista de dominios (caducados, los más visitados…):
    que nos nombre no dice nada de nosotros."""
    lineas = [x for f in fragmentos for x in f.splitlines() if x.strip()]
    # La primera y la última de cada fragmento suelen venir cortadas.
    return len(lineas) >= 4 and sum(1 for x in lineas if _RE_SOLO_DOMINIO.match(x)) >= 0.75 * len(lineas)

class ThreatIntel:

    def __init__(self, domain: str):
        self.domain = domain
        self.results = {}
        self.subdomains_from_vt = []
        self.abuse_sin_consultar = {}
        self.session = make_session()
        # Alias para mantener compatibilidad con el código existente (requests.get -> self.session.get)
        self.requests = self.session

        self.shodan_api_key = os.getenv("SHODAN_API_KEY", "")
        # Censys Platform (nuevo): Personal Access Token + Organization ID.
        self.censys_pat = os.getenv("CENSYS_PAT", "")
        self.censys_org_id = os.getenv("CENSYS_ORG_ID", "")
        self.virustotal_api_key = os.getenv("VIRUSTOTAL_API_KEY", "")
        self.alienvault_api_key = os.getenv("ALIENVAULT_API_KEY", "")
        self.hunter_api_key = os.getenv("HUNTER_API_KEY", "")
        self.ipinfo_api_key = os.getenv("IPINFO_API_KEY", "")
        self.ipdata_api_key = os.getenv("IPDATA_API_KEY", "")
        self.urlscan_api_key = os.getenv("URLSCAN_API_KEY", "")
        self.abuseipdb_api_key = os.getenv("ABUSEIPDB_API_KEY", "")
        self.github_token = os.getenv("GITHUB_TOKEN", "")
        self.gitlab_token = os.getenv("GITLAB_TOKEN", "")

        try:
            self.ip_address = socket.gethostbyname(domain)
            print(f"    [+] IP resuelta: {self.ip_address}")
        except Exception:
            self.ip_address = None
            print(f"    [!] No se pudo resolver IP de {domain}")

    # ---------- API 1: VIRUSTOTAL ----------
    @_fuente
    def query_virustotal(self) -> Dict:
        if not self.virustotal_api_key:
            return {"status": "no_api_key", "message": "Configurar VIRUSTOTAL_API_KEY en .env"}
        print(f"[*] VirusTotal: consultando reputación de {self.domain}")
        url = f"https://www.virustotal.com/api/v3/domains/{self.domain}"
        headers = {"x-apikey": self.virustotal_api_key}
        try:
            response = self.session.get(url, headers=headers, timeout=15)
            if response.status_code == 200:
                data = response.json()
                attributes = data.get('data', {}).get('attributes', {})
                # La ficha del dominio no trae subdominios: van en otra consulta.
                subdominios, total, falta = self._subdominios_virustotal(headers)
                # VirusTotal recuerda nombres de hace años: al descubrimiento solo
                # pasan los que existen hoy.
                self.subdomains_from_vt = self._que_resuelven(subdominios)
                return {
                    "status": "ok",
                    "reputation": attributes.get('reputation', 0),
                    "last_analysis_stats": attributes.get('last_analysis_stats', {}),
                    "categories": attributes.get('categories', {}),
                    "subdomains": subdominios[:15],
                    "subdomains_total": total,
                    "subdomains_vivos": len(self.subdomains_from_vt),
                    "consulta": (estado.consulta(estado.PARCIAL, falta) if falta else estado.consulta(estado.OK)),
                }
            elif response.status_code in (401, 403):
                print("   ⚠️ VirusTotal: Clave API inválida o no autorizada.")
                return {"status": "error", "error_type": "invalid_key", "message": "Clave API inválida. Renueva tu clave en virustotal.com"}
            elif response.status_code == 429:
                print("   ⚠️ VirusTotal: Cuota agotada. Espera unos minutos.")
                return {"status": "error", "error_type": "quota_exceeded", "message": "Cuota de VirusTotal agotada. Espera o actualiza tu plan"}
            return {"status": "error", "code": response.status_code}
        except Exception as e:
            return {"status": "error", "message": motivo_de_red(e, 300)}

    def _subdominios_virustotal(self, headers: Dict, paginas: int = 3):
        """(subdominios, total que declara, motivo si la lista no está completa).

        Relación «subdomains» de la API v3, abierta a cuentas gratuitas. Con la
        ficha del dominio son 4 consultas como mucho, el límite por minuto.
        """
        nombres: List[str] = []
        total, cursor = 0, None
        url = f"https://www.virustotal.com/api/v3/domains/{self.domain}/subdomains"
        for _ in range(paginas):
            try:
                r = self.session.get(url, headers=headers, timeout=15,
                                     params={"limit": 40, **({"cursor": cursor} if cursor else {})})
            except Exception as e:  # noqa: BLE001
                return nombres, total or len(nombres), f"subdominios: {motivo_de_red(e, 120)}"
            if r.status_code != 200:
                return nombres, total or len(nombres), f"subdominios: HTTP {r.status_code}"
            try:
                d = r.json()
            except ValueError:
                return nombres, total or len(nombres), "subdominios: respuesta ilegible"
            nombres += [x["id"] for x in d.get("data") or [] if isinstance(x, dict) and x.get("id")]
            meta = d.get("meta") or {}
            total = max(total, int(meta.get("count") or 0), len(nombres))
            cursor = meta.get("cursor")
            if not cursor:
                return nombres, total, ""
        return nombres, total, f"subdominios: leídos {len(nombres)} de {total}"

    def _que_resuelven(self, nombres: List[str]) -> List[str]:
        """Los nombres que tienen IP hoy. Si el dominio tiene comodín DNS, no cuentan
        los que caen en la misma IP que un nombre inventado: resuelve cualquiera."""
        if not nombres:
            return []

        def _ips(nombre):
            try:
                return set(socket.gethostbyname_ex(nombre)[2])
            except OSError:
                return set()

        comodin = _ips(f"nx-{os.urandom(6).hex()}.{self.domain}")
        return sorted(n for n, ips in run_parallel(_ips, dict.fromkeys(nombres), max_workers=10,
                                                   label="subdominios de VirusTotal", timeout=60)
                      if isinstance(ips, set) and ips and not ips <= comodin)

    # ---------- API 2: SHODAN ----------
    @_fuente
    def query_shodan(self) -> Dict:
        """
        Información del host en Shodan.

        Estrategia:
          1. Si hay clave, intenta el endpoint completo /shodan/host/{ip}
             (datos más ricos, pero requiere plan de pago).
          2. Si no hay clave o el plan no lo permite (403), cae a InternetDB
             (https://internetdb.shodan.io), que es GRATIS y sin clave.
        Así Shodan funciona también en cuentas gratuitas.
        """
        if not self.ip_address:
            return {"status": "error", "message": "No se pudo resolver IP"}
        print(f"[*] Shodan: consultando IP {self.ip_address}")

        sin_detalle = ""
        # --- 1) Endpoint completo (solo si hay clave) ---
        if self.shodan_api_key:
            url = f"https://api.shodan.io/shodan/host/{self.ip_address}"
            try:
                response = self.session.get(url, params={"key": self.shodan_api_key}, timeout=15)
                if response.status_code == 200:
                    data = response.json()
                    # Extracción RICA (org/ISP/ASN/SO/geo, producto+versión por
                    # puerto, SSL, HTTP, vulns por servicio). Con clave de pago
                    # esto devuelve muchísimo más que ports/hostnames/tags.
                    from .shodan_intel import _extract_host
                    host = _extract_host(data, source="shodan")
                    return {
                        "status": "ok",
                        "source": "shodan",
                        "ip": self.ip_address,
                        "ports": host.get("ports", []),
                        "hostnames": host.get("hostnames", []),
                        # Se mantiene la clave 'vulnerabilities' por compatibilidad
                        # con el resto del pipeline (report/diffing).
                        "vulnerabilities": host.get("vulns", []),
                        # Shodan deduce casi todos por la versión: solo los que ha
                        # probado contra el servicio son un hecho.
                        "vulns_verificadas": host.get("vulns_verificadas", []),
                        "vulns_sin_verificar": host.get("vulns_sin_verificar", []),
                        "tags": host.get("tags", []),
                        "org": host.get("org"),
                        "isp": host.get("isp"),
                        "asn": host.get("asn"),
                        "os": host.get("os"),
                        "country": host.get("country"),
                        "city": host.get("city"),
                        "last_update": host.get("last_update"),
                        "services": host.get("services", []),
                    }
                elif response.status_code == 401:
                    print("   ⚠️ Shodan: Clave API inválida.")
                    return {"status": "error", "error_type": "invalid_key",
                            "message": "Clave API de Shodan inválida. Revísala en account.shodan.io"}
                elif response.status_code == 403:
                    # Plan gratuito (OSS): el endpoint de host requiere membresía.
                    # Continuamos con InternetDB en lugar de fallar.
                    print("   ℹ️ Shodan: el plan gratuito no permite host lookup; usando InternetDB.")
                elif response.status_code == 429:
                    print("   ⚠️ Shodan: cuota agotada; usando InternetDB.")
                    sin_detalle = "cuota de Shodan agotada (HTTP 429): datos básicos de InternetDB"
                elif response.status_code != 404:       # 404 = no tiene ficha de la IP: es una respuesta
                    sin_detalle = f"Shodan respondió HTTP {response.status_code}: datos básicos de InternetDB"
            except Exception as e:
                print(f"   ℹ️ Shodan: error en host lookup ({ocultar_secretos(e)[:200]}); usando InternetDB.")
                sin_detalle = "Shodan no contestó: datos básicos de InternetDB"
        # El dato básico es bueno, pero hoy se esperaba el completo: se dice.
        nota = {"consulta": estado.consulta(estado.PARCIAL, sin_detalle)} if sin_detalle else {}

        # --- 2) InternetDB (gratis, sin clave) ---
        try:
            r = self.session.get(f"https://internetdb.shodan.io/{self.ip_address}", timeout=15)
            if r.status_code == 200:
                data = r.json()
                return {
                    "status": "ok",
                    "source": "internetdb",
                    "ip": self.ip_address,
                    "ports": data.get("ports", []),
                    "hostnames": data.get("hostnames", []),
                    "vulnerabilities": data.get("vulns", []),
                    "vulns_verificadas": [],            # InternetDB no comprueba ninguno
                    "vulns_sin_verificar": data.get("vulns", []),
                    "cpes": data.get("cpes", []),
                    "tags": data.get("tags", []),
                    **nota,
                }
            elif r.status_code == 404:
                return {"status": "ok", "source": "internetdb", "ip": self.ip_address,
                        "ports": [], "hostnames": [], "vulnerabilities": [], "tags": [],
                        "vulns_verificadas": [], "vulns_sin_verificar": [],
                        "message": "Shodan no tiene datos escaneados de esta IP", **nota}
            return {"status": "error", "code": r.status_code, "message": "InternetDB no disponible"
                    + (f" ({sin_detalle.split(':')[0]})" if sin_detalle else "")}
        except Exception as e:
            return {"status": "error", "message": motivo_de_red(e, 300)}

    # ---------- API 2-bis: SHODAN a nivel de DOMINIO (Search API premium) ----------
    @_fuente
    def query_shodan_domain(self) -> Dict:
        """
        Inteligencia Shodan de TODO el dominio (no solo la IP del apex): usa la
        Search API (`hostname:` + `ssl.cert.subject.cn:`) para DESCUBRIR activos
        expuestos y hace host lookup rico de las IPs encontradas.

        Requiere una clave de PAGO (plan `oss` → Search API bloqueada; se degrada
        con elegancia: devuelve status 'locked' sin romper nada). El presupuesto
        de créditos se limita con SHODAN_MAX_CREDITS (def: 20).
        """
        if not self.shodan_api_key:
            return {"status": "no_api_key",
                    "message": "Configurar SHODAN_API_KEY en .env (Search API requiere plan de pago)"}
        print(f"[*] Shodan (dominio): descubriendo activos expuestos de {self.domain}")
        try:
            from .shodan_intel import ShodanIntel
            budget = _entero("SHODAN_MAX_CREDITS", 20)
            client = ShodanIntel(self.shodan_api_key, label="principal", credit_budget=budget)
            res = client.run_domain(self.domain)
            plan = res.get("plan") or {}
            if plan.get("status") == "error":
                # Sin saber el plan, «no lo permite» sería inventado.
                res.update(status="error", message=ocultar_secretos(plan.get("message") or f"HTTP {plan.get('code')}")[:300])
                plan["message"] = res["message"]
                if plan.get("error_type"):
                    res["error_type"] = plan["error_type"]
                return res
            res["status"] = "ok" if client.unlocked else "locked"
            fallidas = [q for q, f in ((res.get("search") or {}).get("facetas") or {}).items()
                        if client.unlocked and f.get("estado") != "ok"]
            if fallidas:
                res["consulta"] = estado.consulta(estado.PARCIAL, f"{len(fallidas)} búsqueda(s) de Shodan sin respuesta")
            if not client.unlocked:
                res["message"] = ("El plan de esta clave Shodan no permite la Search API "
                                  "(plan 'oss'). Con una clave de pago se descubren más activos.")
            return res
        except Exception as e:  # noqa: BLE001
            return {"status": "error", "message": motivo_de_red(e, 300)}

    # ---------- API 3: CENSYS (Platform API + Personal Access Token) ----------
    @_fuente
    def query_censys(self) -> Dict:
        """
        Consulta el nuevo Censys Platform API (https://platform.censys.io) usando
        un Personal Access Token + Organization ID. Busca certificados cuyo SAN
        incluya el dominio. La API antigua (api_id/api_secret) está retirada.
        """
        if not self.censys_pat:
            return {"status": "no_api_key", "message": "Configurar CENSYS_PAT en .env (Censys Platform)"}
        print(f"[*] Censys: consultando certificados de {self.domain}")
        url = "https://api.platform.censys.io/v3/global/search/query"
        headers = {
            "Authorization": f"Bearer {self.censys_pat}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        # El Organization ID solo existe en cuentas de pago; se envía si está configurado.
        if self.censys_org_id:
            headers["X-Organization-ID"] = self.censys_org_id
        body = {"query": f'cert.names="{self.domain}"', "page_size": 10}
        try:
            response = self.session.post(url, headers=headers, json=body, timeout=20)
            if response.status_code == 200:
                data = response.json()
                # La respuesta del Platform anida los resultados; extraemos de forma
                # defensiva porque la estructura puede variar según el dataset.
                hits = (
                    data.get("result", {}).get("hits")
                    or data.get("hits")
                    or data.get("result", {}).get("results")
                    or []
                )
                certificates = []
                for hit in hits:
                    cert = hit.get("cert", hit) if isinstance(hit, dict) else {}
                    names = (
                        cert.get("names")
                        or cert.get("parsed", {}).get("names")
                        or hit.get("names")
                        or []
                    )
                    fp = (
                        cert.get("fingerprint_sha256")
                        or cert.get("fingerprint")
                        or hit.get("fingerprint_sha256")
                        or ""
                    )
                    certificates.append({"names": names, "fingerprint": str(fp)[:16]})
                total = data.get("result", {}).get("total_hits") or data.get("result", {}).get("total") or len(certificates)
                res = {"status": "ok", "total_certificates": total, "certificates": certificates[:10]}
                if isinstance(total, int) and total > len(certificates):
                    res["consulta"] = estado.consulta(estado.PARCIAL, "solo la primera página", len(certificates), total)
                return res
            elif response.status_code == 401:
                print("   ⚠️ Censys: token inválido.")
                return {"status": "error", "error_type": "invalid_key", "message": "HTTP 401: CENSYS_PAT inválido o caducado"}
            elif response.status_code == 403:
                # Renovar el token no lo arregla: el plan gratuito no incluye la búsqueda.
                print("   ⚠️ Censys: el plan de la cuenta no permite búsquedas.")
                return {"status": "error", "error_type": "plan",
                        "message": "HTTP 403: el plan gratuito de Censys no permite el endpoint de búsqueda (requiere plan de pago)"}
            elif response.status_code == 429:
                print("   ⚠️ Censys: Cuota agotada.")
                return {"status": "error", "error_type": "quota_exceeded",
                        "message": "Cuota de Censys agotada. Espera o actualiza tu plan"}
            return {"status": "error", "code": response.status_code, "message": f"HTTP {response.status_code}: {ocultar_secretos(response.text)[:200]}"}
        except Exception as e:
            return {"status": "error", "message": motivo_de_red(e, 300)}

    # ---------- API 4: ALIENVAULT OTX ----------
    @_fuente
    def query_alienvault(self) -> Dict:
        if not self.alienvault_api_key:
            return {"status": "no_api_key", "message": "Configurar ALIENVAULT_API_KEY en .env"}
        print(f"[*] AlienVault OTX: consultando {self.domain}")
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{self.domain}/general"
        headers = {"X-OTX-API-KEY": self.alienvault_api_key}
        try:
            response = self.session.get(url, headers=headers, timeout=15)
            if response.status_code == 200:
                data = response.json()
                return {
                    "status": "ok",
                    "pulse_count": data.get('pulse_info', {}).get('count', 0),
                    "reputation": data.get('reputation', "N/A"),
                    "validation": data.get('validation', [])[:5]
                }
            elif response.status_code in (401, 403):
                print("   ⚠️ AlienVault OTX: Clave API inválida o no autorizada.")
                return {"status": "error", "error_type": "invalid_key", "message": "Clave API inválida. Renueva tu clave en otx.alienvault.com"}
            elif response.status_code == 429:
                print("   ⚠️ AlienVault OTX: Cuota agotada.")
                return {"status": "error", "error_type": "quota_exceeded", "message": "Cuota de AlienVault OTX agotada. Espera o actualiza tu plan"}
            return {"status": "error", "code": response.status_code}
        except Exception as e:
            return {"status": "error", "message": motivo_de_red(e, 300)}

    # ---------- API 5: IPINFO ----------
    @_fuente
    def query_ipinfo(self) -> Dict:
        if not self.ipinfo_api_key:
            return {"status": "no_api_key", "message": "Configurar IPINFO_API_KEY en .env"}
        if not self.ip_address:
            return {"status": "error", "message": "No hay IP para consultar"}
        print(f"[*] IPinfo: geolocalizando {self.ip_address}")
        url = f"https://ipinfo.io/{self.ip_address}"
        try:
            response = self.session.get(url, headers={"Authorization": f"Bearer {self.ipinfo_api_key}"}, timeout=10)
            if response.status_code == 200:
                data = response.json()
                return {
                    "status": "ok",
                    "ip": self.ip_address,
                    "city": data.get('city', 'N/A'),
                    "country": data.get('country', 'N/A'),
                    "asn": data.get('asn', 'N/A'),
                    "org": data.get('org', 'N/A')
                }
            elif response.status_code in (401, 403):
                print("   ⚠️ IPinfo: Clave API inválida o no autorizada.")
                return {"status": "error", "error_type": "invalid_key", "message": "Clave API inválida. Renueva tu clave en ipinfo.io"}
            elif response.status_code == 429:
                print("   ⚠️ IPinfo: Cuota agotada.")
                return {"status": "error", "error_type": "quota_exceeded", "message": "Cuota de IPinfo agotada. Espera o actualiza tu plan"}
            return {"status": "error", "code": response.status_code}
        except Exception as e:
            return {"status": "error", "message": motivo_de_red(e, 300)}

    # ---------- API 6: IPDATA ----------
    @_fuente
    def query_ipdata(self) -> Dict:
        if not self.ipdata_api_key:
            return {"status": "no_api_key", "message": "Configurar IPDATA_API_KEY en .env"}
        if not self.ip_address:
            return {"status": "error", "message": "No hay IP para consultar"}
        print(f"[*] IPdata: consultando {self.ip_address}")
        url = f"https://api.ipdata.co/{self.ip_address}"
        try:
            # ipdata solo documenta la clave como parámetro de la URL.
            response = self.session.get(url, params={"api-key": self.ipdata_api_key}, timeout=10)
            if response.status_code == 200:
                data = response.json()
                return {
                    "status": "ok",
                    "ip": self.ip_address,
                    "city": data.get('city', 'N/A'),
                    "country_name": data.get('country_name', 'N/A'),
                    "asn": data.get('asn', {}).get('asn', 'N/A'),
                    "is_tor": data.get('threat', {}).get('is_tor', False),
                    "is_proxy": data.get('threat', {}).get('is_proxy', False)
                }
            elif response.status_code in (401, 403):
                print("   ⚠️ IPdata: Clave API inválida o no autorizada.")
                return {"status": "error", "error_type": "invalid_key", "message": "Clave API inválida. Renueva tu clave en ipdata.co"}
            elif response.status_code == 429:
                print("   ⚠️ IPdata: Cuota agotada.")
                return {"status": "error", "error_type": "quota_exceeded", "message": "Cuota de IPdata agotada. Espera o actualiza tu plan"}
            return {"status": "error", "code": response.status_code}
        except Exception as e:
            return {"status": "error", "message": motivo_de_red(e, 300)}

    # ---------- API 7: HUNTER.IO ----------
    @_fuente
    def query_hunter(self) -> Dict:
        if not self.hunter_api_key:
            return {"status": "no_api_key", "message": "Configurar HUNTER_API_KEY en .env"}
        print(f"[*] Hunter.io: buscando emails en {self.domain}")
        url = "https://api.hunter.io/v2/domain-search"
        try:
            response = self.session.get(url, params={"domain": self.domain},
                                        headers={"X-API-KEY": self.hunter_api_key}, timeout=15)
            if response.status_code == 200:
                data = response.json()
                emails = [e for e in data.get('data', {}).get('emails', []) if e.get('value')]
                # La página trae 10 como mucho; cuántos hay de verdad lo dice «meta».
                total = max(int((data.get('meta') or {}).get('results') or 0), len(emails))
                res = {
                    "status": "ok",
                    "total_emails": total,
                    "emails": [{"value": e['value'], "type": e.get('type', 'N/A')} for e in emails[:10]]
                }
                if total > len(res["emails"]):
                    res["consulta"] = estado.consulta(estado.PARCIAL, "el plan gratuito de Hunter solo muestra 10 correos",
                                                      len(res["emails"]), total)
                return res
            elif response.status_code in (401, 403):
                print("   ⚠️ Hunter.io: Clave API inválida o no autorizada.")
                return {"status": "error", "error_type": "invalid_key", "message": "Clave API inválida. Renueva tu clave en hunter.io"}
            elif response.status_code == 429:
                print("   ⚠️ Hunter.io: Cuota agotada (25 consultas/mes).")
                return {"status": "error", "error_type": "quota_exceeded", "message": "Cuota de Hunter.io agotada. Espera o actualiza tu plan"}
            return {"status": "error", "code": response.status_code}
        except Exception as e:
            return {"status": "error", "message": motivo_de_red(e, 300)}

    # ---------- API 8: URLSCAN.IO ----------
    @_fuente
    def query_urlscan(self) -> Dict:
        if not self.urlscan_api_key:
            return {"status": "no_api_key", "message": "Configurar URLSCAN_API_KEY en .env"}
        print(f"[*] urlscan.io: buscando {self.domain}")
        url = f"https://urlscan.io/api/v1/search/?q=domain:{self.domain}"
        headers = {"API-Key": self.urlscan_api_key}
        try:
            response = self.session.get(url, headers=headers, timeout=15)
            if response.status_code == 200:
                data = response.json()
                paginas = [r.get('page') or {} for r in data.get('results') or [] if isinstance(r, dict)]
                return {
                    "status": "ok",
                    "total": data.get('total', 0),
                    "results": [{"url": p.get('url', ''), "domain": p.get('domain', '')} for p in paginas[:5]]
                }
            elif response.status_code in (401, 403):
                print("   ⚠️ urlscan.io: Clave API inválida o no autorizada.")
                return {"status": "error", "error_type": "invalid_key", "message": "Clave API inválida. Renueva tu clave en urlscan.io"}
            elif response.status_code == 429:
                print("   ⚠️ urlscan.io: Cuota agotada.")
                return {"status": "error", "error_type": "quota_exceeded", "message": "Cuota de urlscan.io agotada. Espera o actualiza tu plan"}
            return {"status": "error", "code": response.status_code}
        except Exception as e:
            return {"status": "error", "message": motivo_de_red(e, 300)}

    # ---------- API 9: ABUSEIPDB ----------
    def _abuseipdb_check(self, ip: str) -> Dict:
        """Consulta una IP en AbuseIPDB con el detalle de los reportes.

        Un reporte en AbuseIPDB significa que ESA IP fue el ORIGEN de un ataque
        visto por un tercero. En una IP propia eso es un indicio de compromiso
        (o de un servicio nuestro que escanea): no basta con la nota, hay que
        enseñar qué se reportó y cuándo.
        """
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {'Key': self.abuseipdb_api_key, 'Accept': 'application/json'}
        params = {'ipAddress': ip, 'maxAgeInDays': '90', 'verbose': ''}
        response = self.session.get(url, headers=headers, params=params, timeout=15)
        if response.status_code in (401, 403):
            return {"status": "error", "error_type": "invalid_key",
                    "message": "Clave API inválida. Renueva tu clave en abuseipdb.com"}
        if response.status_code == 429:
            return {"status": "error", "error_type": "quota_exceeded",
                    "message": "Cuota de AbuseIPDB agotada. Espera o actualiza tu plan"}
        if response.status_code != 200:
            return {"status": "error", "code": response.status_code}
        d = response.json().get('data', {}) or {}
        reportes = []
        for r in (d.get('reports') or [])[:10]:
            reportes.append({
                "fecha": (r.get('reportedAt') or '')[:19],
                "categorias": r.get('categories') or [],
                "comentario": re.sub(r"\s+", " ", r.get('comment') or '')[:220],
            })
        total = d.get('totalReports', 0) or 0
        return {
            "status": "ok",
            "ip": ip,
            "abuse_score": d.get('abuseConfidenceScore', 0),
            "total_reports": total,
            "distinct_reporters": d.get('numDistinctUsers', 0),
            "last_reported": (d.get('lastReportedAt') or '')[:19],
            "country": d.get('countryCode', 'N/A'),
            "isp": d.get('isp', ''),
            "reportada_como_atacante": total > 0,
            "reports": reportes,
        }

    @_fuente
    def query_abuseipdb(self) -> Dict:
        if not self.abuseipdb_api_key:
            return {"status": "no_api_key", "message": "Configurar ABUSEIPDB_API_KEY en .env"}
        if not self.ip_address:
            return {"status": "error", "message": "No hay IP para consultar"}
        print(f"[*] AbuseIPDB: consultando reputación de {self.ip_address}")
        try:
            res = self._abuseipdb_check(self.ip_address)
            if res.get("error_type") == "invalid_key":
                print("   ⚠️ AbuseIPDB: Clave API inválida o no autorizada.")
            elif res.get("error_type") == "quota_exceeded":
                print("   ⚠️ AbuseIPDB: Cuota agotada (1000 consultas/día).")
            return res
        except Exception as e:
            return {"status": "error", "message": motivo_de_red(e, 300)}

    def query_abuseipdb_ips(self, ips, max_ips: int = 40) -> Dict:
        """Reputación de TODAS las IPs propias, no solo la del apex.

        Mirar solo la IP del dominio raíz deja sin vigilar el resto de máquinas. El plan
        gratuito da 1000 consultas/día: 40 IPs por dominio caben de sobra.
        """
        self.abuse_sin_consultar: Dict[str, str] = {}      # {ip: motivo}
        if not self.abuseipdb_api_key:
            return {}
        out: Dict[str, Dict] = {}
        ips = list(dict.fromkeys(ips))
        self.abuse_sin_consultar = {ip: f"tope de {max_ips} IPs por dominio" for ip in ips[max_ips:]}
        parada = ""
        for ip in ips[:max_ips]:
            if parada:
                self.abuse_sin_consultar[ip] = parada
                continue
            try:
                res = self._abuseipdb_check(ip)
            except Exception as e:  # noqa: BLE001
                res = {"status": "error", "message": motivo_de_red(e, 200)}
            if res.get("status") == "ok":
                out[ip] = res
                continue
            motivo = str(res.get("message") or f"HTTP {res.get('code')}")
            self.abuse_sin_consultar[ip] = motivo
            if res.get("error_type") in ("invalid_key", "quota_exceeded"):
                parada = motivo
        return out

    def ampliar_abuseipdb(self, ab: Dict, inventario: Dict) -> Dict:
        """Añade a la ficha del apex la reputación de todas las IPs propias del
        inventario (`ips`), cuáles tienen denuncias (`atacantes`) y qué nombres
        viven en cada una. Modifica y devuelve `ab`.

        Ojo: en `ips` se guarda una COPIA de la ficha del apex. Guardar `ab`
        dentro de sí mismo crea una referencia circular y el informe no se
        puede escribir en JSON.

        Las que no se pudieron consultar quedan en `ips_sin_consultar` con el
        motivo: no son IPs limpias. Que falle la del apex (o que no resuelva) no
        impide mirar las demás.
        """
        import ipaddress
        if not isinstance(ab, dict):
            return {}
        if ab.get("status") != "ok" and (ab.get("status") != "error"
                                         or ab.get("error_type") in ("invalid_key", "quota_exceeded")):
            return ab
        ips_propias, hosts_ip = [], {}
        for a in (inventario or {}).get("activos") or []:
            if not isinstance(a, dict):
                continue
            for ip in a.get("ips") or []:
                hosts_ip.setdefault(ip, []).append(a.get("host"))
                if a.get("es_tercero") or a.get("tras_cdn"):
                    continue
                try:
                    if ipaddress.ip_address(ip).is_global and ip not in ips_propias:
                        ips_propias.append(ip)
                except ValueError:
                    continue
        otras = [ip for ip in ips_propias if ip != ab.get("ip")]
        apex = {ab["ip"]: dict(ab)} if ab.get("status") == "ok" and ab.get("ip") else {}
        if not apex and not otras:
            return ab
        por_ip = {**apex, **self.query_abuseipdb_ips(otras)}
        for ip, r in por_ip.items():
            r["hosts"] = sorted(h for h in hosts_ip.get(ip, []) if h)[:8]
        ab["ips_consultadas"] = len(por_ip)
        ab["ips"] = por_ip
        ab["atacantes"] = sorted((r for r in por_ip.values() if r.get("reportada_como_atacante")),
                                 key=lambda r: -r.get("abuse_score", 0))
        sin = dict(getattr(self, "abuse_sin_consultar", None) or {})
        if not apex and self.ip_address not in por_ip:
            sin[self.ip_address or self.domain] = str(ab.get("message") or "sin respuesta")
        ab["ips_sin_consultar"] = sin
        ab["consulta"] = estado.por_cobertura(len(por_ip), len(por_ip) + len(sin), next(iter(sin.values()), ""))
        return ab

    # ---------- API 10: GITHUB ----------
    @_fuente
    def query_github(self) -> Dict:
        """Menciones del dominio en código público AJENO.

        El token ve los repositorios de la organización: sin excluirla, casi todo
        lo que sale es nuestro propio código (que ya lee codigo_org.py). Las listas
        masivas de dominios se cuentan aparte: que nos nombren no dice nada.
        """
        if not self.github_token:
            # La búsqueda de código exige autenticarse: sin token no hay consulta.
            return {"status": "no_api_key", "message": "Configurar GITHUB_TOKEN en .env"}
        print(f"[*] GitHub: buscando menciones de {self.domain}")
        org = os.getenv("GITHUB_ORG", "").strip().lower()
        q = f'"{self.domain}"' + (f" -org:{org}" if org else "")
        headers = {"Accept": "application/vnd.github.text-match+json", "X-GitHub-Api-Version": "2022-11-28",
                   "Authorization": f"Bearer {self.github_token}"}
        for intento in (1, 2):
            response = self.session.get("https://api.github.com/search/code", headers=headers,
                                        params={"q": q, "per_page": 30}, timeout=20)
            limitado = response.status_code == 429 or (
                response.status_code == 403 and "rate limit" in response.text.lower())
            if not limitado or intento == 2:
                break
            # Son 10 búsquedas por minuto y la vigilancia usa el mismo token: se
            # espera una vez a que se abra la ventana siguiente.
            reinicio = float(response.headers.get("x-ratelimit-reset") or 0)
            espera = float(response.headers.get("retry-after") or (reinicio - time.time() if reinicio else 60))
            if espera > 90:
                break
            time.sleep(max(espera, 1) + 1)
        if limitado:
            print("   ⚠️ GitHub: límite de consultas excedido.")
            return {"status": "error", "error_type": "quota_exceeded", "message": "Límite de GitHub excedido. Espera unos minutos."}
        if response.status_code == 401:
            return {"status": "error", "error_type": "invalid_key", "message": "Token de GitHub inválido o caducado"}
        if response.status_code != 200:
            return {"status": "error", "code": response.status_code,
                    "message": f"HTTP {response.status_code} en la búsqueda de código de GitHub"}
        data = response.json()
        items, listados = [], 0
        for i in data.get('items') or []:
            repo = (i.get('repository') or {}).get('full_name', '')
            if org and repo.lower().startswith(org + "/"):
                continue
            if _es_listado([m.get("fragment", "") for m in i.get("text_matches") or []]):
                listados += 1
                continue
            items.append({"repo": repo, "path": i.get('path', ''), "url": i.get('html_url', '')})
        total = int(data.get('total_count') or 0)
        res = {
            "status": "ok",
            "total_count": total,
            "items": items[:5],
            "listados_de_dominios": listados,          # entre los 30 primeros resultados
            "excluye_org": bool(org),
        }
        if data.get("incomplete_results"):
            res["consulta"] = estado.consulta(estado.PARCIAL, "GitHub cortó la búsqueda antes de terminar")
        return res

    # ---------- API 11: GITLAB ----------
    @_fuente
    def query_gitlab(self) -> Dict:
        print(f"[*] GitLab: buscando menciones de {self.domain}")
        url = f"https://gitlab.com/api/v4/search?scope=projects&search={self.domain}"
        headers = {}
        if self.gitlab_token:
            headers["PRIVATE-TOKEN"] = self.gitlab_token
        try:
            response = self.session.get(url, headers=headers, timeout=15)
            if response.status_code == 200:
                data = response.json()
                return {
                    "status": "ok",
                    # La página trae 20 como mucho; el total va en la cabecera.
                    "total_count": max(int(response.headers.get("x-total") or 0), len(data)),
                    "items": [{"name": p['name'], "path": p['path_with_namespace']} for p in data[:5]]
                }
            elif response.status_code == 429:
                print("   ⚠️ GitLab: Límite de consultas excedido.")
                return {"status": "error", "error_type": "quota_exceeded", "message": "Límite de GitLab. Espera unos minutos."}
            elif response.status_code in (401, 403):
                if not self.gitlab_token:
                    return {"status": "no_api_key", "message": "GitLab requiere token para buscar. Configura GITLAB_TOKEN en .env"}
                print("   ⚠️ GitLab: Token inválido o no autorizado.")
                return {"status": "error", "error_type": "invalid_key", "message": "Token de GitLab inválido. Renueva GITLAB_TOKEN en .env"}
            return {"status": "error", "code": response.status_code}
        except Exception as e:
            return {"status": "error", "message": motivo_de_red(e, 300)}

    # ---------- Ejecución completa ----------
    def run_all(self) -> Dict:
        log.info("   [*] Consultando 12 APIs de threat intelligence en paralelo...")

        # Todas las APIs se consultan EN PARALELO (independientes entre sí).
        api_tasks = {
            "virustotal": self.query_virustotal,
            "shodan": self.query_shodan,
            "shodan_domain": self.query_shodan_domain,
            "censys": self.query_censys,
            "alienvault": self.query_alienvault,
            "ipinfo": self.query_ipinfo,
            "ipdata": self.query_ipdata,
            "hunter": self.query_hunter,
            "urlscan": self.query_urlscan,
            "abuseipdb": self.query_abuseipdb,
            "github": self.query_github,
            "gitlab": self.query_gitlab,
        }
        results = run_named_parallel(api_tasks, max_workers=len(api_tasks),
                                     timeout=_entero("THREAT_INTEL_TIMEOUT", _TIMEOUT_FASE))
        for nombre, res in results.items():
            if isinstance(res, dict) and res.get("status") == "timeout":
                res.update(status="error", error_type="timeout")
            results[nombre] = _con_consulta(res)
        results["domain"] = self.domain
        results["ip_address"] = self.ip_address
        results["subdomains_from_virustotal"] = self.subdomains_from_vt
        # Almacenar en el objeto para posible uso posterior
        self.results = results
        return results


# Ejemplo de uso rápido (opcional)
if __name__ == "__main__":
    # Reemplaza con un dominio real para probar
    ti = ThreatIntel("example.com")
    all_data = ti.run_all()
    print("\n[+] Resultados completados.")