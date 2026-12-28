#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Netlas: servicios vistos desde Internet, por nombre y por certificado.

Netlas rastrea todo el IPv4 y guarda la RESPUESTA de cada servicio (título,
cabeceras, certificado, tecnologías). Nos sirve para dos cosas que el DNS no da:

  1. Descubrir máquinas nuestras que no están en ningún DNS: cualquier servicio
     que presente un certificado de *.ejemplo.com es nuestro, aunque se publique
     por IP (certificate.subject.common_name / certificate.names).
  2. Enriquecer cada IP propia con la ficha de host (/api/host/{ip}/): puertos,
     software identificado y, en planes de pago, indicadores de compromiso.

LÍMITES del plan Community: 50 peticiones/día y una bolsa mensual de "coins".
Por eso: tope de peticiones por ejecución (NETLAS_MAX_REQUESTS, def. 10), caché
diaria de cada consulta y parada en seco ante 402/429. El descubrimiento por
dominio (/api/domains/) lo hacen ya discovery.py y subfinder: aquí no se repite.
"""

import datetime as _dt
import hashlib
import json
import os
import re
import time
from typing import Dict, List, Optional, Sequence

from . import estado
from .utils import escribir_atomico, get_logger, make_session, ocultar_secretos

log = get_logger()

API = "https://app.netlas.io/api"


class Netlas:
    def __init__(self, api_key: str, cache_dir: str = "outputs/.netlas_cache",
                 max_requests: Optional[int] = None):
        self.api_key = (api_key or "").strip()
        self.cache_dir = cache_dir
        self.max_requests = int(os.getenv("NETLAS_MAX_REQUESTS", "10")) if max_requests is None else int(max_requests)
        self.max_pages = int(os.getenv("NETLAS_MAX_PAGES", "2"))
        self.max_hosts = int(os.getenv("NETLAS_MAX_HOSTS", "6"))
        # Sin reintentos automáticos: cada uno gasta cuota sin que se cuente aquí, y
        # con un 429 esperaría lo que pidiera el servidor. Los reintentos van a mano.
        self.session = make_session(retries=0)
        self.requests_made = 0
        self.from_cache = 0
        self.parado = ""  # motivo por el que se dejó de consultar
        self.no_permitidas: List[str] = []  # consultas que el plan no permite (403)
        self.errores: List[str] = []        # consultas que fallaron (red, 5xx, respuesta ilegible)
        self.truncadas: List[str] = []      # búsquedas con más páginas de las que se leyeron
        self.consulta_hosts: Dict = estado.consulta(estado.OMITIDO, "no se pidieron fichas de IP")
        os.makedirs(cache_dir, exist_ok=True)

    # ---------- transporte con caché diaria y presupuesto ----------
    def _get(self, path: str, params: Dict = None) -> Optional[Dict]:
        reintento = bool((params or {}).get("_reintento"))
        params = {k: v for k, v in (params or {}).items() if k != "_reintento"}
        clave = hashlib.sha1(f"{path}|{json.dumps(params, sort_keys=True)}".encode()).hexdigest()[:16]
        ruta = os.path.join(self.cache_dir, f"{_dt.date.today():%Y%m%d}_{clave}.json")
        if os.path.isfile(ruta):
            try:
                with open(ruta, encoding="utf-8") as fh:
                    data = json.load(fh)
                if isinstance(data, dict) and data.get("_no_permitida"):
                    # Ya se supo hoy que el plan no permite esta consulta: no se repite.
                    self.no_permitidas.append(data["_no_permitida"])
                    return None
                self.from_cache += 1
                return data
            except (OSError, json.JSONDecodeError):
                pass
        if self.parado:
            return None
        if self.requests_made >= self.max_requests:
            self.parado = f"tope de {self.max_requests} peticiones por ejecución"
            log.info(f"    [i] Netlas: {self.parado}")
            return None
        self.requests_made += 1       # también cuenta la que falla: pudo llegar al servidor
        try:
            r = self.session.get(f"{API}{path}", params=params,
                                 headers={"X-API-Key": self.api_key, "Accept": "application/json"}, timeout=30)
        except Exception as e:  # noqa: BLE001
            return self._fallo(path, params, reintento, type(e).__name__, ocultar_secretos(e))
        if r.status_code == 200:
            try:
                data = r.json()
            except ValueError:
                data = None
            if not isinstance(data, dict):
                self.errores.append(f"{path}: respuesta ilegible")
                return None
            self._guardar(ruta, data)
            return data
        if r.status_code == 402:
            self.parado = "sin coins en el plan (HTTP 402)"
        elif r.status_code == 429:
            # Ráfaga: se espera lo que pida el servidor (máx. 8 s) y se reintenta UNA vez.
            try:
                espera = min(float(r.headers.get("Retry-After", "3") or 3), 8.0)
            except ValueError:
                espera = 3.0
            if not reintento:
                time.sleep(espera)
                return self._get(path, dict(params, _reintento=1))
            self.parado = "límite de peticiones por minuto (HTTP 429)"
        elif r.status_code == 401:
            self.parado = "clave rechazada (HTTP 401): revisa NETLAS_API_KEY"
        elif r.status_code == 403:
            # Consulta no permitida en el plan (p. ej. campos de certificado en
            # Community): se descarta ESA consulta, no el módulo entero.
            self.no_permitidas.append(params.get("q") or path)
            log.info(f"    [i] Netlas: consulta no permitida en el plan (HTTP 403): {params.get('q') or path}")
            self._guardar(ruta, {"_no_permitida": params.get("q") or path})
            return None
        elif r.status_code >= 500:
            return self._fallo(path, params, reintento, f"HTTP {r.status_code}")
        elif r.status_code == 404 and path.startswith("/host/"):
            # Netlas no tiene ficha de esa IP: es una respuesta, no un fallo.
            self._guardar(ruta, {"_sin_ficha": True})
            return {"_sin_ficha": True}
        else:
            self.errores.append(f"{path}: HTTP {r.status_code}")
            log.debug(f"    [!] Netlas {path}: HTTP {r.status_code} {ocultar_secretos(r.text[:120])}")
            return None
        log.warning(f"    [!] Netlas: {self.parado}")
        return None

    def _fallo(self, path: str, params: Dict, reintento: bool, motivo: str, detalle: str = "") -> Optional[Dict]:
        """Error pasajero: un reintento, y si vuelve a fallar se apunta (no es «0 resultados»)."""
        log.debug(f"    [!] Netlas {path}: {motivo} {detalle}")
        if not reintento:
            time.sleep(2)
            return self._get(path, dict(params, _reintento=1))
        self.errores.append(f"{path}: {motivo}")
        return None

    @staticmethod
    def _guardar(ruta: str, data: Dict) -> None:
        try:
            escribir_atomico(ruta, json.dumps(data, ensure_ascii=False))
        except OSError as e:
            log.debug(f"    [!] Netlas: no se pudo guardar la caché ({e})")

    # ---------- endpoints ----------
    def cuenta(self) -> Dict:
        """Plan y saldo. No gasta coins; cuenta como petición."""
        d = self._get("/users/current/") or {}
        plan = (d.get("plan") or {}).get("name", "") if isinstance(d.get("plan"), dict) else ""
        saldo = {}

        def _walk(obj, prefijo=""):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    kl = k.lower()
                    if isinstance(v, (int, float)) and any(t in kl for t in ("coin", "request", "limit")):
                        saldo[(prefijo + k)[:48]] = v
                    _walk(v, prefijo + k + ".")
        _walk(d)
        return {"plan": plan, "saldo": saldo, "proximo_reset": (d.get("api_key") or {}).get("next_time_coins_will_be_updated", "")}

    def _buscar(self, query: str) -> Optional[List[Dict]]:
        """Resultados de una búsqueda, o None si no llegó a responder ni una página."""
        items: Optional[List[Dict]] = None
        for pagina in range(self.max_pages):
            d = self._get("/responses/", {"q": query, "start": pagina * 20, "source_type": "include"})
            if d is None:
                if items is not None:
                    self.truncadas.append(query)     # había más y no se pudo leer
                break
            lote = d.get("items", []) or []
            items = (items or []) + lote
            if len(lote) < 20:
                break
        else:
            if items:
                self.truncadas.append(query)
        return items

    @staticmethod
    def _servicio(item: Dict) -> Dict:
        d = item.get("data", {}) or {}
        http = d.get("http") or {}
        cert = d.get("certificate") or {}
        subj = cert.get("subject") or {}
        cn = subj.get("common_name")
        cn = cn[0] if isinstance(cn, list) and cn else (cn or "")
        names = cert.get("names") or []
        whois = d.get("whois") or {}
        asn = (whois.get("asn") or {}) if isinstance(whois.get("asn"), dict) else {}
        net = (whois.get("net") or {}) if isinstance(whois.get("net"), dict) else {}
        def _txt(v):
            if isinstance(v, (list, tuple)):
                return ", ".join(str(x) for x in v[:3])
            return "" if v is None else str(v)
        return {
            "ip": _txt(d.get("ip", "")), "port": d.get("port"), "protocolo": _txt(d.get("protocol") or d.get("prot7", "")),
            "host": _txt(d.get("host")).lower(), "uri": _txt(d.get("uri")),
            "titulo": _txt(http.get("title"))[:80], "status": http.get("status_code"),
            "cert_cn": _txt(cn), "cert_names": [n for n in names if isinstance(n, str)][:20],
            "tags": [str(t.get("name", "")) for t in (d.get("tag") or []) if isinstance(t, dict)][:10],
            "pais": _txt((d.get("geo") or {}).get("country")), "isp": _txt(d.get("isp")),
            "asn": _txt(asn.get("number")), "organizacion": _txt(net.get("organization") or asn.get("name")),
            "fecha": _txt(d.get("scan_date"))[:10],
        }

    def run_descubrimiento(self, domain: str, dominios_propios: Sequence[str] = ()) -> Dict:
        """Servicios que Netlas asocia al dominio por nombre o por certificado."""
        if not self.api_key:
            return {"status": "no_api_key", "message": "NETLAS_API_KEY vacía"}
        propios = sorted({domain.lower(), *[d.lower() for d in dominios_propios if d]})
        log.info(f"[*] Netlas: servicios de {domain} por nombre y por certificado "
                 f"(tope {self.max_requests} peticiones, caché diaria)")
        consultas = {
            "por_nombre": f"host:*.{domain}",
            "por_certificado": f"certificate.subject.common_name:*.{domain}",
        }
        servicios: Dict[tuple, Dict] = {}
        por_consulta = {}
        respondidas = 0
        for etiqueta, q in consultas.items():
            encontrados = self._buscar(q)
            respondidas += encontrados is not None
            lote = [self._servicio(it) for it in encontrados or []]
            por_consulta[etiqueta] = len(lote)
            for s in lote:
                servicios.setdefault((s["ip"], s["port"], s["host"]), s)["fuentes"] = sorted(
                    set(servicios.get((s["ip"], s["port"], s["host"]), {}).get("fuentes", [])) | {etiqueta})
        lista = sorted(servicios.values(), key=lambda s: (s["ip"], s["port"] or 0, s["host"]))

        def _propio(h: str) -> bool:
            return any(h == d or h.endswith("." + d) for d in propios)
        nombres = set()
        for s in lista:
            if s["host"] and _propio(s["host"]):
                nombres.add(s["host"])
            for n in s["cert_names"]:
                n = n.lower().strip(".")
                if not n.startswith("*.") and _propio(n):
                    nombres.add(n)
        # Servicios publicados por IP (sin nombre) que presentan nuestro cert:
        # máquinas nuestras fuera del DNS.
        sin_nombre = [s for s in lista if not s["host"] or not _propio(s["host"])]
        motivos = []
        if self.no_permitidas:
            motivos.append(f"el plan no permite {len(set(self.no_permitidas))} de las consultas (HTTP 403)")
        if self.truncadas:
            motivos.append(f"hay más resultados de los leídos (NETLAS_MAX_PAGES={self.max_pages})")
        if self.parado:
            motivos.append(self.parado)
        if self.errores:
            motivos.append("; ".join(dict.fromkeys(self.errores)))
        consulta = estado.por_cobertura(respondidas, len(consultas), "; ".join(motivos))
        if motivos and consulta["estado"] == estado.OK:
            consulta = estado.consulta(estado.PARCIAL, "; ".join(motivos), respondidas, len(consultas))
        # Que no respondiera ninguna no es «0 servicios». Si fue solo por el plan, el
        # módulo sigue valiendo para las fichas de IP y se mantiene el «success».
        fallida = respondidas == 0 and bool(self.parado or self.errores)
        out = {"status": "error" if fallida else "success", "message": "; ".join(motivos) if fallida else "",
               "consulta": consulta, "domain": domain, "servicios": lista, "nombres": sorted(nombres),
               "ips": sorted({s["ip"] for s in lista if s["ip"]}),
               "servicios_sin_nombre": sin_nombre, "por_consulta": por_consulta,
               "peticiones": self.requests_made, "desde_cache": self.from_cache, "parado": self.parado,
               "no_permitidas": list(self.no_permitidas),
               "hosts": []}
        if fallida:
            log.warning(f"    [!] Netlas: ninguna consulta respondió ({out['message']}): sin comprobar, no «0 servicios»")
            return out
        log.info(f"    [+] Netlas: {len(lista)} servicio(s) en {len(out['ips'])} IP(s) · "
                 f"{len(nombres)} nombre(s) propios · {len(sin_nombre)} servicio(s) por IP/sin nombre propio"
                 + (f" · parado: {self.parado}" if self.parado else ""))
        return out

    def host(self, ip: str) -> Optional[Dict]:
        """Ficha de una IP. {} = Netlas no la conoce; None = no se pudo consultar."""
        d = self._get(f"/host/{ip}/")
        if d is None:
            return None
        if not d or d.get("_sin_ficha"):
            return {}
        software = []
        for sw in d.get("software") or []:
            tags = [t.get("fullname") or t.get("name", "") for t in (sw.get("tag") or []) if isinstance(t, dict)]
            if tags:
                software.append({"uri": sw.get("uri", ""), "tags": tags[:8]})
        ioc = d.get("ioc")
        ptr = d.get("ptr") or ""
        if isinstance(ptr, list):
            ptr = ", ".join(str(x) for x in ptr[:3])
        return {
            "ip": ip, "ptr": str(ptr),
            "puertos": sorted({int(p["port"]) for p in (d.get("ports") or []) if isinstance(p, dict) and p.get("port")}),
            "servicios": [{"port": p.get("port"), "protocolo": p.get("protocol", "")} for p in (d.get("ports") or []) if isinstance(p, dict)],
            "software": software,
            "dominios": (d.get("domains") or [])[:30], "dominios_total": d.get("domains_count", 0),
            "organizacion": (d.get("organization") or d.get("whois", {}).get("net", {}).get("organization", "")) if isinstance(d.get("whois"), dict) else d.get("organization", ""),
            "ioc": ioc if isinstance(ioc, (list, dict)) else "",
            "ioc_no_disponible": isinstance(ioc, str) and "subscription" in ioc.lower(),
        }

    def run_ips(self, ips: Sequence[str]) -> List[Dict]:
        """Ficha de host de las IPs propias, hasta max_hosts por ejecución.

        Con más IPs que cupo, se piden primero las que hace más tiempo que no se
        miran: con el orden fijo, las últimas no se consultaban nunca. En
        `self.consulta_hosts` queda cuántas se han mirado de cuántas.
        """
        if not self.api_key:
            self.consulta_hosts = estado.consulta(estado.NO_CONFIGURADO, "NETLAS_API_KEY vacía")
            return []
        ips = [ip for ip in dict.fromkeys(ips) if ip and ":" not in ip]
        registro = os.path.join(self.cache_dir, "ultima_ficha.json")
        try:
            with open(registro, encoding="utf-8") as fh:
                vistas = json.load(fh)
            vistas = vistas if isinstance(vistas, dict) else {}
        except (OSError, ValueError):
            vistas = {}
        hoy = _dt.date.today().isoformat()
        # Primero las de hoy (están en caché, no gastan) y luego de la más antigua a la más reciente.
        orden = sorted(ips, key=lambda ip: (vistas.get(ip) != hoy, str(vistas.get(ip, ""))))
        fichas, consultadas = [], 0
        for ip in orden[: self.max_hosts]:
            f = self.host(ip)
            if f is not None:
                consultadas += 1
                vistas[ip] = hoy
                if f:
                    fichas.append(f)
            if self.parado:
                break
        self._guardar(registro, vistas)
        motivo = self.parado or (f"tope de {self.max_hosts} IP(s) por ejecución (NETLAS_MAX_HOSTS); se van rotando"
                                 if len(ips) > self.max_hosts else "; ".join(dict.fromkeys(self.errores)))
        self.consulta_hosts = estado.por_cobertura(consultadas, len(ips), motivo)
        log.info(f"    [+] Netlas: ficha de {len(fichas)} IP(s) · miradas {consultadas} de {len(ips)} propias"
                 + (f" ({motivo})" if motivo and consultadas < len(ips) else "")
                 + f" · peticiones totales {self.requests_made}, desde caché {self.from_cache}")
        return fichas


def puertos_por_ip(resultado: Optional[Dict]) -> Dict[str, Dict[int, List[str]]]:
    """{ip: {puerto: ["Netlas (fecha)"]}} de un resultado de Netlas, para que el inventario los compruebe."""
    out: Dict[str, Dict[int, List[str]]] = {}
    if not isinstance(resultado, dict):
        return out

    def _anota(ip, puerto, fuente: str) -> None:
        try:
            puerto = int(puerto)
        except (TypeError, ValueError):
            return
        if ip and 0 < puerto < 65536:
            fuentes = out.setdefault(str(ip), {}).setdefault(puerto, [])
            if not fuentes:
                fuentes.append(fuente)

    for s in resultado.get("servicios") or []:
        _anota(s.get("ip"), s.get("port"), "Netlas" + (f" ({s['fecha']})" if s.get("fecha") else ""))
    for h in resultado.get("hosts") or []:
        for p in h.get("puertos") or []:
            _anota(h.get("ip"), p, "Netlas")
    return out
