#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
BeVigil (CloudSEK): lo que las apps móviles publicadas cuentan de nosotros.

BeVigil descompila millones de APK y extrae de cada una los hosts, URLs, APIs
REST, buckets S3, IPs, proyectos Firebase y correos que lleva dentro. Para una
empresa con app propia es una fuente única: los backends a los que habla la app
(API, pagos, mensajería) no salen en CT logs ni en DNS pasivo.

Endpoints (todos GET, cabecera X-Access-Token):
  /api/{dominio}/apps/            → apps que referencian el dominio
  /api/{paquete}/all-assets/      → todo lo extraído de esa APK
  /api/{dominio}/subdomains/      → subdominios vistos en apps
  /api/{dominio}/urls/            → URLs del dominio vistas en apps

CRÉDITOS. El plan gratuito da 50 créditos/mes y cada llamada gasta uno. Por eso:
  · cada respuesta se guarda en caché BEVIGIL_CACHE_DAYS días (def. 30): repetir
    el escaneo no vuelve a pagar;
  · hay un tope por ejecución (BEVIGIL_MAX_CREDITS, def. 4) y se prioriza lo que
    nadie más da (apps → activos de la app → subdominios → URLs);
  · un 402 (sin créditos) para en seco y se informa, no se reintenta.

Lo que no se pudo preguntar (tope, 402, error de red) se cuenta aparte en la
clave «consulta»: un «0 apps» solo significa cero si la consulta se hizo.
"""

import ipaddress
import json
import os
import re
import time
from typing import Dict, List, Optional, Sequence

from . import estado
from .utils import escribir_atomico, get_logger, make_session, ocultar_secretos

log = get_logger()

API = "https://osint.bevigil.com/api"
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _ip_publica(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False  # «1.2.3.400» o un número de versión


class BeVigil:
    def __init__(self, domain: str, api_key: str, cache_dir: str = "outputs/.bevigil_cache",
                 max_credits: Optional[int] = None, dominios_propios: Sequence[str] = ()):
        self.domain = domain.lower().strip(".")
        self.api_key = (api_key or "").strip()
        self.cache_dir = cache_dir
        self.cache_days = int(os.getenv("BEVIGIL_CACHE_DAYS") or 30)
        self.max_credits = int(os.getenv("BEVIGIL_MAX_CREDITS") or 4) if max_credits is None else int(max_credits)
        self.max_apps = int(os.getenv("BEVIGIL_MAX_APPS") or 2)
        self.propios = sorted({self.domain, *[d.lower().strip(".") for d in dominios_propios if d]})
        self.session = make_session()
        self.spent = 0
        self.from_cache = 0
        self.sin_creditos = False
        self.error = ""
        # Consultas previstas y consultas con respuesta (de la API o de la caché).
        self.previstas = 0
        self.hechas = 0
        self.fallos: List[str] = []
        os.makedirs(cache_dir, exist_ok=True)

    # ---------- transporte con caché y presupuesto ----------
    def _cache_path(self, key: str) -> str:
        return os.path.join(self.cache_dir, re.sub(r"[^A-Za-z0-9_.-]", "_", key) + ".json")

    def _no_hecha(self, path: str, motivo: str) -> None:
        self.fallos.append(f"{path.strip('/').split('/')[-1]}: {motivo}")
        return None

    def _get(self, path: str, key: str) -> Optional[Dict]:
        """Respuesta de la API o de la caché. None = no se pudo consultar; {} = no hay datos."""
        self.previstas += 1
        ruta = self._cache_path(key)
        if os.path.isfile(ruta):
            edad_dias = (time.time() - os.path.getmtime(ruta)) / 86400
            if edad_dias <= self.cache_days:
                try:
                    with open(ruta, encoding="utf-8") as fh:
                        data = json.load(fh)
                    if isinstance(data, dict):
                        self.from_cache += 1
                        self.hechas += 1
                        return data
                except (OSError, ValueError):
                    pass  # caché dañada: se vuelve a pedir
        if self.sin_creditos:
            return self._no_hecha(path, "sin créditos este mes (HTTP 402)")
        if self.error:
            return self._no_hecha(path, self.error)
        if self.spent >= self.max_credits:
            log.info(f"    [i] BeVigil: tope de {self.max_credits} crédito(s) por ejecución alcanzado; "
                     f"{path} queda para otro día")
            return self._no_hecha(path, f"tope de {self.max_credits} crédito(s) por ejecución")
        try:
            r = self.session.get(f"{API}{path}", headers={"X-Access-Token": self.api_key}, timeout=30)
        except Exception as e:  # noqa: BLE001
            log.debug(f"    [!] BeVigil {path}: {ocultar_secretos(e)}")
            return self._no_hecha(path, f"sin conexión ({type(e).__name__})")
        if r.status_code == 200:
            self.spent += 1
            try:
                data = r.json()
            except ValueError:
                data = None
            if not isinstance(data, dict):
                return self._no_hecha(path, "respuesta ilegible")
            self.hechas += 1
            try:
                escribir_atomico(ruta, json.dumps(data, ensure_ascii=False))
            except OSError as e:
                log.debug(f"    [!] BeVigil: no se pudo guardar la caché: {e}")
            return data
        if r.status_code == 404:
            log.debug(f"    [i] BeVigil {path}: sin datos (404)")
            self.hechas += 1
            return {}
        if r.status_code == 402:
            self.sin_creditos = True
            log.warning("    [!] BeVigil: sin créditos este mes (HTTP 402). Se para para no insistir.")
            return self._no_hecha(path, "sin créditos este mes (HTTP 402)")
        if r.status_code == 401:
            self.error = "clave inválida o caducada (HTTP 401)"
            log.warning(f"    [!] BeVigil: {self.error} → revisa BEVIGIL_API_KEY")
        elif r.status_code == 429:
            self.error = "límite de peticiones por minuto (HTTP 429)"
        else:
            log.debug(f"    [!] BeVigil {path}: HTTP {r.status_code}")
        return self._no_hecha(path, self.error or f"HTTP {r.status_code}")

    # ---------- endpoints ----------
    def apps(self) -> List[Dict]:
        d = self._get(f"/{self.domain}/apps/", f"{self.domain}__apps") or {}
        return [p for p in d.get("packages") or [] if isinstance(p, dict) and p.get("package_id")]

    def all_assets(self, package_id: str) -> Dict:
        d = self._get(f"/{package_id}/all-assets/", f"pkg__{package_id}__all-assets") or {}
        # La API entrega los datos bajo «assets». Antes se buscaban bajo «host»: las
        # respuestas llegaban llenas y el informe decía «0 hosts, 0 API».
        for clave in ("assets", "host"):
            if isinstance(d.get(clave), dict):
                d = d[clave]
                break
        # Los nombres de los campos han cambiado de forma («AWS URL» → «aws_url»).
        return {re.sub(r"\W+", "_", str(k)).strip("_").lower(): v for k, v in d.items() if isinstance(v, list)}

    def subdomains(self) -> List[str]:
        d = self._get(f"/{self.domain}/subdomains/", f"{self.domain}__subdomains") or {}
        return sorted({s.lower().strip(".") for s in d.get("subdomains") or [] if isinstance(s, str)})

    def urls(self) -> List[str]:
        d = self._get(f"/{self.domain}/urls/", f"{self.domain}__urls") or {}
        return sorted({u for u in d.get("urls") or [] if isinstance(u, str)})

    def _es_app_propia(self, paquete: Dict) -> bool:
        """App de la casa: declarada en BEVIGIL_PACKAGES o con nuestra marca en su id."""
        if paquete.get("declarada"):
            return True
        marcas = set()
        for dominio in self.propios:
            partes = dominio.split(".")[:-1]
            while partes and partes[-1] in ("com", "co", "org", "net", "gob", "gov", "edu"):
                partes.pop()  # acme.com.mx → «acme», no «com»
            if partes:
                marcas.add(re.sub(r"[^a-z0-9]", "", partes[-1]))
        return bool(marcas & set(str(paquete.get("package_id", "")).lower().split(".")))

    def _menciona_propio(self, texto: str) -> bool:
        return any(re.search(r"(?<![a-z0-9-])" + re.escape(d) + r"(?![a-z0-9-]|\.[a-z0-9])", texto.lower())
                   for d in self.propios)

    # ---------- orquestación ----------
    def _es_propio(self, host: str) -> bool:
        h = host.lower().strip(".")
        return any(h == d or h.endswith("." + d) for d in self.propios)

    def run_all(self) -> Dict:
        if not self.api_key:
            return {"status": "no_api_key", "message": "BEVIGIL_API_KEY vacía",
                    "consulta": estado.consulta(estado.NO_CONFIGURADO, "falta BEVIGIL_API_KEY")}
        out: Dict = {"status": "success", "domain": self.domain, "apps": [], "subdomains": [], "urls": [],
                     "hosts_propios": [], "hosts_terceros": [], "rest_api": [], "s3_buckets": [], "ips": [],
                     "firebase": [], "emails": [], "aws_urls": [],
                     "creditos_gastados": 0, "desde_cache": 0, "presupuesto": self.max_credits,
                     "sin_creditos": False, "mensaje": ""}
        log.info(f"[*] BeVigil: apps móviles que hablan de {self.domain} "
                 f"(tope {self.max_credits} crédito(s), caché {self.cache_days} días)")
        propios, terceros, rest, s3, ips, fb, emails, aws = (set() for _ in range(8))
        # Apps que referencian el dominio + las que se declaren a mano en
        # BEVIGIL_PACKAGES (la app propia puede hablar con otro dominio y no
        # aparecer en /apps/ del que se analiza).
        todas = self.apps()
        paquetes = todas[: self.max_apps]
        recortes: List[str] = []
        if len(todas) > len(paquetes):
            recortes.append(f"{len(todas) - len(paquetes)} de {len(todas)} apps sin analizar (BEVIGIL_MAX_APPS)")
        vistos = {p["package_id"] for p in paquetes}
        for pkg_id in [x.strip() for x in os.getenv("BEVIGIL_PACKAGES", "").replace(";", ",").split(",") if x.strip()]:
            if pkg_id not in vistos:
                paquetes.append({"package_id": pkg_id, "app_name": "", "app_version": "", "declarada": True})
                vistos.add(pkg_id)
        for p in paquetes:
            pkg = p["package_id"]
            activos = self.all_assets(pkg)
            app = {"package_id": pkg, "app_name": p.get("app_name", ""), "app_version": p.get("app_version", ""),
                   "declarada": bool(p.get("declarada")),
                   "hosts": [], "rest_api": [], "urls": [], "s3": [], "ips": [], "firebase": [], "emails": []}
            propia = app["propia"] = self._es_app_propia(p)
            if activos:
                def campo(*claves):
                    return {v.strip() for c in claves for v in activos.get(c) or [] if isinstance(v, str) and v.strip()}

                de_aws = campo("aws_url", "s3_bucket", "s3_buckets")
                hosts = {h.lower().strip(".") for h in campo("host")}
                rest_app, urls_app, correos = campo("rest_api"), campo("url"), {e.lower() for e in campo("email") if "@" in e}
                # Las IP pueden venir en su campo o como un host más.
                en_ip = {m.group(0) for v in campo("ip_address_disclosure", "ip_address", "ip_url") | hosts
                         for m in [_IP_RE.search(v)] if m and _ip_publica(m.group(0))}
                hosts = {h for h in hosts if not _IP_RE.fullmatch(h.split(":")[0])}
                firebase = campo("firebase_url")
                if not propia:
                    # Una app AJENA que nos menciona (un mapa, un comparador) trae
                    # cientos de hosts y correos que no son nuestros: de ella solo
                    # interesa lo que lleve un dominio propio.
                    hosts = {h for h in hosts if self._es_propio(h)}
                    correos = {e for e in correos if self._es_propio(e.rsplit("@", 1)[-1])}
                    rest_app, urls_app, de_aws, firebase = (
                        {u for u in grupo if self._menciona_propio(u)}
                        for grupo in (rest_app, urls_app, de_aws, firebase))
                    en_ip = set()
                app["hosts"] = sorted(hosts)
                app["rest_api"] = sorted(rest_app)[:200]
                app["urls"] = sorted(urls_app)[:300]
                app["s3"] = sorted(u for u in de_aws if "s3" in u.lower())
                app["ips"] = sorted(en_ip)
                app["firebase"] = sorted(firebase)
                app["emails"] = sorted(correos)
                aws.update(de_aws)
                for nombre, valores, tope in (("API", rest_app, 200), ("URL", urls_app, 300)):
                    if len(valores) > tope:
                        recortes.append(f"{pkg}: solo se guardan {tope} de {len(valores)} {nombre}")
            for h in app["hosts"]:
                (propios if self._es_propio(h) else terceros).add(h)
            rest.update(app["rest_api"]); s3.update(app["s3"]); ips.update(app["ips"])
            fb.update(app["firebase"]); emails.update(app["emails"])
            out["apps"].append(app)
        out["subdomains"] = self.subdomains()
        propios.update(out["subdomains"])
        urls = self.urls()
        out["urls"] = urls[:300]
        for nombre, valores, tope in (("URL", urls, 300), ("API", rest, 200), ("URL de AWS", aws, 100)):
            if len(valores) > tope:
                recortes.append(f"solo se guardan {tope} de {len(valores)} {nombre}")
        out.update(hosts_propios=sorted(propios), hosts_terceros=sorted(terceros), rest_api=sorted(rest)[:200],
                   s3_buckets=sorted(s3), ips=sorted(ips), firebase=sorted(fb), emails=sorted(emails),
                   aws_urls=sorted(aws)[:100], creditos_gastados=self.spent, desde_cache=self.from_cache,
                   sin_creditos=self.sin_creditos)
        if self.error:
            out["status"] = "error" if not (out["apps"] or out["subdomains"]) else "success"
            out["mensaje"] = self.error
        elif self.sin_creditos:
            out["mensaje"] = "sin créditos este mes: resultados parciales (lo cacheado sigue valiendo)"
        elif self.fallos:
            out["mensaje"] = "resultados parciales: " + "; ".join(self.fallos[:3])
        if not self.hechas:
            out["status"] = "error"  # no se consultó nada: no es «0 apps»
        out["recortes"] = recortes
        out["consulta"] = estado.por_cobertura(self.hechas, self.previstas, "; ".join(self.fallos[:5]))
        if recortes and out["consulta"]["estado"] == estado.OK:
            out["consulta"] = estado.consulta(estado.PARCIAL, "; ".join(recortes), self.hechas, self.previstas)
        log.info(f"    [+] BeVigil: {len(out['apps'])} app(s), {len(out['hosts_propios'])} host(s) propios, "
                 f"{len(out['hosts_terceros'])} de terceros, {len(out['rest_api'])} API(s), {len(out['s3_buckets'])} S3, "
                 f"{len(out['ips'])} IP(s) · créditos gastados {self.spent}, desde caché {self.from_cache}"
                 + (f" · {out['mensaje']}" if out["mensaje"] else ""))
        return out
