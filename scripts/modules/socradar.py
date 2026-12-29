#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Módulo de integración con la plataforma SOCRadar (platform.socradar.com).

Aporta inteligencia de SOCRadar a la herramienta, priorizando lo que la cuenta
FREEMIUM puede usar SIN gastar créditos (verificado en vivo contra la API):

  ENDPOINTS GRATIS (estándar, ligados a tu company_id — 0 créditos):
    · License Overview      → plan, caducidad y SALDO de créditos.
    · ASM Digital Footprint → activos descubiertos de la empresa (dominios,
                              webs, IPs, registros DNS, tecnologías). ← lo más
                              valioso para "búsqueda de activos del dominio".
    · ASM Vulnerabilities   → vulnerabilidades de los activos.
    · Dark Web Monitoring   → hallazgos de dark web ligados a la company.
    · Incidents             → incidentes/alarmas abiertos.

  ENDPOINTS DE PAGO (consumen créditos — solo si spend_credits=True):
    · Identity Intelligence → credenciales/identidades filtradas (1 créd./req).
    · IoC Enrichment        → enriquecimiento de IOCs (1 créd./req).

NOTAS IMPORTANTES sobre la cuenta freemium:
  - La cuenta está ATADA a una empresa (company_id). ASM/Dark Web devuelven los
    activos de ESA empresa (la que contrató la licencia), no de un dominio arbitrario. Si se
    escanea otro dominio, estos datos siguen siendo los de la company licenciada.
  - Los créditos de "dark_web" en freemium suelen ser 0 → la API global
    'CTI Dark Web News' (/darkweb/news) NO está disponible; se usa en su lugar el
    Dark Web Monitoring ligado a la company, que SÍ es gratis.

Autenticación: header `api-key` (la mayoría) o `X-API-Key` (Source Code Leakage).
Rate limit: 1 request/segundo → se respeta con un throttle interno.

Parámetros de paginación (referencia OpenAPI de la plataforma): ASM v2 usa
`pageNumber` (empieza en 1) y `pageLimit` (máx. 100); el resto usa `page` y
`limit`. Un nombre equivocado NO da error: la API lo ignora y devuelve siempre la
primera página, así que cada lectura paginada comprueba que la página es nueva.

Los datos son de la EMPRESA, no del dominio: dentro de una misma ejecución se
piden una sola vez y se reutilizan para todos los dominios del lote.
"""

import copy
import json
import os
import re
import threading
import time
from datetime import date, timedelta
from typing import Callable, Dict, List, Optional, Tuple

from . import estado, pista_contrasena
from .ioc_extractor import ocultar_credenciales
from .utils import escribir_atomico, get_logger, make_session, motivo_de_red, ocultar_secretos
from .vigilancia import _num

log = get_logger()

API_BASE = "https://platform.socradar.com/api"

# Tipos de activo ASM que nos interesa resaltar como "superficie de ataque".
_ASSET_INTEREST = ("Domain", "Subdomain", "Website", "IP", "DNS Record", "Cloud Bucket")

_POR_PAGINA = 100          # máximo que admite la API
_MAX_PAGINAS = 200         # tope de seguridad: 20.000 registros
_MAX_GUARDADOS = 50        # elementos que se guardan en el informe por sección
_MAX_ALARMAS = 200         # de las alarmas salen acciones: se guardan más
_TAMANOS_PAGINA = (10, 20, 25, 50, 100)    # tamaños de página habituales

# Estados en los que una alarma ya no está abierta (los mismos que en recomendaciones.py).
ALARMA_CERRADA = ("RESOLVED", "CLOSED", "FALSE_POSITIVE", "FALSE POSITIVE", "MITIGATED", "ARCHIVED")

# Secciones documentadas de Dark Web Monitoring. La ruta general
# (/dark-web-monitoring/v2) responde 200 vacío pero no está en la referencia de la
# API: por sí sola no demuestra que no haya hallazgos.
_MODULOS_DARK_WEB = ("botnet-data", "black-market", "suspicious-content", "pii-exposure", "im-content")

# Datos de la empresa ya leídos en esta ejecución: {(company_id, sección): (cuándo, resultado)}
_LOTE: Dict[Tuple[str, str], Tuple[float, Dict]] = {}
_LOTE_TTL = 6 * 3600
_LOTE_CANDADO = threading.RLock()
_CREDITOS_LOTE = {"gastados": 0}
_DIAS_PAGADO = 90       # lo que se pagó se sigue enseñando estos días, con la fecha en que se consultó


# «Password: …» en el texto de una alarma, hasta la etiqueta siguiente («Type:») o el final:
# una contraseña puede llevar espacios. «Password: none» dice que no hay: lo que sigue se conserva.
_CLAVE_EN_TEXTO = re.compile(r"(?is)(\bpasswords?\s*:)(?!\s*(?:none|null|n/a|not\s+available)(?:[\s.,;]|$))(?!\s*(?-i:[A-Z][A-Za-z]+):\s)\s*\S.*?(?=\s+(?-i:[A-Z][A-Za-z]+):\s|\s*$)")


_RE_CAMPO_CLAVE = re.compile(r"(?i)password|passwd|contrase[nñ]a|^(?:pass|pwd|clave)$")


def _tapar_texto(texto: str) -> str:
    return ocultar_credenciales(_CLAVE_EN_TEXTO.sub(r"\1 <contraseña oculta>", texto))[0]


def _tapar_suelto(texto: str, libre: bool) -> str:
    """Un campo cualquiera de un registro. Fuera del texto libre solo se toca si es seguro que
    lleva una contraseña: tapar de más estropearía versiones, IPv6 y CPE."""
    tapado, hay = ocultar_credenciales(_CLAVE_EN_TEXTO.sub(r"\1 <contraseña oculta>", texto) if libre else texto)
    return tapado if hay or libre else texto


def _sin_contrasenas(x, libre: bool = False):
    """Copia sin contraseñas legibles. SOCRadar las manda enmascaradas («a****z»);
    si alguna llegara entera, no debe acabar en un informe. En el texto de una alarma
    («… Password: a****z Type: …») se tapa entera: hasta la máscara da pistas.
    `libre`: hallazgos de foros y pastes, donde el volcado viene en cualquier campo."""
    def _tapar(v):
        # Un asterisco suelto («P*ssword1») es parte de la contraseña, no una máscara.
        if isinstance(v, str):
            return "***" if v and v.count("*") * 2 <= len(v) else v
        return [_tapar(e) for e in v] if isinstance(v, list) else _sin_contrasenas(v, libre)

    if isinstance(x, dict):
        return {k: _tapar(v) if _RE_CAMPO_CLAVE.search(str(k))
                else _tapar_texto(v) if k == "alarm_text" and isinstance(v, str)
                else _sin_contrasenas(v, libre) for k, v in x.items()}
    if isinstance(x, list):
        return [_sin_contrasenas(v, libre) for v in x]
    return _tapar_suelto(x, libre) if isinstance(x, str) else x


def _registros_limpios(registros: List, libre: bool = False) -> List:
    """Los registros sin contraseñas y, si está encendida, con la pista de las nuestras."""
    return [pista_contrasena.de_registro(_sin_contrasenas(r, libre), r) for r in registros]


def _con_consulta(res: Dict) -> Dict:
    """Añade el bloque «consulta» a un resultado que aún no lo trae."""
    if "consulta" not in res:
        st, motivo = res.get("status"), str(res.get("message") or "")
        if st in ("ok", "success"):
            res["consulta"] = estado.consulta(estado.OK)
        elif st in ("no_api_key", "advanced_key_required"):
            res["consulta"] = estado.consulta(estado.NO_CONFIGURADO, motivo)
        else:
            res["consulta"] = estado.consulta(estado.NO_COMPROBADO, motivo or f"estado «{st}»")
    return res


class SocRadar:
    """
    Cliente de la API de SOCRadar para una empresa (company_id) concreta.

    Cada método devuelve un dict con la clave `status`:
      ok | no_api_key | no_credits | invalid_key | error | skipped
    de forma que el resto de la herramienta (diagnóstico, informe) lo trate igual
    que cualquier otra API.
    """

    def __init__(self, domain: str, company_id: str = "", api_key: str = "",
                 cache_dir: Optional[str] = None):
        self.domain = domain
        self.company_id = (company_id or os.getenv("SOCRADAR_COMPANY_ID", "")).strip()
        self.api_key = (api_key or os.getenv("SOCRADAR_API_KEY", "")).strip()
        # Las APIs AVANZADAS (de pago, por créditos) requieren una API Key ADICIONAL
        # distinta de la estándar (Settings → API Options en la plataforma). Si no se
        # configura, se reintenta con la estándar (que normalmente devolverá 402).
        self.advanced_api_key = (os.getenv("SOCRADAR_ADVANCED_API_KEY", "") or self.api_key).strip()
        self.session = make_session()
        # Las consultas de pago van sin reintentos: cada intento puede gastar un crédito.
        self.session_creditos = make_session(retries=0)
        self.cache_dir = cache_dir
        # Throttle: garantiza ≥1s entre peticiones (rate limit de SOCRadar).
        self._last_call = 0.0
        # Contador de créditos gastados en esta ejecución (estimado).
        self.credits_spent = 0

    # ── helpers ──────────────────────────────────────────────────────────────

    def is_configured(self) -> bool:
        return bool(self.api_key and self.company_id)

    def _headers(self, key_header: str = "api-key") -> Dict[str, str]:
        return {key_header: self.api_key, "Accept": "application/json"}

    def _throttle(self) -> None:
        """Respeta el límite de 1 req/s de SOCRadar."""
        delta = time.time() - self._last_call
        if delta < 1.05:
            time.sleep(1.05 - delta)
        self._last_call = time.time()

    def _get(self, path: str, params: Optional[Dict] = None,
             key_header: str = "api-key", timeout: int = 30) -> Dict:
        """
        GET genérico que normaliza errores a un dict {status, ...}.
        Devuelve {"status": "ok", "json": <payload>} si todo va bien.
        """
        self._throttle()
        url = f"{API_BASE}{path}"
        try:
            r = self.session.get(url, headers=self._headers(key_header),
                                 params=params or {}, timeout=timeout)
        except Exception as e:  # noqa: BLE001
            return {"status": "error", "message": motivo_de_red(e, 300)}

        if r.status_code == 200:
            try:
                cuerpo = r.json()
            except ValueError:
                return {"status": "error", "message": "respuesta no-JSON de SOCRadar"}
            if not isinstance(cuerpo, dict):
                return {"status": "error", "message": "respuesta de SOCRadar con un formato inesperado"}
            if cuerpo.get("is_success") is False:
                # Un fallo dicho con HTTP 200 no es «0 resultados».
                return {"status": "error",
                        "message": "SOCRadar: " + ocultar_secretos(cuerpo.get("message") or "consulta fallida")[:200]}
            return {"status": "ok", "json": cuerpo}
        if r.status_code in (401, 403):
            # 403 también aparece cuando el plan/módulo no cubre el endpoint o no
            # quedan créditos: lo señalamos como tal para el diagnóstico.
            body = (r.text or "").lower()
            if "credit" in body:
                return {"status": "no_credits", "message": "Sin créditos o módulo no cubierto."}
            return {"status": "invalid_key",
                    "message": f"HTTP {r.status_code}: clave inválida o sin permiso para este endpoint."}
        if r.status_code == 402:
            # Las APIs avanzadas exigen una API Key adicional (de pago/créditos).
            return {"status": "advanced_key_required",
                    "message": "HTTP 402: requiere la Advanced API Key de SOCRadar "
                               "(genérala en Settings → API Options y ponla en "
                               "SOCRADAR_ADVANCED_API_KEY)."}
        if r.status_code == 429:
            return {"status": "error", "error_type": "quota_exceeded",
                    "message": "Rate limit de SOCRadar superado (espera y reintenta)."}
        return {"status": "error", "message": f"HTTP {r.status_code}", "code": r.status_code}

    # ── cache simple en disco (solo para llamadas que cuestan créditos) ────────

    def _cache_path(self, name: str) -> Optional[str]:
        if not self.cache_dir:
            return None
        os.makedirs(self.cache_dir, exist_ok=True)
        safe = name.replace("/", "_").replace(":", "_")
        return os.path.join(self.cache_dir, f"socradar_{self.company_id}_{safe}.json")

    def _cache_get(self, name: str, ttl_hours: int = 24) -> Optional[Dict]:
        path = self._cache_path(name)
        if not path or not os.path.exists(path):
            return None
        try:
            age = time.time() - os.path.getmtime(path)
            if age > ttl_hours * 3600:
                return None
            with open(path, encoding="utf-8") as fh:
                data = pista_contrasena.quitar_si_apagada(json.load(fh))
            data["_cached"] = True
            return data
        except Exception:  # noqa: BLE001
            return None

    def _cache_put(self, name: str, data: Dict) -> None:
        path = self._cache_path(name)
        if not path:
            return
        try:
            escribir_atomico(path, json.dumps(data, ensure_ascii=False))      # permisos 600
        except Exception as e:  # noqa: BLE001
            log.warning(f"   [!] SOCRadar: no se pudo guardar la caché de una consulta de pago: {e}")

    # ── datos de la empresa: una vez por lote ──────────────────────────────────

    def _una_vez(self, seccion: str, leer: Callable[[], Dict]) -> Dict:
        """Resultado de `leer()`, o el ya obtenido en esta ejecución.

        Si una sección no respondió no se guarda: el siguiente dominio lo reintenta.
        """
        clave = (self.company_id, seccion)
        with _LOTE_CANDADO:
            previo = _LOTE.get(clave)
            if previo and time.time() - previo[0] < _LOTE_TTL:
                res = copy.deepcopy(previo[1])
                res["reutilizado"] = True
                return res
        try:
            res = _con_consulta(leer())
        except (AttributeError, KeyError, TypeError, ValueError) as e:
            # Un cambio de formato en una sección no se lleva por delante las demás.
            res = _con_consulta({"status": "error", "message": f"respuesta con un formato inesperado ({type(e).__name__})"})
        if res["consulta"]["estado"] in (estado.OK, estado.PARCIAL):
            with _LOTE_CANDADO:
                _LOTE[clave] = (time.time(), copy.deepcopy(res))
        return res

    # ── lectura paginada ───────────────────────────────────────────────────────

    @staticmethod
    def _registros(cuerpo: Dict) -> Tuple[Optional[List], Optional[int], Optional[int]]:
        """(registros, total declarado, páginas declaradas) de cualquiera de los
        formatos que usa la API: `data` lista, `data.records` o `data.data`.
        Los registros son None si la respuesta no tiene ninguno de esos formatos."""
        data = cuerpo.get("data")
        if isinstance(data, list):
            total = cuerpo.get("total_records", cuerpo.get("total_data_count"))
            return data, total if isinstance(total, int) else None, None
        if not data:
            # «Sin datos» hay que decirlo: con la lista vacía (arriba) o con is_success. Un
            # {"message": "Internal error", "data": null} no es «0 registros».
            return ([] if cuerpo.get("is_success") is True else None), None, None
        if not isinstance(data, dict):
            return None, None, None
        lote = next((data[k] for k in ("records", "data", "results") if isinstance(data.get(k), list)), None)
        pag = data.get("pagination") or {}
        total = next((v for v in (pag.get("total_count"), data.get("total_data_count"), data.get("total_records"),
                                  data.get("total_count")) if isinstance(v, int)), None)
        paginas = pag.get("total_pages")
        return lote, total, paginas if isinstance(paginas, int) else None

    def _paginar(self, path: str, params: Dict = None, p_pagina: str = "page", p_limite: str = "limit",
                 por_pagina: int = _POR_PAGINA, max_pages: int = 0) -> Dict:
        """Lee todas las páginas sin contar dos veces la misma.

        Devuelve {status, registros, total, paginas, total_paginas, consulta}. Si
        una página repite lo ya visto (la API ignora el parámetro) o falla, para y
        lo dice en «consulta»: nunca presenta una lectura a medias como completa.
        """
        registros: List = []
        vistos = set()
        total = total_paginas = None
        motivo, pagina, leidas = "", 1, 0
        while True:
            res = self._get(path, params={**(params or {}), p_pagina: pagina, p_limite: por_pagina})
            if pagina == 1 and res.get("code") == 400:
                # Alguna ruta no documenta paginación: si la rechaza, se pide sin ella.
                res = self._get(path, params=params)
            if res["status"] != "ok":
                if not leidas:
                    return res
                motivo = f"la página {pagina} falló: {res.get('message', '')}"
                break
            lote, t, tp = self._registros(res["json"])
            if lote is None:
                if not leidas:
                    return {"status": "error", "message": "respuesta de SOCRadar con un formato inesperado"}
                motivo = f"la página {pagina} llegó con un formato inesperado"
                break
            total = t if t is not None else total
            total_paginas = tp if tp is not None else total_paginas
            leidas += 1
            nuevos = 0
            for rec in lote:
                # Duplicado = el registro ENTERO repetido: dos activos distintos
                # pueden compartir nombre y tipo.
                huella = json.dumps(rec, sort_keys=True, default=str)
                if huella not in vistos:
                    vistos.add(huella)
                    registros.append(rec)
                    nuevos += 1
            if not lote:
                break
            if not nuevos:
                # Sin total declarado, una página repetida quiere decir que esta ruta
                # no pagina: está todo, salvo que venga justo una página llena.
                if total is not None or len(lote) in _TAMANOS_PAGINA:
                    motivo = f"la página {pagina} repite registros ya leídos"
                break
            if total is not None and len(registros) >= total:
                break
            if total_paginas is not None and pagina >= total_paginas:
                break
            if total is None and total_paginas is None and len(lote) < _TAMANOS_PAGINA[0]:
                break
            if max_pages and pagina >= max_pages:
                motivo = f"tope de {max_pages} página(s)"
                break
            if pagina >= _MAX_PAGINAS:
                motivo = f"tope de seguridad de {_MAX_PAGINAS} páginas"
                break
            pagina += 1
        previstos = max(total or 0, len(registros))
        if motivo or len(registros) < previstos:
            consulta = estado.consulta(estado.PARCIAL, motivo or "la API devolvió menos registros de los que declara",
                                       len(registros), previstos)
        else:
            consulta = estado.consulta(estado.OK)
        return {"status": "ok", "registros": registros, "total": previstos, "paginas": leidas,
                "total_paginas": total_paginas or leidas, "consulta": consulta}

    # ── 0) License overview (GRATIS) ───────────────────────────────────────────

    def get_license_overview(self) -> Dict:
        """Plan, caducidad y saldo de créditos. Cuesta 0 créditos."""
        if not self.is_configured():
            return {"status": "no_api_key",
                    "message": "Configura SOCRADAR_API_KEY y SOCRADAR_COMPANY_ID en .env"}
        print("[*] SOCRadar: License Overview (créditos y plan)...")
        res = self._get(f"/company/{self.company_id}/license/overview")
        if res["status"] != "ok":
            return res
        d = res["json"].get("data")
        d = d if isinstance(d, dict) else {}
        sub = d.get("subscription", {})
        ti = d.get("credits", {}).get("threat_intelligence_credits", {})
        return {
            "status": "ok",
            "company_name": d.get("company_info", {}).get("name", ""),
            "plan": sub.get("plan", ""),
            "subscription_status": sub.get("status", ""),
            "expire_date": sub.get("expire_date", ""),
            "days_remaining": sub.get("days_remaining", 0),
            "credits": ti,
            "features": d.get("features_and_permissions", {}),
        }

    # ── 1) ASM Digital Footprint (GRATIS) — activos de la empresa ──────────────

    def get_asm_assets(self, max_pages: int = 0) -> Dict:
        """
        Activos descubiertos por SOCRadar (dominios, webs, IPs, DNS, tecnologías).
        Pagina la API; max_pages=0 → todas las páginas. Cuesta 0 créditos.
        """
        if not self.is_configured():
            return {"status": "no_api_key", "message": "Configura SOCRadar en .env"}
        print("[*] SOCRadar: ASM Digital Footprint (activos)...")
        lectura = self._paginar(f"/company/{self.company_id}/asm/v2", p_pagina="pageNumber",
                                p_limite="pageLimit", max_pages=max_pages)
        if lectura["status"] != "ok":
            return lectura
        records: List[Dict] = []
        for rec in lectura["registros"]:
            asset = (rec.get("asset") or rec) if isinstance(rec, dict) else {}
            records.append({
                "name": asset.get("assetName", ""),
                "type": asset.get("assetType", ""),
                "source": asset.get("source", ""),
                "channel": asset.get("channel", ""),
                "discovered": asset.get("discoveryDate", ""),
                "monitored": asset.get("isMonitor", False),
                "false_positive": asset.get("isFalsePositive", False),
                "tags": asset.get("tags", []),
            })

        # Agregaciones útiles para el informe.
        by_type: Dict[str, int] = {}
        for r in records:
            by_type[r["type"]] = by_type.get(r["type"], 0) + 1

        def norm(tipo) -> str:
            # La API nombra el mismo tipo de dos formas: «IP Address» y «ipAddress».
            return str(tipo or "").replace(" ", "").replace("_", "").lower()

        def _of(types):
            return sorted({str(r["name"]) for r in records
                           if norm(r["type"]) in types and r["name"] and not r["false_positive"]})

        return {
            "status": "ok",
            "total": lectura["total"],
            "fetched": len(records),
            "pages_fetched": lectura["paginas"],
            "total_pages": lectura["total_paginas"],
            "by_type": dict(sorted(by_type.items(), key=lambda x: -x[1])),
            "domains": _of(("domain", "subdomain")),
            "ips": _of(("ip", "ipaddress")),
            "websites": _of(("website",)),
            "technologies": _of(("technology",)),
            "records": records,
            "consulta": lectura["consulta"],
        }

    # ── 2) ASM Vulnerabilities (GRATIS) ────────────────────────────────────────

    def get_asm_vulnerabilities(self) -> Dict:
        if not self.is_configured():
            return {"status": "no_api_key", "message": "Configura SOCRadar en .env"}
        print("[*] SOCRadar: ASM Vulnerabilities...")
        res = self._paginar(f"/company/{self.company_id}/vulnerabilities/v2/latest")
        return self._seccion(res, "records")

    @staticmethod
    def _seccion(res: Dict, clave: str, tope: int = _MAX_GUARDADOS) -> Dict:
        """Resultado de una sección: total REAL y los primeros registros."""
        if res["status"] != "ok":
            return res
        return {"status": "ok", "total": res["total"], clave: _registros_limpios(res["registros"][:tope], clave == "findings"),
                "consulta": res["consulta"]}

    # ── 3) Dark Web Monitoring (GRATIS, ligado a la company) ───────────────────

    def get_dark_web_monitoring(self) -> Dict:
        if not self.is_configured():
            return {"status": "no_api_key", "message": "Configura SOCRadar en .env"}
        print("[*] SOCRadar: Dark Web Monitoring (company)...")
        base = f"/company/{self.company_id}/dark-web-monitoring"
        findings: List[Dict] = []
        por_modulo: Dict[str, Dict] = {}
        total = contestan = 0
        for modulo in _MODULOS_DARK_WEB:
            res = self._paginar(f"{base}/{modulo}/v2")
            if res["status"] != "ok":
                por_modulo[modulo] = {"status": res["status"], "message": res.get("message", "")}
                continue
            contestan += res["consulta"]["estado"] == estado.OK
            total += res["total"]
            por_modulo[modulo] = {"status": "ok", "total": res["total"], "consulta": res["consulta"]}
            findings += [{**f, "modulo": modulo} if isinstance(f, dict) else f for f in res["registros"]]
        general = self._paginar(f"{base}/v2")
        if general["status"] == "ok" and general["registros"]:
            vistos = {json.dumps({k: v for k, v in f.items() if k != "modulo"}, sort_keys=True, default=str)
                      for f in findings if isinstance(f, dict)}
            extra = [f for f in general["registros"] if json.dumps(f, sort_keys=True, default=str) not in vistos]
            findings += extra
            total += len(extra)
        if general["status"] != "ok" and not any(m["status"] == "ok" for m in por_modulo.values()):
            return general
        fallan = [m for m in _MODULOS_DARK_WEB if por_modulo[m]["status"] != "ok"]
        consulta = estado.por_cobertura(contestan, len(_MODULOS_DARK_WEB),
                                        "sin respuesta de: " + ", ".join(fallan) if fallan
                                        else "alguna sección se leyó a medias")
        return {"status": "ok", "total": total, "findings": _registros_limpios(findings[:_MAX_GUARDADOS], True),
                "por_modulo": por_modulo, "consulta": consulta}

    # ── 3b) Surface Web Monitoring (GRATIS) ────────────────────────────────────

    def get_surface_web_monitoring(self) -> Dict:
        """Menciones de la marca en la web de superficie (pastes, foros clear…)."""
        if not self.is_configured():
            return {"status": "no_api_key", "message": "Configura SOCRadar en .env"}
        print("[*] SOCRadar: Surface Web Monitoring...")
        return self._seccion(self._paginar(f"/company/{self.company_id}/surface_web_monitoring/v2"), "findings")

    # ── 3c) VIP Protection (GRATIS) ────────────────────────────────────────────

    def get_vip_protection(self) -> Dict:
        """Exposición de VIPs/ejecutivos de la empresa."""
        if not self.is_configured():
            return {"status": "no_api_key", "message": "Configura SOCRadar en .env"}
        print("[*] SOCRadar: VIP Protection...")
        return self._seccion(self._paginar(f"/company/{self.company_id}/vip-protection/v2"), "findings")

    # ── 4) Incidents (GRATIS) ──────────────────────────────────────────────────

    def get_incidents(self) -> Dict:
        if not self.is_configured():
            return {"status": "no_api_key", "message": "Configura SOCRadar en .env"}
        print("[*] SOCRadar: Incidents v4...")
        # Sin «limit» la API da 20 por página: con más alarmas, el resto no se veía.
        res = self._paginar(f"/company/{self.company_id}/incidents/v4")
        out = self._seccion(res, "incidents", _MAX_ALARMAS)
        if out["status"] == "ok":
            # El total incluye las cerradas: las abiertas se cuentan aparte.
            out["abiertos"] = sum(1 for i in res["registros"] if isinstance(i, dict)
                                  and str(i.get("status") or "OPEN").upper() not in ALARMA_CERRADA)
        return out

    # ── 5) Identity Intelligence (DE PAGO: 1 crédito/req) ──────────────────────

    @staticmethod
    def _tipo_objetivo(target: str) -> str:
        if "@" in target:
            return "email"
        return "url" if "/" in target else "domain"

    @staticmethod
    def _nombre_identidad(target: str) -> str:
        return f"identity2_{max(1, int(_num('SOCRADAR_IDENTITY_DAYS', 365)))}_{target.strip()}"

    def _ya_pagadas(self, objetivos: List[str]) -> List[Dict]:
        """Las consultas de identidades de otros días que siguen guardadas. No gasta nada."""
        return [r for r in (self._cache_get(self._nombre_identidad(t), _DIAS_PAGADO * 24) for t in objetivos) if r]

    def query_identity_intelligence(self, target: str) -> Dict:
        """Credenciales/identidades filtradas. CONSUME 1 crédito. Cacheado 24h.

        La API exige el tipo de objetivo y un intervalo de fechas; la ventana son
        SOCRADAR_IDENTITY_DAYS días (365 por defecto). Se lee solo la primera
        página: cada página más cuesta otro crédito.
        """
        if not self.is_configured():
            return _con_consulta({"status": "no_api_key", "message": "Configura SOCRadar en .env"})
        target = target.strip()
        dias = max(1, int(_num("SOCRADAR_IDENTITY_DAYS", 365)))
        nombre = self._nombre_identidad(target)
        cached = self._cache_get(nombre)
        if cached:
            print(f"[*] SOCRadar: Identity Intelligence ({target}) [caché, 0 créditos]")
            return cached
        print(f"[*] SOCRadar: Identity Intelligence ({target}) [consume 1 crédito]...")
        hoy = date.today()
        desde = (hoy - timedelta(days=dias)).isoformat()
        cuerpo = self._pedir_con_credito("GET", "/identity/intelligence/query", params={
            "query": target, "query_type": self._tipo_objetivo(target),
            "log_start_date": desde, "log_end_date": hoy.isoformat()})
        if cuerpo["status"] != "ok":
            return _con_consulta({**cuerpo, "target": target})
        original = cuerpo["json"].get("data") or {}
        data = _sin_contrasenas(original)
        filas = data.get("result") if isinstance(data, dict) else data
        crudas = original.get("result") if isinstance(original, dict) else original
        for f, r in zip(filas, crudas) if isinstance(filas, list) else ():
            pista_contrasena.de_registro(f, r)
        filas = [f for f in filas or [] if isinstance(f, dict)] if isinstance(filas, list) else []
        usuarios = {str(f.get("username") or "").lower() for f in filas} - {""}
        fechas = sorted(str(f.get("log_date") or "")[:10] for f in filas if f.get("log_date"))
        punto = str(data.get("checkpoint") or "")[:10] if isinstance(data, dict) else ""
        quedan = bool(filas and punto and punto > desde)
        out = {"status": "ok", "target": target, "data": data,
               "resumen": {"registros": len(filas), "usuarios_distintos": len(usuarios),
                           "primer_registro": fechas[0] if fechas else "", "ultimo_registro": fechas[-1] if fechas else "",
                           "desde": desde, "hasta": hoy.isoformat()},
               "consulta": estado.consulta(estado.PARCIAL, f"primera página (hasta {punto}); cada página más cuesta un crédito")
               if quedan else estado.consulta(estado.OK)}
        self._cache_put(nombre, out)
        return out

    def _pedir_con_credito(self, metodo: str, path: str, **kw) -> Dict:
        """Una petición de pago, sin reintentos. {"status": "ok", "json": …} o el error."""
        self._throttle()
        try:
            r = self.session_creditos.request(metodo, f"{API_BASE}{path}", timeout=30, headers={
                "api-key": self.advanced_api_key, "Accept": "application/json"}, **kw)
        except Exception as e:  # noqa: BLE001
            return {"status": "error", "message": motivo_de_red(e, 300)}
        if r.status_code == 402:
            return {"status": "advanced_key_required",
                    "message": "Requiere la Advanced API Key (SOCRADAR_ADVANCED_API_KEY)."}
        if r.status_code in (401, 403):
            sin_saldo = "credit" in (r.text or "").lower()
            return {"status": "no_credits" if sin_saldo else "invalid_key",
                    "message": "Sin créditos para esta consulta." if sin_saldo
                    else f"HTTP {r.status_code}: clave sin permiso para esta consulta."}
        if r.status_code != 200:
            detalle = " (límite de peticiones)" if r.status_code == 429 else ""
            return {"status": "error", "message": f"HTTP {r.status_code}{detalle}", "code": r.status_code}
        self.credits_spent += 1
        with _LOTE_CANDADO:
            _CREDITOS_LOTE["gastados"] += 1
        try:
            cuerpo = r.json()
        except ValueError:
            return {"status": "error", "message": "respuesta no-JSON de SOCRadar"}
        if not isinstance(cuerpo, dict) or cuerpo.get("is_success") is False:
            msg = cuerpo.get("message") if isinstance(cuerpo, dict) else ""
            return {"status": "error", "message": "SOCRadar: " + ocultar_secretos(msg or "consulta fallida")[:200]}
        return {"status": "ok", "json": cuerpo}

    # ── 6) IoC Enrichment (DE PAGO: 1 crédito/req) ─────────────────────────────

    def enrich_ioc(self, indicator: str) -> Dict:
        """Enriquece un IOC. CONSUME 1 crédito. Cacheado 24h."""
        if not self.is_configured():
            return {"status": "no_api_key", "message": "Configura SOCRadar en .env"}
        cached = self._cache_get(f"ioc_{indicator}")
        if cached:
            return cached
        print(f"[*] SOCRadar: IoC Enrichment ({indicator}) [consume 1 crédito]...")
        cuerpo = self._pedir_con_credito("POST", "/ioc_enrichment/get/indicator_details",
                                         json={"indicator": indicator})
        if cuerpo["status"] != "ok":
            return _con_consulta({**cuerpo, "indicator": indicator})
        out = _con_consulta({"status": "ok", "indicator": indicator, "data": cuerpo["json"].get("data", {})})
        self._cache_put(f"ioc_{indicator}", out)
        return out

    # ── orquestación ───────────────────────────────────────────────────────────

    def run_all(self, spend_credits: bool = False, asm_max_pages: int = 0,
                identity_targets: Optional[List[str]] = None,
                max_credits: int = 10) -> Dict:
        """
        Ejecuta la inteligencia de SOCRadar.

        Por defecto SOLO usa endpoints gratis (0 créditos). Si spend_credits=True,
        consulta además Identity Intelligence para los `identity_targets` indicados
        (un crédito cada uno), respetando un tope de `max_credits` créditos. Lo que
        ya se pagó se vuelve a enseñar sin gastar.
        """
        if not self.is_configured():
            return _con_consulta({"status": "no_api_key",
                                  "message": "Configura SOCRADAR_API_KEY y SOCRADAR_COMPANY_ID en .env"})

        out: Dict = {"status": "success", "company_id": self.company_id}

        overview = self._una_vez("overview", self.get_license_overview)
        out["overview"] = overview
        if overview.get("status") == "invalid_key":
            return _con_consulta({"status": "error", "error_type": "invalid_key",
                                  "message": overview.get("message"), "overview": overview})

        # Endpoints gratis (secuencial: el throttle ya garantiza 1 req/s).
        secciones = {
            "asm": lambda: self.get_asm_assets(max_pages=asm_max_pages),
            "vulnerabilities": self.get_asm_vulnerabilities,
            "dark_web": self.get_dark_web_monitoring,
            "surface_web": self.get_surface_web_monitoring,
            "vip_protection": self.get_vip_protection,
            "incidents": self.get_incidents,
        }
        for nombre, leer in secciones.items():
            out[nombre] = self._una_vez(nombre, leer)
        estados = {n: out[n]["consulta"]["estado"] for n in secciones}
        bien = sum(1 for e in estados.values() if e == estado.OK)
        a_medias = [n for n, e in estados.items() if e == estado.PARCIAL]
        sin_datos = [n for n, e in estados.items() if e not in (estado.OK, estado.PARCIAL)]
        if bien or a_medias:
            motivo = "; ".join(x for x in ("a medias: " + ", ".join(a_medias) if a_medias else "",
                                           "sin respuesta: " + ", ".join(sin_datos) if sin_datos else "") if x)
            out["consulta"] = (estado.consulta(estado.OK) if bien == len(secciones)
                               else estado.consulta(estado.PARCIAL, motivo, bien, len(secciones)))
        else:
            out["consulta"] = estado.por_cobertura(0, len(secciones), "ninguna sección de SOCRadar respondió")

        # Endpoints de pago (opt-in explícito, con tope de créditos POR EJECUCIÓN:
        # con varios dominios en el lote, el tope no se multiplica).
        if spend_credits and identity_targets:
            with _LOTE_CANDADO:
                gastados_antes = _CREDITOS_LOTE["gastados"]
            saldo = (overview.get("credits") or {}).get("identity_intelligence", 0) or 0
            if overview.get("reutilizado"):
                saldo -= gastados_antes          # el saldo se leyó antes de gastar esos
            budget = max(0, min(max_credits - gastados_antes, saldo))
            id_results, motivo = [], ""
            for tgt in identity_targets:
                guardada = self._cache_get(self._nombre_identidad(tgt))
                if guardada:                     # pagada hoy: no cuenta para el tope
                    id_results.append(guardada)
                    continue
                if self.credits_spent >= budget:
                    motivo = f"tope de créditos de la ejecución ({max_credits}) o saldo agotado"
                    log.info(f"   [i] SOCRadar: alcanzado tope de {budget} crédito(s); "
                             f"se omiten {len(identity_targets) - len(id_results)} consulta(s).")
                    break
                r = self.query_identity_intelligence(tgt)
                id_results.append(r)
                # Si falta la Advanced API Key, no tiene sentido seguir intentando.
                if r.get("status") == "advanced_key_required":
                    motivo = "hace falta la clave avanzada (SOCRADAR_ADVANCED_API_KEY)"
                    log.info("   [i] SOCRadar: Identity Intelligence requiere la Advanced "
                             "API Key (SOCRADAR_ADVANCED_API_KEY). Se omite el resto.")
                    break
                if r.get("status") in ("no_credits", "invalid_key", "error"):
                    # Un rechazo se repetiría con cada correo, y cada intento podría costar.
                    motivo = str(r.get("message") or "la consulta falló")
                    log.info(f"   [i] SOCRadar: Identity Intelligence falló ({motivo}). Se omite el resto.")
                    break
            hechas = sum(1 for r in id_results if r.get("status") == "ok")
            bien = {r.get("target") for r in id_results if r.get("status") == "ok"}
            id_results = self._ya_pagadas([t for t in identity_targets if t.strip() not in bien]) + id_results
            out["identity_intelligence"] = {
                "status": "ok", "results": id_results,
                "consulta": estado.por_cobertura(hechas, len(identity_targets), motivo)}
        elif identity_targets and (pagadas := self._ya_pagadas(identity_targets)):
            out["identity_intelligence"] = {"status": "ok", "results": pagadas, "consulta": estado.consulta(
                estado.OK if len(pagadas) == len(identity_targets) else estado.PARCIAL,
                "es la última consulta pagada; en esta pasada no se han gastado créditos")}

        out["credits_spent"] = self.credits_spent
        out["timestamp"] = time.strftime("%Y-%m-%d %H:%M:%S")
        return out
