#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Capa 5 (solo con --tor): abre las páginas .onion donde se ha encontrado el
dominio y valora si hablan de una filtración.

La búsqueda en los motores .onion NO se repite aquí: la hace una sola vez
`darkweb_sources.buscar_en_motores` y la comparten las capas 2, 5 y 6. Antes
esta capa volvía a preguntar a Ahmia, Haystak y Torch por su cuenta, sin el campo
oculto que exige Ahmia y dando por resultado CUALQUIER enlace .onion de la página
(anuncios, menús), que luego se analizaba como si fuera una amenaza.

  · osint-darkweb-pkg (opcional) — motores adicionales si está instalado
"""

import platform
import re
import socket
import time
from typing import Dict, List

import requests
from bs4 import BeautifulSoup

from . import estado
from .utils import get_logger, ocultar_secretos, run_parallel

log = get_logger()

# ── biblioteca multi-motor opcional ──────────────────────────────────────────
try:
    from osint_darkweb_pkg import get_search_results
    MULTI_ENGINE_AVAILABLE = True
except ImportError:
    MULTI_ENGINE_AVAILABLE = False

# Páginas que se abren por escaneo.
MAX_PAGINAS = 10
RASTREO_BUDGET_S = 90

# Palabras que indican que la página trata de datos robados.
_RE_FUGA = re.compile(
    r"(?i)\b(leak(?:s|ed)?|breach(?:es|ed)?|credentials?|passwords?|database|dump(?:s|ed)?|hack(?:ed)?|exploit|"
    r"filtraci[oó]n(?:es)?|filtrad[oa]s?|credenciales|contrase[nñ]as?|ransomware|stealer|combolist)\b")


def _alrededor(texto: str, termino: str, ancho: int = 300) -> List[str]:
    """Lo que hay a cada lado de cada mención del término (hasta 50 menciones)."""
    from .darkweb_sources import _buscar_variante
    trozos, desde = [], 0
    while len(trozos) < 50:
        pos = _buscar_variante(texto[desde:], termino)
        if pos < 0:
            break
        pos += desde
        trozos.append(texto[max(0, pos - ancho): pos + len(termino) + ancho])
        desde = pos + len(termino)
    return trozos


class DarkWebMonitor:
    """
    Monitorización en la dark web vía Tor.

    Parte de los resultados de los motores .onion que nombran el dominio y abre
    esas páginas para evaluar el nivel de amenaza.
    """

    def __init__(self, keyword: str):
        self.keyword  = keyword
        self.proxies  = {
            "http":  "socks5h://127.0.0.1:9050",
            "https": "socks5h://127.0.0.1:9050",
        }
        self.os_name  = platform.system().lower()

    def _tor_instructions(self) -> str:
        if self.os_name == "windows":
            return "Inicia el servicio Tor (puerto 9050). Tor Browser no vale: escucha en el 9150."
        elif self.os_name == "linux":
            return "Ejecuta: sudo systemctl start tor"
        return "Ejecuta: brew services start tor"

    # ── verificación Tor ──────────────────────────────────────────────────────

    def check_tor(self) -> bool:
        """Verifica que Tor esté activo en :9050 y enrute tráfico."""
        try:
            with socket.create_connection(("127.0.0.1", 9050), timeout=3):
                pass
        except OSError:
            return False
        try:
            r = requests.get(
                "https://check.torproject.org/api/ip",
                proxies=self.proxies, timeout=20,
            )
            return r.json().get("IsTor") is True
        except Exception:  # noqa: BLE001
            # El puerto responde: que el comprobador esté caído no prueba que Tor falle,
            # y si falla de verdad lo dirá el estado de cada motor.
            return True

    # ── multi-motor (osint-darkweb-pkg, opcional) ─────────────────────────────

    def search_multi_engine(self) -> List[Dict]:
        """osint-darkweb-pkg (15+ motores) si está disponible. Mismo criterio que el
        resto: solo resultados cuyo título nombra el dominio como palabra completa."""
        if not MULTI_ENGINE_AVAILABLE:
            return []
        from .darkweb_sources import _buscar_variante, onion_valida
        try:
            raw = get_search_results(self.keyword) or []
        except Exception as e:  # noqa: BLE001
            log.debug("osint-darkweb-pkg: %s", ocultar_secretos(e)[:80])
            return []
        return [{"title": str(x.get("title") or "")[:100], "link": x["link"],
                 "description": "", "source": "multi_engine"}
                for x in raw
                if onion_valida(x.get("link", "")) and _buscar_variante(str(x.get("title") or ""), self.keyword) >= 0]

    # ── crawling y análisis ───────────────────────────────────────────────────

    def _crawl_single(self, link: str) -> Dict:
        """Descarga y analiza un único enlace .onion.

        Nivel: HIGH si la página nombra el dominio y habla de datos robados, MEDIUM si
        solo lo nombra y LOW si no lo nombra. Que una página cualquiera diga «hack»
        o «database» no es una amenaza para la empresa: antes bastaba con eso."""
        from .darkweb_sources import _buscar_variante, _tor_session, es_host_propio, texto_visible
        from .ioc_extractor import extract_iocs
        from .tor_utils import request_with_retry
        result = {
            "url": link, "title": "N/A", "emails": [], "keywords_found": [],
            "names_domain": False, "threat_level": "LOW", "error": None,
        }
        info: Dict = {}
        r = request_with_retry(_tor_session(timeout=25), link, timeout=25, retries=1,
                               accept_status=(200,), info=info)
        if r is None:
            result["error"] = info.get("motivo") or "no responde"
            return result
        soup = BeautifulSoup(r.text, "html.parser")
        if soup.title and soup.title.string:
            result["title"] = soup.title.string.strip()[:100]
        # Solo correos del dominio vigilado: los de otras personas no se guardan.
        # Los saca el extractor de indicadores: en «https://ana:clave@ejemplo.com» no hay ninguno.
        for m in re.finditer(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", r.text):
            if len(result["emails"]) >= 5:
                break
            if m.group(0).lower() not in result["emails"] and es_host_propio(m.group(0).split("@")[1], self.keyword):
                cerca = extract_iocs(r.text[max(0, m.start() - 200):m.end() + 100], self.keyword)["emails"]
                if m.group(0).lower() in cerca:
                    result["emails"].append(m.group(0).lower())
        result["emails"].sort()
        texto = texto_visible(r.text)
        # Las palabras cuentan cerca de la mención y fuera de menús y formularios: el
        # «Password» del acceso de cualquier directorio no es una filtración. Si es el
        # propio formulario el que nos nombra (hay foros que envuelven el hilo en uno), se deja.
        for el in soup.find_all(["form", "nav", "header", "footer", "script", "style"]):
            if not el.decomposed and (el.name in ("script", "style") or _buscar_variante(el.get_text(" "), self.keyword) < 0):
                el.decompose()
        result["keywords_found"] = sorted({m.lower() for v in _alrededor(re.sub(r"\s+", " ", soup.get_text(" ")), self.keyword)
                                           for m in _RE_FUGA.findall(v)})[:10]
        result["names_domain"] = _buscar_variante(texto, self.keyword) >= 0 or bool(result["emails"])
        if result["names_domain"]:
            result["threat_level"] = "HIGH" if result["keywords_found"] else "MEDIUM"
        return result

    def crawl_onion_links(self, links: List[str], max_links: int = MAX_PAGINAS) -> List[Dict]:
        """Analiza en paralelo enlaces .onion encontrados."""
        return [
            res for _, res in run_parallel(
                self._crawl_single, links[:max_links], max_workers=5,
                label="onion_crawl", timeout=RASTREO_BUDGET_S,
            )
            if isinstance(res, dict)
        ]

    # ── orquestación principal ────────────────────────────────────────────────

    def run_all(self) -> Dict:
        """
        Flujo completo:
          1. Verifica Tor.
          2. Toma los resultados de los motores .onion (búsqueda compartida).
          3. Abre las páginas que nombran el dominio y las valora.
        """
        if not self.check_tor():
            msg = f"Tor no está activo. {self._tor_instructions()}"
            return {
                "status":  "error",
                "message": msg,
                "results": [],
                "consulta": estado.consulta(estado.NO_COMPROBADO, msg),
            }
        from .darkweb_sources import buscar_en_motores, onion_valida
        busqueda = buscar_en_motores(self.keyword)
        todos = [{"title": h.get("texto", "")[:100] or h.get("enlace", ""), "link": h.get("enlace", ""),
                  "description": h.get("texto", ""), "source": str(h.get("motor", "")).lower()}
                 for h in busqueda["hits"]] + self.search_multi_engine()
        limpios = list({r["link"]: r for r in reversed(todos) if r.get("link")}.values())[::-1]

        # Un motor que recorta la dirección (Excavator) da una pista, no un enlace que abrir.
        abribles = [r["link"] for r in limpios if onion_valida(r["link"])]
        analyzed = self.crawl_onion_links(abribles)
        leidas = sum(1 for a in analyzed if not a["error"])
        log.info("   [=] Rastreo .onion: %d resultado(s), %d página(s) leídas", len(limpios), leidas)

        cons = busqueda["consulta"]
        if cons["estado"] == estado.OK and leidas < len(limpios):
            cons = estado.consulta(estado.PARCIAL, "páginas con mención que no se han podido abrir",
                                   leidas, len(limpios))
        return {
            "status":            "error" if cons["estado"] == estado.NO_COMPROBADO else "success",
            "message":           cons["motivo"] if cons["estado"] == estado.NO_COMPROBADO else "",
            "keyword":           self.keyword,
            "total_links_found": len(limpios),
            "raw_results":       limpios,
            "analyzed_threats":  analyzed,
            "consulta":          cons,
            "timestamp":         time.strftime("%Y-%m-%d %H:%M:%S"),
        }
