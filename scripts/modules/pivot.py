#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Pivoting OSINT sobre los IOCs hallados en la primera pasada de dark web.

Idea: la 1ª pasada busca el DOMINIO. Si encuentra IOCs (correos propios
comprometidos, dominios o .onion relacionados), el pivoting RELANZA la búsqueda
usando esos IOCs como nuevas queries. Así se destapan foros y dumps donde el
dominio no se nombra pero sí aparece un correo suyo.

Lo que NUNCA sale de aquí: una contraseña, un par «correo:contraseña» o el correo
de un tercero. Buscar una credencial en un foro o en un buscador .onion es
regalársela a quien los administra. Las semillas son solo correos del dominio
propio, dominios relacionados y direcciones .onion.

Profundidad 1 y con LÍMITES estrictos (máx. N semillas por tipo y un presupuesto
de tiempo) para no explotar en tiempo ni en ruido. 100% pasivo: solo lectura de
contenido público.

Nota: los hits de pivoting se reportan en su propia sección y NO escalan
automáticamente el nivel de riesgo; es el analista quien valida.
"""

import os
import re
from typing import Dict, List

from . import estado
from .ioc_extractor import ocultar_credenciales
from .utils import get_logger, motivo_de_red, ocultar_secretos, run_parallel

log = get_logger()


def _entero(nombre: str, defecto: int) -> int:
    try:
        return int(os.getenv(nombre, "") or defecto)
    except ValueError:
        return defecto


# Límite de semillas por tipo (correo/dominio). Ajustable por entorno.
PIVOT_MAX_PER_TYPE = _entero("PIVOT_MAX_PER_TYPE", 3)
# Tiempo máximo de la segunda vuelta en foros (cada semilla se busca en todos).
PIVOT_BUDGET_S = _entero("PIVOT_BUDGET_S", 300)

# Dominios que salen en cualquier texto y no llevan a ningún sitio: pivotar sobre
# «gmail.com» devuelve media dark web, no algo relacionado con nosotros.
DOMINIOS_COMUNES = {
    "t.me", "telegram.org", "telegram.me", "telegra.ph", "gmail.com", "googlemail.com", "google.com", "hotmail.com",
    "outlook.com", "live.com", "msn.com", "yahoo.com", "icloud.com", "protonmail.com", "proton.me", "mail.ru", "yandex.ru",
    "facebook.com", "instagram.com", "twitter.com", "x.com", "youtube.com", "youtu.be", "linkedin.com", "whatsapp.com",
    "wa.me", "discord.gg", "discord.com", "github.com", "githubusercontent.com", "gitlab.com", "pastebin.com", "mega.nz",
    "mediafire.com", "anonfiles.com", "gofile.io", "bit.ly", "microsoft.com", "apple.com", "amazon.com", "cloudflare.com",
    "wikipedia.org", "w3.org", "reddit.com", "urlscan.io", "shodan.io", "virustotal.com",
}


def es_dominio_comun(dominio: str) -> bool:
    d = (dominio or "").lower().strip(".")
    return any(d == c or d.endswith("." + c) for c in DOMINIOS_COMUNES)


_RE_CORREO = re.compile(r"[a-z0-9._%+\-]+@(?:[a-z0-9\-]+\.)+[a-z]{2,24}")
_RE_DOMINIO = re.compile(r"(?:[a-z0-9_\-]+\.)+[a-z]{2,24}")


def _dedup_cap(items: List[str], cap: int) -> List[str]:
    """Elimina duplicados preservando orden y recorta a `cap` elementos."""
    out: List[str] = []
    seen = set()
    for x in items:
        x = (x or "").strip()
        if not x or x.lower() in seen:
            continue
        seen.add(x.lower())
        out.append(x)
        if len(out) >= cap:
            break
    return out


def collect_pivot_seeds(summary: Dict, domain: str, breaches: Dict = None,
                        max_per_type: int = PIVOT_MAX_PER_TYPE) -> Dict[str, List[str]]:
    """
    Recoge las semillas de pivot de la 1ª pasada:
      · emails        → correos DEL DOMINIO PROPIO hallados en leaks
      · credenciales  → siempre vacío (se conserva la clave por los informes): una
                        credencial no se manda jamás a un tercero
      · dominios      → dominios y .onion RELACIONADOS (no el propio objetivo)
    """
    domain = (domain or "").lower().strip()

    # `summary['iocs']` puede ser {tipo:[...]} o el envoltorio {iocs:{...},...}.
    iocs = (summary or {}).get("iocs", {}) or {}
    if isinstance(iocs.get("iocs"), dict):
        iocs = iocs["iocs"]

    candidatos = list(iocs.get("emails_dominio", []) or []) + list(iocs.get("emails", []) or [])
    # Emails de la capa de brechas (tolerante a distintos nombres de clave).
    if isinstance(breaches, dict):
        for key in ("compromised_email_list", "emails", "compromised_emails"):
            val = breaches.get(key)
            if isinstance(val, list):
                candidatos += [e for e in val if isinstance(e, str)]

    def _propio(correo: str) -> bool:
        # `fullmatch`: un «correo:contraseña» colado en la lista no es un correo.
        if not domain or not _RE_CORREO.fullmatch(correo):
            return False
        host = correo.rsplit("@", 1)[1]
        return host == domain or host.endswith("." + domain)

    emails = [e for e in (str(c or "").strip().lower() for c in candidatos) if _propio(e)]

    # Dominios/.onion RELACIONADOS: excluye el propio objetivo, sus subdominios y
    # los servicios que aparecen en cualquier texto.
    dominios: List[str] = []
    for d in list(iocs.get("onion", []) or []) + list(iocs.get("dominios", []) or []):
        d = str(d or "").lower().strip()
        if not _RE_DOMINIO.fullmatch(d) or es_dominio_comun(d):
            continue
        if domain and (d == domain or d.endswith("." + domain)):
            continue
        dominios.append(d)

    return {
        "emails":       _dedup_cap(emails, max_per_type),
        "credenciales": [],
        "dominios":     _dedup_cap(dominios, max_per_type),
    }


def _limpiar(hit: Dict, semillas: List[str]) -> Dict:
    """Devuelve el hit sin contraseñas, o {} si no nombra la semilla de verdad
    (subcadena de otra palabra, o la página repitiendo nuestra consulta)."""
    from .vigilancia import aparece, es_eco
    texto = str(hit.get("extracto") or hit.get("texto") or "")
    termino = str(hit.get("termino") or hit.get("variante") or "")
    buscados = [termino] if termino else semillas
    limpio = dict(hit)
    if texto and not any(aparece(texto, s) and not es_eco(texto, s) for s in buscados):
        # Las fuentes recortan el extracto a 250-300 caracteres por el principio: si
        # viene cortado, la mención puede estar más allá. Se conserva, pero se dice.
        if len(texto) < 240:
            return {}
        limpio["nota"] = "el extracto está recortado y no llega a la mención: abrir la página"
    clave = False
    for campo in ("extracto", "texto", "contexto"):
        if isinstance(limpio.get(campo), str):
            limpio[campo], hay = ocultar_credenciales(limpio[campo])
            clave = clave or hay
    limpio["incluye_contrasena"] = clave or bool(hit.get("incluye_contrasena"))
    limpio["pivot"] = True
    return limpio


def run_pivot(domain: str, summary: Dict, breaches: Dict = None,
              use_tor: bool = False, max_per_type: int = PIVOT_MAX_PER_TYPE) -> Dict:
    """
    Ejecuta el pivoting: recoge semillas y relanza la búsqueda en foros y, si Tor
    está activo, en motores .onion. Devuelve {status, seeds, hits, total, consulta}.
    """
    seeds = collect_pivot_seeds(summary, domain, breaches, max_per_type)
    todas = seeds["emails"] + seeds["dominios"]

    result = {"status": "success", "seeds": seeds, "hits": [],
              "total": 0, "seeds_usadas": len(todas)}
    if not todas:
        result["status"] = "sin_semillas"
        result["consulta"] = estado.consulta(estado.OMITIDO, "no salió nada con lo que pivotar", 0, 0)
        log.info("   [*] Pivoting: no hay IOCs accionables para pivotar.")
        return result

    log.info("   [*] Pivoting sobre %d semilla(s): %d correo(s) propios · %d dominio/.onion",
             len(todas), len(seeds["emails"]), len(seeds["dominios"]))

    crudos: List[Dict] = []
    motivos: List[str] = []
    hechas, previstas = 0, len(todas)

    # 1) Foros del registro (incluye los .onion configurados en darkweb_onions.json).
    #    Una llamada por semilla: el buscador de foros solo mira los dos primeros
    #    términos de cada llamada y para en el primero que da algo.
    try:
        from .darkweb_forums import search_all_forums
        contestadas = 0
        for _s, fr in run_parallel(lambda s: search_all_forums(domain, terms=[s]), todas, max_workers=3,
                                   label="pivot_foros", timeout=PIVOT_BUDGET_S):
            if not isinstance(fr, dict):
                motivos.append(f"foros: {ocultar_secretos(fr)[:80]}")
                continue
            crudos.extend(h for h in fr.get("hits") or [] if isinstance(h, dict))
            # El propio buscador dice si los foros contestaron (si su versión lo indica).
            if "consulta" not in fr or estado.comprobado(fr):
                contestadas += 1
            else:
                motivos.append(f"foros: {estado.texto(fr)}")
        hechas += contestadas
        if contestadas < len(todas) and not motivos:
            motivos.append(f"foros: {len(todas) - contestadas} semilla(s) sin buscar por tiempo")
    except Exception as e:  # noqa: BLE001
        motivos.append(f"foros: {motivo_de_red(e, 80)}")
        log.warning("   [!] Pivoting en foros: %s", ocultar_secretos(e)[:120])

    # 2) Motores .onion (búsqueda literal de cada semilla) — solo con Tor.
    if use_tor:
        try:
            from .darkweb_sources import TOR_SEARCH_ENGINES, search_terms_in_tor_engines
            marcha = {"contestadas": 0, "previstas": len(todas) * len(TOR_SEARCH_ENGINES)}
            try:
                crudos.extend(h for h in search_terms_in_tor_engines(todas, max_terms=len(todas), info=marcha) or []
                              if isinstance(h, dict))
            finally:
                hechas, previstas = hechas + marcha["contestadas"], previstas + marcha["previstas"]
            if marcha["contestadas"] < marcha["previstas"]:
                motivos.append(f"buscadores .onion: contestaron {marcha['contestadas']} de {marcha['previstas']} búsquedas")
        except Exception as e:  # noqa: BLE001
            motivos.append(f"buscadores .onion: {motivo_de_red(e, 80)}")
            log.warning("   [!] Pivoting en buscadores .onion: %s", ocultar_secretos(e)[:120])

    # Dedup por (fuente, extracto/url).
    vistos = set()
    unicos: List[Dict] = []
    for crudo in crudos:
        h = _limpiar(crudo, todas)
        if not h:
            continue
        clave = (h.get("fuente") or h.get("foro", ""),
                 (h.get("extracto") or h.get("url") or "")[:120])
        if clave in vistos:
            continue
        vistos.add(clave)
        unicos.append(h)

    result["hits"] = unicos
    result["total"] = len(unicos)
    result["consulta"] = estado.por_cobertura(hechas, previstas, "; ".join(dict.fromkeys(motivos)))
    log.info("   [=] Pivoting: %d hit(s) nuevos a partir de IOCs", len(unicos))
    return result
