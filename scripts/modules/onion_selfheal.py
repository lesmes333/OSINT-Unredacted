#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Self-healing de direcciones .onion (foros/mercados de darkweb_onions.json).

Las .onion de foros rotan constantemente (incautaciones, rebrandings, mirrors).
Cuando un servicio conocido cae, este módulo busca una dirección FRESCA entre las
semillas .onion que la herramienta ya descubre (directorios tipo tortaxi / Hidden
Wiki), la VERIFICA en vivo por Tor, y propone actualizar darkweb_onions.json.

SEGURIDAD (importante): la dark web está llena de mirrors de phishing (clones de
Dread, etc.). Por eso, por defecto este módulo NO sobrescribe el fichero de
confianza del operador: escribe las propuestas verificadas en
`darkweb_onions.suggested.json` para revisión humana. Solo con apply=True
(flag --heal-onions-apply) se fusionan en darkweb_onions.json, y siempre con
copia de seguridad previa (.bak). Cada candidato se elige por coincidencia de
alias en el título Y por responder vivo, pero eso NO garantiza autenticidad:
la verificación final (idealmente PGP vía dark.fail/Daunt) es del operador.
"""

import json
import os
import re
import shutil
import time
from typing import Dict, List, Optional, Tuple

from bs4 import BeautifulSoup

from .utils import escribir_atomico, get_logger
from .tor_utils import onion_valida, request_with_retry, tor_session
from .darkweb_forums import (
    load_forum_targets, _looks_blocked,
    ONIONS_CONFIG_ENV, ONIONS_CONFIG_DEFAULT,
)
from .darkweb_sources import _buscar_variante, check_onion_health, discover_onion_seeds

log = get_logger()

SUGGESTED_FILE = "darkweb_onions.suggested.json"

# Alias por servicio: si aparecen en el título de una semilla o en el <title> de
# la página, indican que esa .onion pertenece a ese foro/mercado. Solo se intenta
# curar servicios listados aquí (los que el operador espera tener por .onion).
SERVICE_ALIASES: Dict[str, List[str]] = {
    "dread":         ["dread"],
    "dkforest":      ["dkforest", "dark forest", "darkforest"],
    "pitchprash":    ["pitch", "pitchprash"],
    "germania":      ["germania"],
    "darkforums":    ["darkforums", "dark forums"],
    "breachforums":  ["breachforums", "breach forums"],
    "russianmarket": ["russianmarket", "russian market"],
    "briansclub":    ["brian", "briansclub"],
    "styx":          ["styx"],
    "abacus":        ["abacus"],
    "damagelib":     ["damagelib", "damage lib"],
    "bhf":           ["bhf", "blackhat forum"],
}


def _casa_alias(texto: str, aliases: List[str]) -> bool:
    """¿El texto nombra el servicio, como palabra completa? «dread» no está en
    «dreadlocks», ni «brian» en «Brianna's shop»."""
    return any(_buscar_variante(texto or "", a) >= 0 for a in aliases)


def _aliases_for(forum: Dict) -> List[str]:
    """Tokens que identifican al servicio: alias curados + palabras del nombre."""
    key = forum.get("key", "")
    al = list(SERVICE_ALIASES.get(key, []))
    if key:
        al.append(key)
    name = re.sub(r"[()]", " ", forum.get("name", "")).lower()
    for w in re.split(r"[\s/]+", name):
        # Palabras que lleva cualquier sitio: con «market» o «forum» casaría todo.
        if len(w) >= 4 and w not in ("forum", "forums", "foro", "market", "club", "onion", "dark", "clearnet", "shop"):
            al.append(w)
    return list(dict.fromkeys(a.lower() for a in al if a))


def _verify_onion(onion: str, aliases: List[str], timeout: int = 20) -> Optional[Dict]:
    """
    Comprueba en vivo (por Tor) que la .onion responde y NO es una página de
    bloqueo/captcha. Devuelve {alive, blocked, title, matches_alias, bytes} o
    None si no responde (no resoluble / caída).
    """
    base = onion if "://" in onion else "http://" + onion
    sess = tor_session(timeout=timeout)
    r = request_with_retry(sess, base, timeout=timeout, retries=1,
                           rotate_circuit_on_fail=True, accept_status=(200,))
    if r is None:
        return None
    blocked = _looks_blocked(r.text)
    title = ""
    try:
        soup = BeautifulSoup(r.text, "html.parser")
        title = (soup.title.get_text(strip=True) if soup.title else "")[:100]
    except Exception:  # noqa: BLE001
        title = ""
    # Solo el título: un directorio o un clon que ENLAZA al foro también lo nombra en el cuerpo.
    matches = _casa_alias(title, aliases)
    return {"alive": not blocked, "blocked": blocked, "title": title,
            "matches_alias": matches, "bytes": len(r.text or "")}


def self_heal_onions(seeds: Optional[List[Dict]] = None,
                     health: Optional[List[Dict]] = None,
                     apply: bool = False,
                     max_candidates_per_service: int = 4) -> Dict:
    """
    Núcleo de la self-healing. Para cada foro cuya .onion falta o está caída,
    busca candidatos entre las semillas descubiertas (coincidencia de alias en el
    título), los verifica en vivo por Tor y registra el primero que responde sano.

    :param seeds:  semillas .onion (si None, se descubren vía discover_onion_seeds).
    :param health: resultado de check_onion_health (si None, se calcula).
    :param apply:  si True fusiona en darkweb_onions.json (con backup .bak); si
                   False escribe propuestas en darkweb_onions.suggested.json.
    :return: {healed, still_down, candidates_probed, written_to, applied, message}.
             `applied` dice si de verdad se ha escrito en el fichero de confianza.
    """
    targets = load_forum_targets()
    if seeds is None:
        seeds = discover_onion_seeds()
    if health is None:
        health = check_onion_health()

    # Mapa base .onion → estado ('down'/'blocked'/'ok') según el health check.
    estado_por_base: Dict[str, str] = {}
    for h in (health or []):
        if isinstance(h, dict) and h.get("onion"):
            estado_por_base[h["onion"].rstrip("/")] = h.get("estado", "")

    # Si no contesta NINGÚN servicio, lo caído es nuestro Tor: buscar reemplazos para
    # todos (y con apply=True escribirlos) estropearía direcciones buenas.
    if estado_por_base and all(e in ("down", "sin_comprobar") for e in estado_por_base.values()):
        msg = "ningún servicio .onion responde: parece un problema de Tor, no se cambia ninguna dirección"
        log.warning("   [!] Self-heal: %s", msg)
        return {"healed": [], "still_down": [], "candidates_probed": 0, "written_to": None,
                "applied": False, "message": msg}

    def _needs_heal(forum: Dict) -> bool:
        # Solo curamos servicios que el operador espera tener por .onion (alias curado).
        if forum.get("key") not in SERVICE_ALIASES:
            return False
        onion = forum.get("onion", "")
        if not onion:
            return True  # sin dirección → candidato a curar
        if not onion_valida(onion):
            return True  # dirección imposible: no ha rotado, está mal escrita
        base = "http://" + re.sub(r"^https?://", "", onion).split("/")[0]
        return estado_por_base.get(base.rstrip("/")) == "down"

    needy = [f for f in targets if _needs_heal(f)]

    healed: List[Dict] = []
    still_down: List[Dict] = []
    probed = 0
    used_onions: set = set()

    for forum in needy:
        aliases = _aliases_for(forum)
        # Candidatos: semillas cuyo título casa con algún alias del servicio.
        cands: List[str] = []
        for s in (seeds or []):
            onion = (s.get("onion") or "").rstrip("/")
            if not onion_valida(onion) or onion in used_onions:
                continue
            if _casa_alias(s.get("titulo") or "", aliases):
                cands.append(onion)
        cands = list(dict.fromkeys(cands))[:max_candidates_per_service]

        chosen = None
        for onion in cands:
            probed += 1
            v = _verify_onion(onion, aliases)
            # Uno vivo que no se identifica solo vale si no hay otro que sí.
            if v and v["alive"] and (v["matches_alias"] or not chosen):
                chosen = {"onion": "http://" + re.sub(r"^https?://", "", onion), "title": v["title"],
                          "matched_alias": v["matches_alias"]}
                if v["matches_alias"]:
                    break
        if chosen:
            used_onions.add(re.sub(r"^https?://", "", chosen["onion"]))
            used_onions.add(chosen["onion"])
            healed.append({"key": forum["key"], "name": forum["name"], **chosen})
        else:
            still_down.append({"key": forum["key"], "name": forum["name"],
                               "candidatos": len(cands)})

    written_to, applied = _write_result(healed, apply=apply) if healed else (None, False)

    log.info("   [=] Self-heal .onion: %d curado(s), %d sin reemplazo, %d candidato(s) probado(s)",
             len(healed), len(still_down), probed)
    return {"healed": healed, "still_down": still_down,
            "candidates_probed": probed, "written_to": written_to, "applied": applied, "message": ""}


def _write_result(healed: List[Dict], apply: bool) -> Tuple[str, bool]:
    """Escribe resultados: al fichero de confianza (apply=True) o al de sugerencias.
    Devuelve (ruta, aplicado).

    Al de confianza solo van los que se identifican con el nombre del servicio en su
    propio título; el resto se quedan en sugerencias aunque se pida aplicar."""
    path = os.getenv(ONIONS_CONFIG_ENV, ONIONS_CONFIG_DEFAULT)
    seguros = [h for h in healed if h.get("matched_alias")]
    if apply and seguros:
        current: Optional[Dict] = {}
        if os.path.isfile(path):
            try:
                with open(path, encoding="utf-8") as fh:
                    current = json.load(fh)
            except (OSError, ValueError):
                current = None
        if isinstance(current, dict):
            if os.path.isfile(path):
                # Con fecha: la segunda ejecución pisaba la única copia buena.
                shutil.copy2(path, f"{path}.bak-{time.strftime('%Y%m%d-%H%M%S')}")
            for h in seguros:
                entry = dict(current[h["key"]]) if isinstance(current.get(h["key"]), dict) else {}
                entry["onion"] = h["onion"]
                current[h["key"]] = entry
            escribir_atomico(path, json.dumps(current, indent=4, ensure_ascii=False))
            dudosos = [h for h in healed if not h.get("matched_alias")]
            if dudosos:
                _write_result(dudosos, apply=False)
            return path, True
        # Un fichero con una coma de más se trataba como vacío y se perdía entero.
        log.warning("   [!] %s no se puede leer: no se toca; las propuestas van a %s", path, SUGGESTED_FILE)
    # Modo propuesta (por defecto): fichero aparte para revisión humana.
    sug = {h["key"]: {"onion": h["onion"], "_title": h["title"],
                      "_matched_alias": h["matched_alias"]} for h in healed}
    payload = {
        "_comment": ("Propuestas de self-heal (.onion verificadas VIVAS por Tor, "
                     "casadas por alias). Revísalas y copia a darkweb_onions.json "
                     "lo que confirmes. NO verificado con PGP: comprueba autenticidad "
                     "(dark.fail/Daunt) antes de confiar."),
        **sug,
    }
    escribir_atomico(SUGGESTED_FILE, json.dumps(payload, indent=4, ensure_ascii=False))
    return SUGGESTED_FILE, False


def run_selfheal(apply: bool = False) -> Dict:
    """Runner standalone para el flag --heal-onions: descubre, sondea salud y cura."""
    log.info("[*] Self-healing de direcciones .onion (dark web)")
    log.info("   [*] Descubriendo semillas .onion frescas por Tor...")
    seeds = discover_onion_seeds()
    log.info("   [*] Sondeando salud de los .onion conocidos por Tor...")
    health = check_onion_health()
    return self_heal_onions(seeds=seeds, health=health, apply=apply)
