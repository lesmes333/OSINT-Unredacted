#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Rastro público de una identidad (un correo o un alias de la lista de vigilancia).

Sirve para la cuenta que un atacante crea en nuestro servicio: de su correo y de
su alias se mira, SOLO con consultas públicas y de lectura, si esa identidad
existe en otros sitios.

Lo que hace:
  · Correo  → perfil de Gravatar (por el hash del correo), commits y usuarios de
              GitHub con ese correo.
  · Alias   → si existe un perfil público con ese mismo nombre en servicios que
              responden de forma inequívoca (API con 200/404).

Lo que NO hace, a propósito:
  · No usa formularios de registro ni de «he olvidado la contraseña» para saber
    si un correo tiene cuenta: eso es sondear el servicio y puede avisar al titular.
  · No inicia sesión, no sigue, no escribe ni contacta con nadie.

Cómo leer el resultado: un perfil encontrado POR EL CORREO es de esa identidad
(grado B). Un perfil encontrado por el ALIAS solo dice que alguien usa ese mismo
nombre: es una pista (grado D) hasta que otro dato la confirme. Cada fila lleva
la dirección donde se puede ver el dato.
"""

import hashlib
import os
import re
import time
from typing import Callable, Dict, List, Optional
from urllib.parse import quote

import requests

from . import estado as est
from .utils import get_logger, ocultar_secretos

log = get_logger()

UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
_RE_ALIAS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,38}$")

EXISTE, NO_EXISTE, SIN_COMPROBAR = "existe", "no existe", "sin comprobar"


def _get(url: str, cabeceras: Dict = None, timeout: int = 12) -> Optional[requests.Response]:
    try:
        return requests.get(url, headers={"User-Agent": UA, "Accept": "application/json", **(cabeceras or {})},
                            timeout=timeout, allow_redirects=False)
    except Exception as e:  # noqa: BLE001
        log.debug("identidad %s: %s", url[:60], ocultar_secretos(e)[:60])
        return None


def _fila(sitio: str, estado: str, url: str = "", detalle: str = "", por: str = "alias", grado: str = "") -> Dict:
    if not grado:
        grado = "" if estado != EXISTE else ("B" if por == "correo" else "D")
    return {"sitio": sitio, "estado": estado, "url": url if estado == EXISTE else "", "detalle": detalle[:300],
            "por": por, "grado": grado}


def _es_de(d, alias: str, *campos: str) -> bool:
    """¿La respuesta es la ficha de ESE alias? Un aviso anti-bot con código 200 no lo es."""
    return isinstance(d, dict) and any(str(d.get(c) or "").lower() == alias.lower() for c in campos)


def _json(r: Optional[requests.Response]):
    try:
        return r.json() if r is not None else None
    except ValueError:
        return None


def _motivo(r: Optional[requests.Response]) -> str:
    """Por qué no se ha podido comprobar, para que no parezca que se miró."""
    if r is None:
        return "no respondió"
    if r.status_code in (403, 429):
        return f"límite de consultas o acceso denegado (HTTP {r.status_code})"
    return f"HTTP {r.status_code}" if r.status_code != 200 else "respuesta que no se entiende"


# ============================================================
# Por alias: servicios con respuesta inequívoca
# ============================================================
def _github(alias: str) -> Dict:
    token = os.getenv("GITHUB_TOKEN", "")
    r = _get(f"https://api.github.com/users/{quote(alias)}",
             {"Authorization": f"Bearer {token}"} if token else None)
    if r is None or r.status_code not in (200, 404):
        return _fila("GitHub", SIN_COMPROBAR, detalle=_motivo(r))
    if r.status_code == 404:
        return _fila("GitHub", NO_EXISTE)
    d = _json(r)
    if not _es_de(d, alias, "login"):
        return _fila("GitHub", SIN_COMPROBAR, detalle=_motivo(r))
    return _fila("GitHub", EXISTE, d.get("html_url") or f"https://github.com/{alias}",
                 f"creado {str(d.get('created_at') or '')[:10]} · {d.get('public_repos', 0)} repositorio(s)"
                 + (f" · nombre «{d['name']}»" if d.get("name") else "")
                 + (f" · {d['location']}" if d.get("location") else ""))


def _gitlab(alias: str) -> Dict:
    r = _get(f"https://gitlab.com/api/v4/users?username={quote(alias)}")
    d = _json(r)
    if r is None or r.status_code != 200 or not isinstance(d, list):
        return _fila("GitLab", SIN_COMPROBAR, detalle=_motivo(r))
    if not d:
        return _fila("GitLab", NO_EXISTE)
    return _fila("GitLab", EXISTE, d[0].get("web_url", ""), f"nombre «{d[0].get('name', '')}»")


def _simple(sitio: str, plantilla_api: str, plantilla_web: str,
            detalle: Callable[[Dict], str] = lambda d: "") -> Callable[[str], Dict]:
    """Servicio cuya API devuelve 200 y la ficha si el usuario existe, y 404 si no."""
    def fn(alias: str) -> Dict:
        r = _get(plantilla_api.format(u=quote(alias)))
        if r is None or r.status_code not in (200, 404):
            return _fila(sitio, SIN_COMPROBAR, detalle=_motivo(r))
        if r.status_code == 404:
            return _fila(sitio, NO_EXISTE)
        d = _json(r)
        if not _es_de(d, alias, "username", "login", "id"):
            return _fila(sitio, SIN_COMPROBAR, detalle=_motivo(r))
        return _fila(sitio, EXISTE, plantilla_web.format(u=alias), detalle(d))
    return fn


def _keybase(alias: str) -> Dict:
    r = _get(f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={quote(alias)}&fields=basics")
    d = _json(r)
    if r is None or r.status_code != 200 or not isinstance(d, dict) or "them" not in d:
        return _fila("Keybase", SIN_COMPROBAR, detalle=_motivo(r))
    ellos = [x for x in d.get("them") or [] if x]
    return _fila("Keybase", EXISTE, f"https://keybase.io/{alias}") if ellos else _fila("Keybase", NO_EXISTE)


def _hackernews(alias: str) -> Dict:
    r = _get(f"https://hacker-news.firebaseio.com/v0/user/{quote(alias)}.json")
    if r is None or r.status_code != 200:
        return _fila("Hacker News", SIN_COMPROBAR, detalle=_motivo(r))
    d = _json(r)
    if d is None and (getattr(r, "text", "") or "").strip() != "null":      # «null» es su forma de decir que no existe
        return _fila("Hacker News", SIN_COMPROBAR, detalle=_motivo(r))
    return (_fila("Hacker News", EXISTE, f"https://news.ycombinator.com/user?id={alias}") if isinstance(d, dict)
            else _fila("Hacker News", NO_EXISTE))


def _telegram_web(alias: str) -> Dict:
    """Página pública t.me/<alias>: si el nombre está en uso muestra su título."""
    r = _get(f"https://t.me/{quote(alias)}", {"Accept": "text/html"})
    if r is None or r.status_code != 200:
        return _fila("Telegram (nombre público)", SIN_COMPROBAR, detalle=_motivo(r))
    m = re.search(r'<div class="tgme_page_title"[^>]*>\s*<span[^>]*>(.*?)</span>', r.text, re.S)
    if not m:
        # Un nombre libre enseña la página de contacto de t.me sin título; otra cosa es un aviso.
        if 'class="tgme_' not in r.text:
            return _fila("Telegram (nombre público)", SIN_COMPROBAR, detalle=_motivo(r))
        return _fila("Telegram (nombre público)", NO_EXISTE)
    titulo = re.sub(r"<[^>]+>", "", m.group(1)).strip()
    extra = re.search(r'<div class="tgme_page_extra">(.*?)</div>', r.text, re.S)
    return _fila("Telegram (nombre público)", EXISTE, f"https://t.me/{alias}",
                 f"«{titulo}»" + (f" · {re.sub(r'<[^>]+>', '', extra.group(1)).strip()}" if extra else ""))


POR_ALIAS: List[Callable[[str], Dict]] = [
    _github, _gitlab, _keybase, _hackernews, _telegram_web,
    _simple("Docker Hub", "https://hub.docker.com/v2/users/{u}/", "https://hub.docker.com/u/{u}",
            lambda d: f"alta {str(d.get('date_joined') or '')[:10]}"),
    _simple("Codeberg", "https://codeberg.org/api/v1/users/{u}", "https://codeberg.org/{u}",
            lambda d: f"creado {str(d.get('created') or '')[:10]}"),
    _simple("dev.to", "https://dev.to/api/users/by_username?url={u}", "https://dev.to/{u}",
            lambda d: f"alta {d.get('joined_at', '')}"),
    _simple("Lichess", "https://lichess.org/api/user/{u}", "https://lichess.org/@/{u}",
            lambda d: "cuenta cerrada" if d.get("disabled") else ""),
]


# ============================================================
# Por correo
# ============================================================
def gravatar(correo: str) -> Dict:
    h = hashlib.md5(correo.strip().lower().encode()).hexdigest()   # noqa: S324 (es el identificador que define Gravatar)
    r = _get(f"https://gravatar.com/{h}.json")
    if r is None or r.status_code not in (200, 404):
        return _fila("Gravatar", SIN_COMPROBAR, detalle=_motivo(r), por="correo")
    if r.status_code == 404:
        return _fila("Gravatar", NO_EXISTE, por="correo")
    d = _json(r)
    if not isinstance(d, dict) or not d.get("entry"):
        return _fila("Gravatar", SIN_COMPROBAR, detalle=_motivo(r), por="correo")
    e = d["entry"][0]
    cuentas = ", ".join(f"{a.get('shortname')}: {a.get('url')}" for a in e.get("accounts") or [] if isinstance(a, dict))
    return _fila("Gravatar", EXISTE, e.get("profileUrl") or f"https://gravatar.com/{h}",
                 " · ".join(x for x in (f"nombre «{e.get('displayName')}»" if e.get("displayName") else "",
                                        e.get("currentLocation") or "", f"cuentas enlazadas: {cuentas}" if cuentas else "") if x),
                 por="correo")


def github_por_correo(correo: str) -> List[Dict]:
    token = os.getenv("GITHUB_TOKEN", "")
    if not token:
        return [_fila("GitHub (correo en commits y perfiles)", SIN_COMPROBAR, detalle="falta GITHUB_TOKEN", por="correo")]
    cab = {"Authorization": f"Bearer {token}", "X-GitHub-Api-Version": "2022-11-28"}
    out = []
    r = _get(f"https://api.github.com/search/users?q={quote(correo)}+in:email", cab)
    d = _json(r)
    if r is None or r.status_code != 200 or not isinstance(d, dict) or (d.get("incomplete_results") and not d.get("items")):
        out.append(_fila("GitHub (perfil con ese correo)", SIN_COMPROBAR, detalle=_motivo(r), por="correo"))
    elif not d.get("items"):
        out.append(_fila("GitHub (perfil con ese correo)", NO_EXISTE, por="correo"))
    else:
        for it in d["items"][:5]:
            # La búsqueda de GitHub es aproximada: solo es «el perfil de ese correo» si
            # la ficha pública lo enseña. Si no, es una pista.
            ficha = _json(_get(f"https://api.github.com/users/{quote(str(it.get('login') or ''))}", cab))
            suyo = isinstance(ficha, dict) and str(ficha.get("email") or "").lower() == correo.lower()
            out.append(_fila("GitHub (perfil con ese correo)", EXISTE, it.get("html_url", ""),
                             f"usuario {it.get('login')}" + ("" if suyo else " · su ficha pública no enseña ese correo: sin confirmar"),
                             por="correo", grado="B" if suyo else "D"))
    time.sleep(2)
    r = _get(f"https://api.github.com/search/commits?q=author-email:{quote(correo)}&per_page=5", cab)
    d = _json(r)
    if r is None or r.status_code != 200 or not isinstance(d, dict):
        out.append(_fila("GitHub (commits firmados con ese correo)", SIN_COMPROBAR, detalle=_motivo(r), por="correo"))
    elif not d.get("total_count") and d.get("incomplete_results"):
        out.append(_fila("GitHub (commits firmados con ese correo)", SIN_COMPROBAR, detalle="GitHub cortó la búsqueda a medias", por="correo"))
    elif not d.get("total_count"):
        out.append(_fila("GitHub (commits firmados con ese correo)", NO_EXISTE, por="correo"))
    else:
        for it in d.get("items", [])[:5]:
            c = it.get("commit") or {}
            firma = str((c.get("author") or {}).get("email") or "").lower()
            if firma and firma != correo.lower():
                continue            # coincidencia aproximada del buscador: lo firma otro correo
            out.append(_fila("GitHub (commits firmados con ese correo)", EXISTE, it.get("html_url", ""),
                             f"{(it.get('repository') or {}).get('full_name', '')} · "
                             f"{str((c.get('author') or {}).get('date') or '')[:10]} · firmado como "
                             f"«{(c.get('author') or {}).get('name', '')}» · {d['total_count']} commit(s) en total",
                             por="correo"))
        if not any(f["sitio"].startswith("GitHub (commits") for f in out):
            out.append(_fila("GitHub (commits firmados con ese correo)", NO_EXISTE, por="correo"))
    return out


# ============================================================
# Orquestación
# ============================================================
def alias_de(correo: str) -> str:
    """El nombre de usuario que hay delante de la arroba, si sirve como alias."""
    local = correo.split("@", 1)[0].strip()
    return local if _RE_ALIAS.match(local) and not local.isdigit() else ""


def investigar(correos: List[str] = None, alias: List[str] = None, cache=None, pausa: float = 0.6) -> Dict:
    """Devuelve {"identidades": [{"valor", "tipo", "filas": [...]}], "resumen": {...}}.

    `cache`: una `vigilancia.Cache` opcional (clave por identidad) para no repetir
    las consultas en el mismo día.
    """
    vistos, objetivos = set(), []
    for c in correos or []:
        c = c.strip().lower()
        if c and c not in vistos:
            vistos.add(c)
            objetivos.append((c, "correo"))
            a = alias_de(c)
            if a and a.lower() not in vistos:
                vistos.add(a.lower())
                objetivos.append((a, "alias"))
    for a in alias or []:
        a = a.strip()
        if a and a.lower() not in vistos and _RE_ALIAS.match(a):
            vistos.add(a.lower())
            objetivos.append((a, "alias"))
    out = []
    for valor, tipo in objetivos:
        filas = cache.leer("identidad", valor) if cache is not None else None
        if filas is None:
            if tipo == "correo":
                filas = [gravatar(valor)] + github_por_correo(valor)
            else:
                filas = []
                for fn in POR_ALIAS:
                    filas.append(fn(valor))
                    time.sleep(pausa)
            # Con algo sin comprobar no se da por hecho el día: la siguiente pasada lo
            # reintenta. (Que falte la clave no se arregla reintentando.)
            if cache is not None and all(f["estado"] != SIN_COMPROBAR or f["detalle"].startswith("falta ") for f in filas):
                cache.guardar("identidad", valor, filas)
        out.append({"valor": valor, "tipo": tipo, "filas": filas})
    todas = [f for o in out for f in o["filas"]]
    pendientes = [f for f in todas if f["estado"] == SIN_COMPROBAR]
    motivo = ("sin comprobar: " + ", ".join(sorted({f["sitio"] for f in pendientes}))) if pendientes else ""
    return {"identidades": out, "fecha": time.strftime("%Y-%m-%d %H:%M:%S"),
            "consulta": est.por_cobertura(len(todas) - len(pendientes), len(todas), motivo),
            "resumen": {"existe": sum(1 for f in todas if f["estado"] == EXISTE),
                        "no_existe": sum(1 for f in todas if f["estado"] == NO_EXISTE),
                        "sin_comprobar": sum(1 for f in todas if f["estado"] == SIN_COMPROBAR)}}


def a_markdown(res: Dict, titulo: str = "Rastro público de las identidades vigiladas") -> str:
    if not (res or {}).get("identidades"):
        return ""
    out = [f"### {titulo}", "",
           "Solo consultas públicas de lectura. Un perfil hallado por el **correo** es de esa identidad; uno hallado por "
           "el **alias** solo indica que alguien usa ese mismo nombre (pista, grado D).", ""]
    for o in res["identidades"]:
        out += [f"**{o['valor']}** ({o['tipo']})", "", "| Sitio | Resultado | Grado | Detalle | Enlace |", "|---|---|---|---|---|"]
        for f in o["filas"]:
            out.append(f"| {f['sitio']} | {f['estado']} | {f['grado'] or '—'} | {f['detalle'].replace('|', '/').replace('<', '&lt;').replace(chr(10), ' ') or '—'} | "
                       f"{'[abrir](' + f['url'] + ')' if f['url'] else '—'} |")
        out.append("")
    return "\n".join(out)


def a_html(res: Dict, titulo: str = "Rastro público de las identidades vigiladas") -> str:
    from html import escape as e
    if not (res or {}).get("identidades"):
        return ""
    out = [f"<h3>{e(titulo)}</h3><p class='muted'>Solo consultas públicas de lectura. Un perfil hallado por el <b>correo</b> "
           "es de esa identidad; uno hallado por el <b>alias</b> solo indica que alguien usa ese mismo nombre (pista, grado D).</p>"]
    for o in res["identidades"]:
        filas = "".join(
            f"<tr><td>{e(f['sitio'])}</td><td>{'<b>existe</b>' if f['estado'] == EXISTE else e(f['estado'])}</td>"
            f"<td>{e(f['grado'] or '—')}</td><td>{e(f['detalle'] or '—')}</td><td>"
            + (f"<a href='{e(f['url'])}' target='_blank' rel='noreferrer noopener'>abrir</a>" if f["url"] else "—")
            + "</td></tr>" for f in o["filas"])
        out.append(f"<p><b><code>{e(o['valor'])}</code></b> ({e(o['tipo'])})</p><div class='tablewrap'><table><thead><tr>"
                   "<th>Sitio</th><th>Resultado</th><th>Grado</th><th>Detalle</th><th>Enlace</th></tr></thead><tbody>"
                   + filas + "</tbody></table></div>")
    return "\n".join(out)
