#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Extracción y exportación de IOCs (Indicators of Compromise) detectados en la
dark web y demás fuentes de exposición.

Convierte los extractos de texto crudo recolectados por las capas de dark web
(menciones en foros, leak sites, paste sites, canales Telegram, motores .onion)
en indicadores estructurados y accionables:

  · Emails (resaltando los del dominio objetivo)
  · Credenciales filtradas (email:contraseña / usuario:contraseña): se guarda DE
    QUIÉN es y que llevaba contraseña, nunca la contraseña
  · Dominios y subdominios del objetivo
  · Direcciones IPv4 e IPv6 públicas
  · Hashes (MD5 / SHA1 / SHA256 / SHA512) de muestras; no los que hacen de contraseña
  · Direcciones de criptomoneda (BTC / ETH / XMR) — rescates, pagos de carding
  · Identificadores CVE
  · Servicios .onion mencionados

Exporta a JSON (estructurado) y CSV (una fila por IOC) listos para ingerir en
un SIEM/TIP o compartir con el equipo de respuesta.

Todo es análisis pasivo de texto ya recolectado: no genera tráfico de red.
"""

import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import time
from typing import Dict, List, Set, Tuple

from .tor_utils import onion_valida
from .utils import celda_csv, escribir_atomico, get_logger

log = get_logger()

# ─────────────────────────────────────────────────────────────────────────────
# Patrones de detección
# ─────────────────────────────────────────────────────────────────────────────
# El apóstrofo vale entre letras («o'brien@…»); no la comilla de «'ana@…'» ni la de «N'ana@…'» (SQL, Python).
_APOSTROFO = r"'(?<=[A-Za-z]')(?<!\b(?-i:[NBUbur])')(?=[A-Za-z])"
_LOCAL = r"[A-Za-z0-9._%+\-]{1,64}(?:" + _APOSTROFO + r"[A-Za-z0-9._%+\-]{1,64}){0,2}"
# Un dominio puede llevar eñes y tildes. Dos guiones seguidos solo van en «xn--»: en «ejemplo.com--clave.x»
# separan el correo de su contraseña.
_PARTE = r"(?:xn--)?(?:[^\W_]|-(?!-)){1,63}"
_TLD = r"(?:xn--[A-Za-z0-9\-]{2,59}|[A-Za-z]{2,24}|[^\W\d_A-Za-z]{2,24})"
_DOMINIO = r"(?:" + _PARTE + r"\.){1,8}" + _TLD
RE_CORREO = re.compile(_LOCAL + "@" + _DOMINIO)
# Al leer un volcado, dos guiones seguidos tampoco son parte del nombre: en «correo----clave----otro@…» son el
# separador, y si no la contraseña se tomaba por el principio del segundo correo.
_LOCAL_SUELTO = r"[A-Za-z0-9._%+]{1,64}+(?:(?:-|" + _APOSTROFO + r")[A-Za-z0-9._%+]{1,64}+){0,8}-?"
_RE_EMAIL = re.compile(r"\b" + _LOCAL_SUELTO + "@" + _DOMINIO + r"\b")
# «ana[at]ejemplo[.]com»: escrito así para que no lo lean los programas.
_AT, _PUNTO = (r"\s?[\[({]\s?(?:" + x + r")\s?[\])}]\s?" for x in ("at|arroba|@", r"\.|dot|punto"))
_RE_DISFRAZ = re.compile(_AT + "|" + _PUNTO, re.I)
_RE_CORREO_DISFRAZADO = re.compile(
    "(" + _LOCAL + ")(?:@|" + _AT + ")((?:" + _PARTE + r"(?:\.|" + _PUNTO + ")){1,8}" + _TLD + ")", re.I)

# Usuario:contraseña sin correo (formato típico de combolists). El par con correo y
# el de «dirección:usuario:contraseña» los resuelve `ocultar_credenciales`.
_RE_CRED_USER = re.compile(
    r"\b([a-zA-Z0-9._\-]{3,32}):([^\s:,;\"'<>]{4,64})"
)

# IPv4 (se valida después con ipaddress para descartar privadas/reservadas).
_RE_IPV4 = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

# IPv6 — en vez de un regex por alternancia (que trocea las formas comprimidas
# con '::'), capturamos un "candidato" formado solo por hex y ':' y dejamos que
# ipaddress decida si es una IPv6 real. Exigir >=2 ':' descarta horas (12:34) y
# fragmentos sueltos. Es el enfoque más fiable para IPv6.
_RE_IPV6_CANDIDATE = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f:]{4,45}")

# Hashes — longitudes exactas con límites de palabra para evitar falsos positivos.
# Orden de extracción: SHA512 → SHA256 → SHA1 → MD5 (el más largo primero, para
# no trocear un hash largo en varios cortos).
_RE_SHA512 = re.compile(r"\b[a-fA-F0-9]{128}\b")
_RE_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
_RE_SHA1 = re.compile(r"\b[a-fA-F0-9]{40}\b")
_RE_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")

# Criptomonedas.
_RE_BTC = re.compile(r"\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_RE_ETH = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
_RE_XMR = re.compile(r"\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")

# CVE.
_RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

# Servicios .onion (v2 16 chars / v3 56 chars).
_RE_ONION = re.compile(r"\b[a-z2-7]{16}(?:[a-z2-7]{40})?\.onion\b")

# Dominios / subdominios genéricos (uno o más labels + TLD alfabético).
_RE_DOMAIN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.){1,12}[a-zA-Z]{2,24}\b"
)

# Extensiones de archivo que el regex de dominio confundiría con un TLD
# (example.txt, base.sql, dump.rar…). Se descartan como dominios.
_FILE_EXTENSIONS = {
    "txt", "sql", "csv", "json", "xml", "log", "zip", "rar", "gz", "tar",
    "7z", "png", "jpg", "jpeg", "gif", "pdf", "doc", "docx", "xls", "xlsx",
    "exe", "dll", "bin", "bat", "sh", "py", "php", "js", "css", "html",
    "htm", "md", "yml", "yaml", "ini", "conf", "bak", "db", "sqlite",
}

# Campos de los dicts de resultados dark web que contienen texto libre útil.
_TEXT_FIELDS = (
    "extracto", "contexto", "texto", "description", "desc", "title",
    "nombre", "victima", "post_title",
)

# Palabras que, delante o detrás de los dos puntos, dicen que el par NO es una
# credencial («Precio:1000USD», «sha256:ab12…», «https://…»). Filtro conservador.
_CRED_NOISE = {"http", "https", "www", "com", "org", "net", "html", "php", "ftp", "ssh", "tcp", "udp",
               "price", "precio", "size", "date", "fecha", "time", "hora", "contact", "contacto", "telegram",
               "channel", "canal", "version", "port", "puerto", "hash", "md5", "sha1", "sha256", "sha512",
               "sha384", "sha-1", "sha-256", "sha-512", "imphash", "ja3", "ja4", "uuid", "guid", "link", "url", "host", "localhost", "image", "tag", "total",
               "country", "pais", "status", "data", "javascript", "mailto", "file", "blob"}
# Lo mismo para un dominio («servidor:malo.example») y para un correo («usuario:ana@…»).
_ETIQUETAS_IOC = _CRED_NOISE | {"dominio", "dominios", "domain", "domains", "servidor", "server", "sitio", "site", "web", "c2",
                                "ioc", "onion", "mirror", "espejo", "dns", "panel", "muestra", "sample",
                                "subdomain", "subdominio", "hostname"}
_ETIQUETAS_CORREO = _CRED_NOISE | {"email", "e-mail", "correo", "mail", "user", "usuario", "username", "login", "cuenta",
                                   "account", "from", "to", "cc", "de", "para", "victima", "víctima", "victim", "empleado", "employee"}


# ─────────────────────────────────────────────────────────────────────────────
# Contraseñas: ocultarlas SIEMPRE antes de guardar o de enseñar un texto
# ─────────────────────────────────────────────────────────────────────────────
# Dos marcas distintas: la primera afirma que ahí había una contraseña; la segunda
# solo tapa algo que podría serlo («contacto@… : 600…») sin darlo por filtración.
CLAVE_OCULTA = "<contraseña oculta>"
TEXTO_OCULTO = "<texto oculto>"
# Las repeticiones van acotadas para que un texto hostil no dispare el tiempo.
# Mientras se procesa, cada marca es UN carácter de uso privado: así ninguna regla
# posterior la confunde con el texto que tapa.
_M1, _M2 = "\ue000", "\ue001"
_NM = r"[^\s\ue000\ue001]"
_CORREO = "(?:" + _LOCAL_SUELTO + ")?@" + _DOMINIO
_RE_DUENO = r"(?<!\w)(" + _CORREO.replace("A-Za-z0-9._", r"\w.") + ")"      # entero también con tilde o eñe: «muñoz@…»
# La contraseña llega hasta el siguiente espacio, salvo que detrás venga la URL
# del formato «correo:contraseña:https://…» (esa parte interesa conservarla).
_CLAVE = _NM + r"+?(?=[:;|](?:https?|android)://|[\s\ue000\ue001]|$)"

_RE_URL_CON_CLAVE = re.compile(r"(?P<pre>\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/]{0,64}:)(?P<clave>[^\s/\ue000\ue001]+)(?=@)", re.I)
# «https://sitio:correo:contraseña» no es «https://usuario:contraseña@servidor»: detrás del correo
# hay otro campo (que no es el puerto) y lo de delante es un nombre de máquina, no «ana.perez».
_RE_ES_ULP = re.compile(r"(?:https?|android)://(?:(?:[a-z0-9_\-]{1,63}\.){2,8}[a-z]{2,24}|[a-z0-9_\-]{1,63}\.[a-z]{2,4})"
                        r":(?:\d{2,5}\s?[:;|])?"
                        + _CORREO + r"[:;|](?!\d{2,5}(?!\w))[^\s/]", re.I)
# El servidor que sigue a la contraseña de una web, cuando detrás de él ya empieza otra cosa.
_RE_SERVIDOR_Y_FIN = re.compile(r"@(?:[A-Za-z0-9\-]{1,63}\.){1,8}[A-Za-z]{2,24}(?::\d{2,5})?(?=[,;|\"'<>)\]]|[?#]\w+=)")
# dirección:usuario:contraseña (formato «ULP» de los registros de infostealers)
_RE_ULP = re.compile(
    r"(?<![@\w.\-])(?P<url>(?:android://[^\s:/]+/?|(?:https?://)?(?:[A-Za-z0-9_\-]{1,63}\.){1,8}[A-Za-z]{2,24}(?::\d{2,5})?(?:/[^\s:;|]*)?))"
    r"(?P<s1>\s?[:;|]\s?)(?!\d{2,5}[:;|]" + _CORREO + r"[:;|])(?P<quien>[^\s:;|/<>]{2,64})(?P<s2>[:;|])"
    r"(?!(?:https?|android)://)(?P<clave>" + _CLAVE + ")", re.I)
_RE_PAR_CORREO = re.compile(
    r"(?P<quien>" + _CORREO + r")(?P<sep>[\"']?\s*[:;|]\s*[\"']?|[>\]*`]{1,3}[:|][\"'(\[<`*]{0,3})(?![\"'])(?!" + _CORREO + r")(?P<clave>" + _CLAVE + ")")
# «correo clave», «correo,clave», «correo / clave», «correo => clave» y «correo (clave)»: sin los
# dos puntos, lo de detrás puede ser cualquier palabra, así que solo cuenta si tiene pinta de contraseña.
_RE_PAR_FLOJO = re.compile(
    r"(?P<quien>" + _CORREO + r")(?P<sep>[\"']?(?:\s*,\s*|\s+[/\-–—]\s+|\s*(?:=>|->|→|=)\s*|\s+)[\"'(]?)(?!" + _CORREO + r")"
    r"(?P<clave>[^\s,\"'\ue000\ue001]{6,256})")
# «<correo>; clave», «**correo** clave»: con el correo entre marcas, como en los mensajes de Telegram.
_RE_PAR_CIERRE = re.compile(
    r"(?P<quien>" + _CORREO + r")(?P<sep>[\"']?[>\])*`]{1,3}[\"']?(?:\s*[,:;|=~\-–—：]{1,4}\s*|\s+)[\"'(\[<`*]{0,3})(?!" + _CORREO + r")"
    r"(?P<clave>[^\s,\"'\ue000\ue001]{6,256})")
# «correo----clave», «correo~clave», «correo#clave»… y, detrás, a veces otro campo con el mismo separador.
_RE_PAR_RAYAS = re.compile(
    r"(?P<quien>" + _CORREO + r")(?P<sep>[\"']?\s*(?P<raya>-{2,}|~+|(?<!\s)#+|\\t|\\+(?![nru\"'/])|：|%3A)\s*[\"']?)(?!" + _CORREO + r")"
    r"(?P<clave>[^\s\"'\ue000\ue001]{3,256})")
# Un campo suelto de una fila («1,correo,Ana,clave», «VALUES (1,'correo','Ana','clave')»).
_RE_CAMPO = re.compile(
    r"(?P<sep>(?:^|[,;|\t]|\((?=[\"'`])) {0,2}(?:N(?='))?[\"'`]?)(?P<clave>[^\s,;|\"'`()\ue000\ue001]{6,64})"
    r"(?=[\"'`]? {0,2}(?:[,;|\t]|$)|[\"'`] ?\))", re.M)
_RE_FILA_CON_CORREO = re.compile(_CORREO + r"[\"'`>]? {0,2}[,;|\t]|[,;|\t(] {0,2}N?[\"'`<]?" + _CORREO)
# «https://panel.ejemplo.com/login ana.perez Verano2026» (o con « | » en medio): el mismo registro de
# infostealer separado por espacios. Una frase normal tiene esa forma, así que solo se tapa.
_RE_ULP_ESPACIOS = re.compile(
    r"(?<![@\w.\-/])(?P<url>(?:android://[^\s:/]{1,256}|(?:https?://)?(?:(?:[A-Za-z0-9_\-]{1,63}\.){1,8}[A-Za-z]{2,24}|(?:\d{1,3}\.){3}\d{1,3}))"
    r"(?::\d{2,5})?/[^\s;|<>\ue000\ue001]{0,512})(?P<s1>\s+(?:\|\s+)?)(?P<quien>[^\s:;|/<>\ue000\ue001]{2,64})(?P<s2>\s+(?:\|\s+)?)"
    r"(?P<clave>[^\s\ue000\ue001]{6,256})", re.I)
# usuario:clave@servidor sin «https://» delante (órdenes y cadenas de conexión). Con otro campo
# detrás es «usuario:correo:clave», y ahí lo del medio es un correo. El usuario puede ser un correo.
_RE_CLAVE_EN_HOST = re.compile(
    r"(?<![\w.@/:\-])(?P<quien>" + _CORREO + r"|[\w.\-]{2,64}):(?P<clave>[^\s:/|;,<>\"'\ue000\ue001]{6,64})"
    r"(?=@(?:[A-Za-z0-9\-]{1,63}\.){1,8}[A-Za-z0-9]{1,24}(?![\w\-|;]|\.\w|\s?:(?!\d{2,5}(?!\w))))")
# «Пароль», «Passwort»… Los volcados se anuncian en muchos idiomas.
_ETIQUETAS_ES = (r"contrasenya|пароль|passwor[td]|kennwort|wachtwoord|mot\s+de\s+passe|senha|parola|has[lł]o|[sş]ifre|密码")
_RE_ETIQUETADA = re.compile(
    r"(?i)(?P<et>(?:[\w.\-]{0,40}(?:password|passwd|contrase[nñ]a)|(?<![A-Za-z0-9])(?:[\w.\-]{0,40}[_.\-])?(?:pass|pwd|clave)"
    r"|(?<![\w.])(?:[\w\-]{0,40}[_\-])?(?:pw|" + _ETIQUETAS_ES + r")|密码)\d*)"
    r"(?P<sep>[\"']?\s*(?:=>|[:=：])\s*)(?P<clave>\"[^\"\n\ue000\ue001]*\"|'[^'\n\ue000\ue001]*'|" + _NM + "+)")
# «Password» y las demás etiquetas, cuando ocupan el sitio en el que se espera la contraseña.
_ETIQUETA = (r"(?:[\w.\-]{0,20}[_.\-])?(?:password|passwd|pass|pwd|pw|clave|contrase[nñ]a|secret|token|api[_\-]?key|"
             + _ETIQUETAS_ES + r")\d{0,2}")
_RE_EMPIEZA_ETIQUETA = re.compile(
    "(?i)" + _ETIQUETA + r"[\"']?(?P<e1>\s*)(?:=>|[:=：])(?P<e2>\s*)(?P<comilla>[\"']?)(?!(?:https?|android)://)\S")
_RE_ETIQUETA_TAPADA = re.compile("(?i)" + _ETIQUETA + r"[^\w\ue000\ue001]*[\ue000\ue001]")
# ¿Lo que sigue es un servidor («@db.ejemplo.com», «@ejemplo.com:3306») y no el dominio de un correo?
_RE_SERVIDOR = re.compile(r"@(?:[\w.\-]+(?P<puerto>:\d{2,5})(?!\w)|(?:[\w\-]+\.){2,}[A-Za-z])")
# «Password Secreta123», «la contraseña es Secreta123» y «pass Secreta123».
_RE_ETIQUETA_SUELTA = re.compile(
    r"(?i)(?P<et>(?<!\w)(?:passwd|pass|pwd|(?<!\.)pw|clave|contrase[nñ]a|" + _ETIQUETAS_ES + r"))"
    r"(?P<sep>[ \t]+(?:(?:es|is|era|was|->|→|[\-–—|])[ \t]+)?)(?P<clave>[^\s,\"'\ue000\ue001]{6,256})")
_RE_SECRETO = re.compile(
    r"(?i)(?P<et>[\w.\-]{0,40}(?:secret|token|api[_\-]?key)\d*)(?P<sep>[\"']?\s*(?:=>|[:=])\s*)"
    r"(?P<clave>\"[^\"\n\ue000\ue001]*\"|'[^'\n\ue000\ue001]*'|" + _NM + "+)")
_RE_PAR_SUELTO = re.compile(r"(?<![\w.@/\-])(?P<quien>[\w.\-]{3,64})(?P<sep>[:;|])(?!//|@)(?!\S*[\ue000\ue001])(?![^\s@]{0,200}@(?:[A-Za-z0-9\-]{1,63}\.){1,8}[A-Za-z])(?P<clave>\S{4,})")

_RE_SOLO_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)

_NO_ES_CLAVE = {"none", "null", "nil", "true", "false", "required", "optional", "string", "str", "text", "input", "undefined",
                "password", "passwd", "pass", "pwd", "contraseña", "clave", "secret", "yes", "no", "si", "sí", "empty",
                "your_password", "yourpassword", "your-password", "user", "username", "xxx", "xxxx", "xxxxxx", "example", "ejemplo"}


# Un símbolo delante y luego mayúsculas, minúsculas y cifras, sin cerrar ningún paréntesis ni
# llave: las variables («$DB_PASS1», «%(pass1)s») no se escriben así.
_RE_CLAVE_CON_SIMBOLO = re.compile(r"[$<{\[(%](?=\S*[a-z])(?=\S*[A-Z])(?=\S*\d)[^\s(){}\[\]<>%]{5,}")


def _es_marcador(clave: str) -> bool:
    """¿El valor es código o un hueco («${DB_PASS}», «required», «****») y no una contraseña?"""
    c = clave.strip("\"'").rstrip(".,;)")
    return (not c or c.lower() in _NO_ES_CLAVE or c[0] in "$<{[(%" or not re.search(r"[A-Za-z0-9]", c)
            or bool(re.match(r"(?i)(process\.env|os\.|env[.\[(]|getenv|self\.|this\.|config[.\[]|settings\.|req\.|args\.|https?://)", c))
            or "(" in c)


def parece_clave(clave: str) -> bool:
    """¿El texto tiene pinta de contraseña por sí solo (sin fiarse del separador)?"""
    c = clave.strip("\"'")
    if len(c) < 6 or _es_marcador(c) or re.match(r"(?i)(https?:|www\.|tel\b|/|~|@)", c):
        return False
    return bool(re.search(r"[A-Za-z]", c)) and bool(re.search(r"[0-9!#$%&*+=?^]", c))


# Palabras con letras y cifras que van detrás de un correo y no son contraseñas: fechas y
# horas, versiones, ficheros, dominios, teléfonos, medidas, carteras y CVE.
_RE_NO_CLAVE_SUELTA = re.compile(
    r"(?i)(?:\d{1,4}[-/.:]\d{1,2}(?:[-/.:T]|$).*|v?\d+(?:[.,]\d+)+\S*|\d+(?:[a-z]{1,4}|%|[€$])|[+(]?\d[\d().\-]*|[a-z]+:.*|"
    r".*[/\\\\].*|bc1[a-z0-9]{25,}|0x[0-9a-f]{40}|cve-\d.*|(?:[a-z0-9_\-]+\.)+[a-z][a-z0-9]{1,5})")


def _dominio_dudoso(palabra: str) -> bool:
    """¿Tiene forma de dominio pero se escribe como una contraseña («Verano2026.Madrid»)?
    Un dominio se escribe en minúsculas; mezclar mayúsculas, minúsculas y cifras es de clave."""
    return (bool(_RE_DOMAIN.fullmatch(palabra)) and palabra.rsplit(".", 1)[-1].lower() not in _FILE_EXTENSIONS
            and all(re.search(x, palabra) for x in (r"[a-z]", r"[A-Z]", r"\d")))


def _clases(clave: str) -> int:
    """Cuántas de estas tres cosas lleva: minúsculas, mayúsculas y símbolos."""
    return sum(bool(re.search(x, clave)) for x in (r"[a-z]", r"[A-Z]", r"[!#$%&*+=?^@]"))


def _clave_suelta(clave: str) -> Tuple[bool, bool]:
    """(¿hay que taparla?, ¿es seguro que es una contraseña?) de una palabra que va detrás de
    un correo o de «password» sin dos puntos. Se tapa si mezcla letras y cifras; se afirma
    solo si además mezcla mayúsculas y minúsculas o lleva símbolos («Secreta123»)."""
    c = clave.rstrip(".,;:!?)")
    if len(c) < 6 or not re.search(r"\d", c) or not parece_clave(c):
        return False, False
    if _RE_NO_CLAVE_SUELTA.fullmatch(c):
        return _dominio_dudoso(c), False
    return True, _clases(c) >= 2 and not re.match(r"-{0,2}[a-z_\-]{2,30}=", c)      # «--port=8080», «id=a1b2»


def _es_etiqueta(clave: str, detras: str) -> bool:
    """¿Lo que hay donde se espera la contraseña es su etiqueta («correo | Password: clave»)? Taparla a
    ella dejaba la contraseña a la vista y sin nada delante que la delatara."""
    m = _RE_EMPIEZA_ETIQUETA.match(clave + detras)
    if _RE_ETIQUETA_TAPADA.match(clave + detras):
        return True
    if m:                       # pegada («correo:pass:word1») puede ser la propia contraseña: se tapa entera
        return bool(m.group("e1") or m.group("e2") or m.group("comilla") or "=" in m.group(0))
    m = _RE_ETIQUETA_SUELTA.match(clave + detras)
    return bool(m) and _clave_suelta(m.group("clave"))[0]


def _sin_disfraz(texto: str) -> str:
    """Los correos escritos «ana[at]ejemplo[.]com», como se leen."""
    if not _RE_DISFRAZ.search(texto):
        return texto
    return _RE_CORREO_DISFRAZADO.sub(lambda m: m.group(1) + "@" + _RE_DISFRAZ.sub(".", m.group(2)), texto)


_RE_CORREO_Y_LO_SIGUIENTE = re.compile(_CORREO + r"[\s:;|,/=>(\-–—→\"'~#\\：)\]*`]{1,8}[^\s<]*")


def recortar_tapado(tapado: str, ini: int, fin: int) -> Tuple[str, bool]:
    """Recorte de un texto ya tapado sin partir ninguna marca. Devuelve (recorte, ¿lleva
    una contraseña?)."""
    if 0 < ini < len(tapado):
        # Sin su correo delante, una contraseña con forma de dominio («verano.madrid») se
        # tomaría por un indicador: si el corte los separa, tampoco se enseña.
        ventana = max(0, ini - 400)
        for m in _RE_CORREO_Y_LO_SIGUIENTE.finditer(tapado[ventana:ini + 80]):
            if m.start() < ini - ventana < m.end() and ventana + m.end() < fin:
                ini = ventana + m.end()
                break
    hay = False
    for m in re.finditer(f"{CLAVE_OCULTA}|{TEXTO_OCULTO}", tapado):
        if m.start() < fin and m.end() > ini:
            ini, fin = min(ini, m.start()), max(fin, m.end())
            hay = hay or m.group(0) == CLAVE_OCULTA
    return tapado[ini:fin].strip(), hay


def ocultar_credenciales(texto: str) -> Tuple[str, bool]:
    """Tapa toda contraseña de un texto. Devuelve (texto, había_contraseña).

    Se tapa de más (todo lo que podría ser una contraseña) y se AFIRMA de menos:
    `había_contraseña` solo es True cuando el formato lo deja claro, porque esa
    marca convierte una mención en crítica. Es idempotente: se puede aplicar a un
    texto ya tapado (caché) y conserva la marca.
    """
    texto = texto or ""
    if not isinstance(texto, str):
        return "", False
    hay = CLAVE_OCULTA in texto
    texto = _sin_disfraz(texto).replace(CLAVE_OCULTA, _M1).replace(TEXTO_OCULTO, _M2)

    def _detras(m) -> str:
        return m.string[m.end():m.end() + 300]

    def _marca(seguro: bool) -> str:
        nonlocal hay
        hay = hay or seguro
        return _M1 if seguro else _M2

    def _url(m):
        if _RE_ES_ULP.match(m.string, m.start()):
            return m.group(0)                       # la tapa _RE_ULP, sin perder de quién es
        clave = m.group("clave")
        servidor = m.group("pre").lower().startswith("http") and _RE_SERVIDOR_Y_FIN.search(clave + m.string[m.end():m.end() + 1])
        clave, resto = (clave[:servidor.start()], clave[servidor.start():]) if servidor and servidor.start() else (clave, "")
        return m.group("pre") + _marca(not _es_marcador(clave)) + resto

    def _en_host(m):
        quien, clave = m.group("quien"), m.group("clave")
        servidor = _RE_SERVIDOR.match(m.string, m.end())
        # «usuario:Ana1980@ejemplo.com» y «correo:otro@correo»: un correo, salvo que detrás haya un servidor.
        if ("@" in quien or quien.lower() in _ETIQUETAS_CORREO) and not servidor:
            return m.group(0)
        con_puerto = servidor and servidor.group("puerto") and quien.lower() not in _ETIQUETAS_CORREO
        if not (parece_clave(clave) if con_puerto else _clave_suelta(clave)[1]):
            return m.group(0)
        return quien + ":" + _M2

    def _ulp(m):
        clave = m.group("clave")
        con_ruta = "/" in m.group("url") or "@" in m.group("quien")
        seguro = not _es_marcador(clave) and (parece_clave(clave) or (con_ruta and len(clave) >= 4))
        return m.group("url") + m.group("s1") + m.group("quien") + m.group("s2") + _marca(seguro)

    def _correo(m):
        quien, sep, clave = m.group("quien"), m.group("sep"), m.group("clave")
        if not re.search(r"\w", clave) and _detras(m)[:1] in (_M1, _M2):
            return m.group(0)                       # «correo:[<contraseña oculta>»: ya estaba tapada
        # «git@servidor:grupo/repo» y «usuario@servidor:/ruta» son direcciones, no credenciales.
        if clave[0] in "/~\\" or (quien.lower().startswith("git@") and "/" in clave) or re.match(r"(?i)https?://", clave):
            return m.group(0)
        if _es_etiqueta(clave, _detras(m)):
            return m.group(0)                       # la contraseña viene después: la tapa _RE_ETIQUETADA
        pegado = not re.search(r"\s", sep)
        corto = clave.isdigit() and len(clave) <= 4         # «servidor:443»
        seguro = (not corto and len(clave) >= 3 and not _es_marcador(clave)) if pegado else parece_clave(clave)
        return quien + sep + _marca(seguro)

    def _flojo(m):
        tapar, seguro = _clave_suelta(m.group("clave"))
        con_etiqueta = "et" in m.re.groupindex
        if not con_etiqueta and _es_etiqueta(m.group("clave"), _detras(m)):
            return m.group(0)
        resto = m.group("et" if con_etiqueta else "quien")
        # «correo (Modelo15)», «pass Modelo15» o «contraseña - Modelo15» pueden ser otra cosa: se tapan sin afirmarlo.
        if re.search(r"[=>→(|\-–—]" if con_etiqueta else r"[=>→(]", m.group("sep")) or resto.lower() in ("pass", "pwd", "pw", "clave") \
                or not con_etiqueta and re.fullmatch(r"#\w+\W*", m.group("clave")):       # «correo #Oferta2026»
            seguro = False
        return resto + m.group("sep") + _marca(seguro) if tapar else m.group(0)

    def _cierre(m):
        tapar, seguro = _clave_suelta(m.group("clave").rstrip("*`]>)"))
        parametro = ">" in m.group("sep") and re.match(r"[a-z_\-]+=", m.group("clave"))      # «<sip:ana@…>;tag=a6c8»
        lista = re.search(r",\s", m.group("sep")) and _clases(m.group("clave")) < 3           # «<ana@…>, luis2026»
        if not tapar or parametro or lista or _es_etiqueta(m.group("clave"), _detras(m)):
            return m.group(0)
        return m.group("quien") + m.group("sep") + _marca(seguro and bool(re.search(r"[:;|=：]|--", m.group("sep"))))

    def _rayas(m):
        sep, raya, clave, cola = m.group("sep"), m.group("raya"), m.group("clave"), ""
        corte = clave.find(raya)
        if corte >= 3 and (re.search(r"@|//", clave[corte:]) or _clave_suelta(clave[:corte])[0]):
            clave, cola = clave[:corte], _RE_PAR_RAYAS.sub(_rayas, clave[corte:])
        tapar, seguro = _clave_suelta(clave)
        pegado = not re.search(r"\s", sep)
        if pegado and raya.startswith("---") and re.search(r"[A-Za-z0-9]", clave):
            tapar, seguro = True, parece_clave(clave)       # «correo----sirenita»: nadie escribe así una frase
        ruta = raya[0] == m.string[max(0, m.start() - 1):m.start()] == "\\"      # «C:\Users\ana@ejemplo.com\Documentos2»
        if not tapar or ruta or _es_etiqueta(clave, cola or _detras(m)):
            return m.group(0)
        # «#» también es el ancla de una dirección o una etiqueta: sin símbolos en la clave no se afirma.
        return m.group("quien") + sep + _marca(seguro and (pegado and raya[0] != "#" or _clases(clave) == 3)) + cola

    def _campo(m):
        clave, sep = m.group("clave"), m.group("sep")
        if not _clave_suelta(clave)[1]:
            return m.group(0)
        antes = m.string[max(0, m.start() - 200):m.start() + 1].rsplit("\n", 1)[-1]
        despues = m.string[m.end():m.end() + 200].split("\n", 1)[0]
        # Con coma y espacio puede ser una frase («…, Windows11, …»): hace falta más parecido.
        frase = sep.startswith(", ") and sep[-1] == " " or sep[-1:] in (",", " ", "") and despues.startswith(", ")
        if frase and _clases(clave) < 3 or not (_RE_FILA_CON_CORREO.search(antes) or _RE_FILA_CON_CORREO.search(despues)):
            return m.group(0)
        return sep + _M2                            # no se sabe qué columna es: se tapa sin afirmarlo

    def _ulp_espacios(m):
        if m.group("quien").lower() in _ETIQUETAS_IOC or not _clave_suelta(m.group("clave"))[0]:
            return m.group(0)                       # «… version Chrome2026», «… muestra ab12…»
        return m.group("url") + m.group("s1") + m.group("quien") + m.group("s2") + _M2

    def _etiqueta(m):
        clave = m.group("clave")
        if _es_marcador(clave):
            # «$ecreta99A» empieza como una variable: se tapa, sin afirmar nada.
            return m.group("et") + m.group("sep") + _M2 if _RE_CLAVE_CON_SIMBOLO.fullmatch(clave.strip("\"'")) else m.group(0)
        # «密码：…» puede seguir con una frase: en esos idiomas no hay espacios.
        return m.group("et") + m.group("sep") + _marca(parece_clave(clave) if "：" in m.group("sep") else len(clave.strip("\"'")) >= 4)

    def _secreto(m):
        return m.group(0) if _es_marcador(m.group("clave")) else m.group("et") + m.group("sep") + _M2

    texto = _RE_URL_CON_CLAVE.sub(_url, texto)
    texto = _RE_CLAVE_EN_HOST.sub(_en_host, texto)
    texto = _RE_ULP.sub(_ulp, texto)
    texto = _RE_PAR_CORREO.sub(_correo, texto)
    texto = _RE_PAR_RAYAS.sub(_rayas, texto)
    texto = _RE_PAR_CIERRE.sub(_cierre, texto)
    texto = _RE_PAR_FLOJO.sub(_flojo, texto)
    texto = _RE_ULP_ESPACIOS.sub(_ulp_espacios, texto)
    texto = _RE_ETIQUETADA.sub(_etiqueta, texto)
    texto = _RE_ETIQUETA_SUELTA.sub(_flojo, texto)
    texto = _RE_SECRETO.sub(_secreto, texto)
    texto = _RE_CAMPO.sub(_campo, texto)
    # «usuario:clave» sin correo: si ya se sabe que es una lista de credenciales, todas;
    # si no, solo se tapa lo que tiene pinta de contraseña y no se afirma nada.
    lista = hay

    def _suelto(m):
        quien, clave = m.group("quien"), m.group("clave")
        if quien.lower() in _CRED_NOISE or (clave.isdigit() and len(clave) <= 5) or not (lista or parece_clave(clave)):
            return m.group(0)
        host = clave.rstrip(".,;)")
        if _RE_SOLO_CVE.fullmatch(host):
            return m.group(0)                       # «CVE:CVE-2026-0001»
        if not lista and quien.lower() in _ETIQUETAS_IOC and _RE_DOMAIN.fullmatch(host) and not _dominio_dudoso(host):
            return m.group(0)                       # «servidor:malo1.example»
        return quien + m.group("sep") + (_M1 if lista else _M2)

    texto = _RE_PAR_SUELTO.sub(_suelto, texto)
    return texto.replace(_M1, CLAVE_OCULTA).replace(_M2, TEXTO_OCULTO), hay


def _credencial(quien: str) -> str:
    """Forma en que se guarda una credencial hallada: de quién es, sin la contraseña."""
    return quien.strip("*`[]()~#\\-") + " (contraseña oculta)"


def sin_contrasena(valor: str) -> str:
    """Una credencial de un resultado antiguo («correo:contraseña») sin la contraseña."""
    v = str(valor or "")
    return v if v.endswith("(contraseña oculta)") else _credencial(re.split(r"[:;|]", v, maxsplit=1)[0])


# ─────────────────────────────────────────────────────────────────────────────
# Sumas de comprobación de carteras
# ─────────────────────────────────────────────────────────────────────────────
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _btc_valida(dir_: str) -> bool:
    """La dirección lleva su propia suma: sin comprobarla, un MD5 que empieza por
    1 o 3 salía como cartera de Bitcoin."""
    if dir_.startswith("bc1"):
        datos = dir_[3:]
        if any(c not in _B32 for c in datos):
            return False
        valores = [ord(c) >> 5 for c in "bc"] + [0] + [ord(c) & 31 for c in "bc"] + [_B32.index(c) for c in datos]
        chk = 1
        for v in valores:
            alto = chk >> 25
            chk = (chk & 0x1ffffff) << 5 ^ v
            for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
                chk ^= g if (alto >> i) & 1 else 0
        return chk in (1, 0x2bc830a3)               # bech32 y bech32m
    n = 0
    for c in dir_:
        if c not in _B58:
            return False
        n = n * 58 + _B58.index(c)
    try:
        crudo = n.to_bytes(25, "big")
    except OverflowError:
        return False
    return hashlib.sha256(hashlib.sha256(crudo[:21]).digest()).digest()[:4] == crudo[21:]


def _is_public_ipv4(ip: str) -> bool:
    """True si la IP es válida y enrutable públicamente (descarta privadas/reservadas)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_reserved
                or addr.is_multicast or addr.is_link_local or addr.is_unspecified)


def _is_public_ipv6(ip: str) -> bool:
    """True si `ip` es una IPv6 válida y enrutable públicamente (descarta privadas/locales)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.version == 6 and not (
        addr.is_private or addr.is_loopback or addr.is_reserved
        or addr.is_multicast or addr.is_link_local or addr.is_unspecified
    )


# Lo que hay delante de una contraseña: su etiqueta («password is …») o el correo de su dueño.
_RE_TRAS_ETIQUETA = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:[\w.\-]{0,40}(?:password|passwd|contrase[nñ]a)|pass|pwd|pw|clave|" + _ETIQUETAS_ES + r")s?\d{0,3}"
    r"[\"']?\s*(?:(?:es|is|era|was)\b)?[\s:=>\-–—→|/\"'«“(]{1,8}$")
_RE_TRAS_CORREO = re.compile(_CORREO + r"[\"'>\])*`]{0,3}(?:\s*[,:;|：]\s*|\s+[/\-–—>]+\s+|\s*(?:=>|->|→|=|-{2,}|~+|#+|\\+)\s*|\s+)[\"'(]{0,2}$")
_RE_PEGADO_A_CORREO = re.compile(_CORREO + r"[\"']?:[\"']?$")
_RE_TRAS_PALABRA = re.compile(r"([\w.\-]{1,64})[\"']?[:;|][\"']?$")
_RE_LIMITE = re.compile(r"[\s,;:|<>\"'()\[\]{}«»“”]")


def _sitio_de_clave(texto: str, ini: int, fin: int) -> bool:
    """¿Lo que hay en texto[ini:fin] ocupa el sitio de una contraseña?

    `ocultar_credenciales` deja a la vista lo que tiene forma de dominio («ana@ejemplo.com
    malo.example»): en un extracto se lee bien. Como indicador no vale, porque se guarda y se
    manda a buscar fuera, y nada asegura que no sea la clave de esa persona."""
    antes = texto[max(0, ini - 400):ini]
    corte = max((m.end() for m in _RE_LIMITE.finditer(antes)), default=0)
    palabra, antes = antes[corte:], antes[:corte]
    if palabra.startswith("//"):                # el host de una URL
        return False
    if _RE_TRAS_ETIQUETA.search(antes):
        return True
    if "@" in palabra:                          # el dominio de un correo, o de «correo:Hola@algo.más»
        return bool(_RE_PEGADO_A_CORREO.search(antes))
    if _RE_TRAS_CORREO.search(antes):
        return True
    # «correo:Verano 2026.Madrid»: lo que sigue a la parte tapada, salvo que empiece otro registro.
    if antes.endswith((CLAVE_OCULTA + " ", TEXTO_OCULTO + " ")) and texto[fin:fin + 1] not in tuple(":;|/"):
        return True
    m = _RE_TRAS_PALABRA.search(antes)
    return bool(m) and m.group(1).lower() not in _ETIQUETAS_IOC


def _correo_dudoso(texto: str, ini: int, fin: int, propio: bool) -> bool:
    """¿El «correo» puede ser una contraseña: la de una cadena de conexión
    («ana:clave@servidor») o una con arroba («correo:Hola@algo.más»)?"""
    if re.match(r"[\"']?\s?[:;|]\s?" + re.escape(CLAVE_OCULTA), texto[fin:fin + 40]):
        return False                            # lleva su propia contraseña detrás: es un correo
    antes = texto[max(0, ini - 400):ini]
    if not propio and _RE_PEGADO_A_CORREO.search(antes):
        return True
    if not parece_clave(texto[ini:fin].split("@")[0]):
        return False
    m = _RE_TRAS_PALABRA.search(antes)
    return bool(_RE_TRAS_ETIQUETA.search(antes)) or bool(
        m and m.group(0).rstrip("\"'").endswith(":") and m.group(1).lower() not in _ETIQUETAS_CORREO)


def extract_iocs(text: str, target_domain: str = "") -> Dict[str, Set[str]]:
    """
    Extrae todos los tipos de IOC de un bloque de texto plano.

    Tipos detectados:
      · emails / emails_dominio (los del dominio objetivo)
      · credenciales (de quién es la credencial; la contraseña NO se guarda)
      · dominios / subdominios_objetivo
      · ips (IPv4 pública) / ipv6
      · md5 / sha1 / sha256 / sha512
      · btc / eth / xmr
      · cve / onion

    Todo sale del texto YA TAPADO: una contraseña puede tener forma de dominio
    («Verano2026.Madrid»), de hash o de correo, y un indicador se guarda y se busca fuera.
    Solo se leen del original los que llevan su propia suma (carteras, .onion v3) y los CVE.

    Devuelve un dict {tipo: set(valores)}. El llamador une los sets de varios
    textos (ver extract_iocs_from_results). Esta es la función canónica que pide
    la integración; `extract_iocs_from_text` se mantiene como alias.
    """
    found: Dict[str, Set[str]] = {
        "emails": set(),
        "emails_dominio": set(),
        "credenciales": set(),
        "dominios": set(),
        "subdominios_objetivo": set(),
        "ips": set(),
        "ipv6": set(),
        "md5": set(),
        "sha1": set(),
        "sha256": set(),
        "sha512": set(),
        "btc": set(),
        "eth": set(),
        "xmr": set(),
        "cve": set(),
        "onion": set(),
    }
    if not text or not isinstance(text, str):
        return found

    base = target_domain.lower().strip()

    # IPv6 primero: validamos candidatos y guardamos sus posiciones (spans) para
    # no confundir luego fragmentos como '2001:4860' con credenciales user:pass. Para
    # tapar las contraseñas cada una va como una palabra corriente: si esa palabra
    # desaparece, es que ocupaba el sitio de una contraseña.
    ipv6_spans = []
    palabras: Dict[str, str] = {}

    def _ipv6(m):
        cand = m.group(0).strip(":")
        if cand.count(":") < 2 or not _is_public_ipv6(cand):
            return m.group(0)
        ipv6_spans.append((m.start(), m.end()))
        palabra = "ipseis" + "".join(chr(ord("g") + int(d)) for d in str(len(ipv6_spans))) + "z"
        palabras[palabra] = ipaddress.ip_address(cand).compressed
        return m.group(0).replace(cand, palabra)

    text = _sin_disfraz(text)
    con_palabras = _RE_IPV6_CANDIDATE.sub(_ipv6, text)

    def _in_ipv6(pos: int) -> bool:
        return any(s <= pos < e for s, e in ipv6_spans)

    # Credenciales con correo o con dirección delante. Solo se anota de quién es.
    ocultado, hay_clave = ocultar_credenciales(con_palabras)
    found["ipv6"].update(ip for palabra, ip in palabras.items() if palabra in ocultado)
    for m in re.finditer(r"((?:[^\s:;|<>\"']|" + _APOSTROFO + r"){2,254})[\"']?\s*[:;|]\s*[\"']?" + re.escape(CLAVE_OCULTA), ocultado):
        quien = m.group(1)
        if re.fullmatch(_ETIQUETA, quien, re.I):
            continue                                # «correo|Password:…»: el dueño va delante de la etiqueta
        if "@" in quien:
            found["credenciales"].add(_credencial(quien.lower()))
        elif re.search(r"(?:/|\.[A-Za-z]{2,24})\S*[:;|]\s?$", ocultado[max(0, m.start() - 200):m.start()]):
            found["credenciales"].add(_credencial(quien))

    for m in re.finditer(_RE_DUENO + r"(?:\\t|%3A|[^\w@.]){1,14}(?:(?i:" + _ETIQUETA + r")[^\w@.]{1,6}(?:(?:es|is)\s+)?)?"
                         + re.escape(CLAVE_OCULTA), ocultado):
        found["credenciales"].add(_credencial(m.group(1).lower()))

    # Emails.
    for m in _RE_EMAIL.finditer(ocultado):
        email_l = m.group(0).lower()
        if email_l.rsplit(".", 1)[-1] in _FILE_EXTENSIONS:      # «icono@2x.png»
            continue
        if _correo_dudoso(ocultado, m.start(), m.end(), bool(base) and email_l.endswith(("@" + base, "." + base))):
            continue
        found["emails"].add(email_l)
        if base and email_l.endswith("@" + base):
            found["emails_dominio"].add(email_l)

    # Credenciales usuario:pass (solo si no son ya un email:pass, IPv6 ni ruido).
    # El nombre tiene que seguir a la vista: en «correo:Una:clave99», «Una» es de la contraseña.
    a_la_vista = set(re.findall(r"([\w.\-]{3,64})[:;|](?:" + CLAVE_OCULTA + "|" + TEXTO_OCULTO + ")", ocultado))
    for m in _RE_CRED_USER.finditer(text):
        user, pwd = m.group(1), m.group(2)
        if user not in a_la_vista:
            continue
        if _in_ipv6(m.start()):                       # fragmento de una IPv6
            continue
        if user.lower() in _CRED_NOISE or pwd.lower() in _CRED_NOISE:
            continue
        if user.isdigit() and len(user) <= 4:         # típico de IP/puerto, no usuario
            continue
        # Si el carácter previo es '@', '.', ':' o '/', es un fragmento de un correo, un
        # host o una ruta ya tratados arriba (p.ej. el 'example.com' de a@example.com:pw).
        prev = text[m.start() - 1] if m.start() > 0 else " "
        if prev in "@.:/":
            continue
        # Sin un correo delante, «palabra:palabra» puede ser cualquier cosa
        # («Precio:1000USD»): se exige que lo de detrás tenga pinta de contraseña.
        if not parece_clave(pwd):
            continue
        if any(c.startswith(f"{user.lower()}@") for c in found["emails"]):  # parte de un correo
            continue
        found["credenciales"].add(_credencial(user))

    # Dominios / subdominios — se descartan los que terminan en extensión de archivo.
    for m in _RE_DOMAIN.finditer(ocultado):
        dom_l = m.group(0).lower().strip(".")
        if dom_l.rsplit(".", 1)[-1] in _FILE_EXTENSIONS:
            continue
        if dom_l.endswith(".onion"):
            continue  # se gestiona aparte
        if base and (dom_l == base or dom_l.endswith("." + base)):
            found["subdominios_objetivo"].add(dom_l)
        elif _dominio_dudoso(m.group(0)) or _sitio_de_clave(ocultado, m.start(), m.end()):
            continue
        found["dominios"].add(dom_l)

    # IPv4 públicas (IPv6 ya procesadas arriba, antes que las credenciales).
    for ip in _RE_IPV4.findall(ocultado):
        if _is_public_ipv4(ip):
            found["ips"].add(ip)

    # Hashes: cada uno mide justo lo suyo entre límites de palabra, así que uno largo no
    # reaparece como otro más corto. En un texto con contraseñas, o detrás de un correo, un
    # hash es la contraseña de alguien.
    for tipo, regex in () if hay_clave else (("sha512", _RE_SHA512), ("sha256", _RE_SHA256),
                                             ("sha1", _RE_SHA1), ("md5", _RE_MD5)):
        found[tipo].update(m.group(0).lower() for m in regex.finditer(ocultado)
                           if not _sitio_de_clave(ocultado, m.start(), m.end())
                           and not re.search(_CORREO, ocultado[max(0, m.start() - 120):m.start()]))

    # Cripto.
    found["btc"].update(d for d in _RE_BTC.findall(text) if _btc_valida(d))
    found["eth"].update(m.lower() for m in _RE_ETH.findall(text))
    found["xmr"].update(_RE_XMR.findall(text))

    # CVE y onion.
    found["cve"].update(c.upper() for c in _RE_CVE.findall(text))
    found["onion"].update(o.lower() for o in _RE_ONION.findall(text) if onion_valida(o))
    found["onion"].update(m.group(0).lower() for m in _RE_ONION.finditer(ocultado)
                          if not _sitio_de_clave(ocultado, m.start(), m.end()))

    return found


# Alias de compatibilidad con la integración previa.
extract_iocs_from_text = extract_iocs


def _iter_text_fields(obj) -> List[str]:
    """Recorre recursivamente un dict/list y devuelve los valores de texto relevantes."""
    texts: List[str] = []
    if isinstance(obj, dict):
        for key, val in obj.items():
            if isinstance(val, str) and key in _TEXT_FIELDS:
                texts.append(val)
            elif isinstance(val, (dict, list)):
                texts.extend(_iter_text_fields(val))
    elif isinstance(obj, list):
        for item in obj:
            texts.extend(_iter_text_fields(item))
    return texts


def extract_iocs_from_results(darkweb_summary: Dict,
                              target_domain: str = "") -> Dict:
    """
    Recorre el resumen completo de un escaneo dark web (run_full_darkweb_scan /
    ExposureMonitor.run_all) y consolida todos los IOCs detectados.

    Devuelve un dict con:
      · iocs:   {tipo: [valores ordenados]}
      · counts: {tipo: nº}
      · total:  nº total de IOCs únicos
    """
    texts = _iter_text_fields(darkweb_summary)
    log.info("   [*] IOC extractor: analizando %d extractos de texto...", len(texts))

    merged: Dict[str, Set[str]] = {}
    for text in texts:
        partial = extract_iocs_from_text(text, target_domain)
        for tipo, values in partial.items():
            merged.setdefault(tipo, set()).update(values)

    iocs = {tipo: sorted(vals) for tipo, vals in merged.items() if vals}
    counts = {tipo: len(vals) for tipo, vals in iocs.items()}
    total = sum(counts.values())

    if total:
        resumen = ", ".join(f"{n} {t}" for t, n in counts.items())
        log.info("   [=] IOCs extraídos: %d (%s)", total, resumen)
    else:
        log.info("   [=] IOCs extraídos: 0")

    return {"iocs": iocs, "counts": counts, "total": total}


def export_iocs(ioc_result: Dict, output_dir: str, domain: str,
                timestamp: str = "") -> Dict[str, str]:
    """
    Exporta los IOCs a JSON y CSV en `output_dir`.

    :return: dict {formato: ruta} de los archivos generados.
    """
    if not ioc_result.get("total"):
        log.debug("export_iocs: sin IOCs que exportar")
        return {}

    ts = timestamp or time.strftime("%d-%m-%Y_%Hh%M")
    safe_domain = domain.replace(".", "_")
    os.makedirs(output_dir, exist_ok=True)
    paths: Dict[str, str] = {}

    # ── JSON ──────────────────────────────────────────────────────────────────
    json_path = os.path.join(output_dir, f"{safe_domain}_iocs_{ts}.json")
    # Último filtro antes de disco: aunque el resultado venga de otra versión del
    # extractor, ninguna contraseña llega al fichero.
    iocs = {tipo: (sorted({sin_contrasena(v) for v in vals}) if tipo == "credenciales" else vals)
            for tipo, vals in ioc_result["iocs"].items()}
    payload = {
        "domain": domain,
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "total_iocs": ioc_result["total"],
        "counts": ioc_result["counts"],
        "iocs": iocs,
    }
    try:
        escribir_atomico(json_path, json.dumps(payload, indent=2, ensure_ascii=False))
        paths["json"] = json_path
    except OSError as e:
        log.warning("   [!] No se pudieron exportar los IOC a JSON: %s", e)

    # ── CSV (una fila por IOC) ──────────────────────────────────────────────────
    csv_path = os.path.join(output_dir, f"{safe_domain}_iocs_{ts}.csv")
    try:
        buf = io.StringIO(newline="")
        writer = csv.writer(buf)
        writer.writerow(["tipo", "valor"])
        for tipo, values in iocs.items():
            for val in values:
                writer.writerow([tipo, celda_csv(val)])
        escribir_atomico(csv_path, buf.getvalue().encode("utf-8"))
        paths["csv"] = csv_path
    except OSError as e:
        log.warning("   [!] No se pudieron exportar los IOC a CSV: %s", e)

    if paths:
        log.info("   [+] IOCs exportados: %s", " | ".join(paths.values()))
    return paths
