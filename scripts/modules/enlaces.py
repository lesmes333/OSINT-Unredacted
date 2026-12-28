#!/usr/bin/env python3
"""De dónde sale cada dato, con su enlace, y el acabado común de los informes HTML.

Tres cosas:

  · FUENTES: el catálogo de servicios que consulta la herramienta (nombre, web, qué mira).
  · `de_accion`: los enlaces con los que una persona puede comprobar una tarea por su cuenta,
    más las guías oficiales que explican cómo se arregla.
  · `acabar`: la última pasada de cada página. Convierte en enlace las CVE, las IP conocidas
    y las direcciones de servicios de confianza, y arregla los plurales «(s)».

Solo se enlaza a sitios de esta lista. Una dirección que venga dentro de un dato (un foro, un
volcado, la web de un atacante) se queda en texto: nadie debe llegar ahí con un clic.
"""
import html
import ipaddress
import re
from typing import Any, Dict, Iterable, List, Set, Tuple
from urllib.parse import quote, urlsplit

# clave de `cobertura` -> (nombre, web, qué mira)
FUENTES: Dict[str, Tuple[str, str, str]] = {
    "inventario": ("Inventario propio", "", "Pregunta al DNS por cada nombre y visita su web y su certificado."),
    "higiene_dns": ("Higiene DNS", "", "Nombres que sobran, apuntan a algo que ya no existe o enseñan direcciones internas."),
    "puertos": ("Barrido de puertos", "", "Llama a las puertas más habituales de cada máquina para ver cuáles responden."),
    "correo_dns": ("Protección del correo", "https://dmarc.org/overview/", "Si alguien puede enviar correos haciéndose pasar por el dominio."),
    "certificados_ct": ("Certificados emitidos", "https://certificate.transparency.dev/", "El registro público donde se apunta cada certificado que se emite."),
    "descubrimiento": ("Descubrimiento de nombres", "https://crt.sh/", "Busca subdominios en más de veinte sitios públicos."),
    "whois": ("WHOIS", "https://lookup.icann.org/", "Quién registró el dominio y cuándo caduca."),
    "netlas": ("Netlas", "https://app.netlas.io/", "Buscador de máquinas y servicios conectados a Internet."),
    "bevigil": ("BeVigil", "https://bevigil.com/", "Direcciones y claves que se quedan dentro de las apps móviles."),
    "github_org": ("Código de la organización", "https://github.com/", "Nombres e IP escritos en los repositorios propios."),
    "fingerprinting": ("Detección de tecnologías", "", "Qué programa y qué versión hay detrás de cada web."),
    "vulnerabilities": ("Vulnerabilidades (NVD)", "https://nvd.nist.gov/", "Fallos conocidos de cada programa y versión."),
    "abuseipdb": ("AbuseIPDB", "https://www.abuseipdb.com/", "Denuncias de ataques por dirección IP."),
    "incidentes": ("SOCRadar", "https://platform.socradar.com/", "Alarmas de la plataforma de inteligencia contratada."),
    "brechas": ("Correos en brechas", "https://haveibeenpwned.com/", "Si un correo aparece en una filtración conocida."),
    "leaksites": ("Sitios de filtraciones", "https://www.ransomlook.io/", "Las webs donde los grupos de ransomware publican a sus víctimas."),
    "ransomware": ("Víctimas de ransomware", "https://www.ransomware.live/", "Listas públicas de empresas atacadas."),
    "tor": ("Buscadores de la dark web", "https://ahmia.fi/", "Buscadores de páginas .onion."),
    "foros": ("Foros", "", "Foros donde se venden datos y accesos."),
    "hudson_rock": ("Hudson Rock", "https://www.hudsonrock.com/", "Contraseñas robadas por virus en ordenadores infectados."),
    "pulsedive": ("Pulsedive", "https://pulsedive.com/", "Si un dominio está fichado como peligroso."),
    "pastes": ("Pastes", "", "Páginas donde se pega texto suelto, a veces con datos robados."),
    "telegram": ("Telegram", "", "Canales públicos donde se comparten filtraciones."),
    "intelx": ("IntelX", "https://intelx.io/", "Archivo de filtraciones, pastes y dark web."),
    "urlscan": ("urlscan.io", "https://urlscan.io/", "Webs analizadas por otras personas."),
    "github": ("GitHub", "https://github.com/", "Menciones al dominio en código público."),
    "gitlab": ("GitLab", "https://gitlab.com/", "Menciones al dominio en código público."),
    "shodan": ("Shodan", "https://www.shodan.io/", "Buscador de máquinas conectadas a Internet."),
    "ipdata": ("ipdata", "https://ipdata.co/", "De quién es una IP y si está en listas negras."),
    "ipinfo": ("IPinfo", "https://ipinfo.io/", "De quién es una IP y dónde está."),
    "alienvault": ("AlienVault OTX", "https://otx.alienvault.com/", "Avisos de amenazas compartidos por la comunidad."),
    "hunter": ("Hunter", "https://hunter.io/", "Correos corporativos que ya son públicos."),
    "censys": ("Censys", "https://platform.censys.io/", "Buscador de máquinas y certificados."),
    "virustotal": ("VirusTotal", "https://www.virustotal.com/", "Qué opinan decenas de antivirus de un dominio o una IP."),
}

# Servidores a los que se puede enlazar una dirección que ya venga escrita en un dato.
_DE_CONFIANZA = {urlsplit(u).hostname for _, u, _ in FUENTES.values() if u} | {
    "www.cve.org", "cve.mitre.org", "www.cisa.gov", "www.first.org", "www.exploit-db.com", "www.incibe.es",
    "www.ccn-cert.cni.es", "owasp.org", "cheatsheetseries.owasp.org", "attack.mitre.org", "docs.github.com",
    "letsencrypt.org", "ssl-config.mozilla.org", "developer.mozilla.org", "www.rfc-editor.org", "www.aepd.es",
    "internetdb.shodan.io", "viz.greynoise.io", "sslbl.abuse.ch", "stat.ripe.net", "dnsviz.net"}

# Sección del informe de un dominio -> fuentes de donde sale.
SECCIONES: Dict[str, Tuple[str, ...]] = {
    "personas": ("hudson_rock", "brechas", "intelx"), "cve": ("vulnerabilities",), "reputacion": ("abuseipdb", "virustotal", "pulsedive", "alienvault"),
    "darkweb": ("hudson_rock", "leaksites", "ransomware", "tor", "intelx"), "vigilancia": ("incidentes", "tor", "leaksites"),
    "correo-dns": ("correo_dns",), "certificados": ("certificados_ct", "descubrimiento"), "sub": ("descubrimiento", "certificados_ct"),
    "sin-vigilar": ("certificados_ct", "descubrimiento"), "socradar": ("incidentes",), "bevigil": ("bevigil",), "netlas": ("netlas",),
    "inventario": ("shodan", "netlas"), "dns": ("whois",)}
# Un solo juego de colores para todas las páginas: papel y tinta. (claro, oscuro)
_COLORES = {"papel": ("#efe7d6", "#14120e"), "hoja": ("#fffdf8", "#1e1b16"), "hoja2": ("#f7f1e5", "#27231c"), "tinta": ("#17140f", "#f3ecdd"),
            "gris": ("#5f5748", "#b8ad98"), "raya": ("#d9cdb6", "#40392d"), "link": ("#0b4f9e", "#8fbcff"), "rojo": ("#b3261e", "#ff8f83"),
            "naranja": ("#924400", "#f3a865"), "ocre": ("#725400", "#e5c556"), "verde": ("#1c6633", "#76d391"), "morado": ("#6b3fa0", "#c9a6f5")}


def paleta(**alias: str) -> str:
    """Las variables CSS de una página: `paleta(bg="papel")` define --bg en claro y en oscuro."""
    def bloque(i: int, esquema: str) -> str:
        return ":root{" + "".join(f"--{k}:{_COLORES[v][i]};" for k, v in alias.items()) + f"color-scheme:{esquema}}}"
    return f"{bloque(0, 'light')}\n@media (prefers-color-scheme:dark){{{bloque(1, 'dark')}}}\n"


_RE_IP = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
_RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

# Tipo de tarea -> guías oficiales: (título, dirección).
_ATTACK, _OWASP = "https://attack.mitre.org/techniques/", "https://cheatsheetseries.owasp.org/cheatsheets/"
_AEPD = ("AEPD: cómo notificar una brecha de datos", "https://www.aepd.es/guias/guia-brechas-seguridad.pdf")
_CERTS = [("Mozilla: configuración TLS recomendada", "https://ssl-config.mozilla.org/"),
          ("OWASP: seguridad en el transporte", _OWASP + "Transport_Layer_Security_Cheat_Sheet.html")]
_RELLENO = [("OWASP: cómo frenar el relleno de credenciales", _OWASP + "Credential_Stuffing_Prevention_Cheat_Sheet.html"),
            ("MITRE ATT&CK: relleno de credenciales", _ATTACK + "T1110/004/")]
_ROBADAS = [("MITRE ATT&CK: credenciales de los navegadores", _ATTACK + "T1555/003/"),
            ("OWASP: segundo factor", _OWASP + "Multifactor_Authentication_Cheat_Sheet.html")]
_SECRETOS = [("GitHub: quitar datos sensibles de un repositorio", "https://docs.github.com/en/authentication/"
              "keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository"),
             ("OWASP: gestión de secretos", _OWASP + "Secrets_Management_Cheat_Sheet.html")]
_ABANDONADO = [("Mozilla: robo de subdominios abandonados", "https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/Subdomain_takeover")]
REFERENCIAS: Dict[str, List[Tuple[str, str]]] = {
    "ip_atacante": [("INCIBE-CERT: respuesta a incidentes", "https://www.incibe.es/incibe-cert/incidentes/respuesta-incidentes"), _AEPD],
    "puerto_expuesto": [("MITRE ATT&CK: servicios remotos expuestos", _ATTACK + "T1133/")],
    "panel_expuesto": [("MITRE ATT&CK: aplicación expuesta a Internet", _ATTACK + "T1190/")],
    "activo_en_riesgo": [("MITRE ATT&CK: aplicación expuesta a Internet", _ATTACK + "T1190/")],
    "fichero_expuesto": [_SECRETOS[1], _AEPD],
    "software_vulnerable": [("CISA: fallos que se están atacando ahora", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
                            ("FIRST: qué es el EPSS", "https://www.first.org/epss/")],
    "credencial_empleado": _ROBADAS, "infostealer_empleados": _ROBADAS, "infostealer_clientes": _RELLENO,
    "dominio_en_volcados": _ROBADAS, "cuentas_clientes_comprobadas": _RELLENO + [_AEPD], "relleno_credenciales": _RELLENO,
    "cert_caducado": _CERTS, "cert_por_caducar": _CERTS, "cert_cadena": _CERTS,
    "clave_privada_en_codigo": [("Let's Encrypt: revocar un certificado", "https://letsencrypt.org/docs/revoking/")] + _SECRETOS,
    "secretos_en_codigo": _SECRETOS, "secretos_en_historial": _SECRETOS,
    "dns_borrar": _ABANDONADO, "servicio_abandonado": _ABANDONADO,
    "ip_privada_dns": [("RFC 1918: direcciones de red interna", "https://www.rfc-editor.org/rfc/rfc1918")],
    "correo_dns": [("DMARC: qué es y cómo se pone", "https://dmarc.org/overview/"),
                   ("RFC 8461: MTA-STS", "https://www.rfc-editor.org/rfc/rfc8461")],
    "certificado_emisor_nuevo": [("RFC 8659: CAA, quién puede emitir certificados", "https://www.rfc-editor.org/rfc/rfc8659")],
    "leaksite": [("CISA: guía contra el ransomware", "https://www.cisa.gov/stopransomware"), _AEPD],
}


def _publica(ip: Any) -> bool:
    try:
        return ipaddress.ip_address(str(ip)).is_global
    except ValueError:
        return False


def _f(nombre: str, url: str, para: str) -> Dict[str, str]:
    return {"nombre": nombre, "url": url, "para": para}


def de_ip(ip: str) -> List[Dict[str, str]]:
    if not _publica(ip):
        return []
    q = quote(ip, safe="")
    return [_f("AbuseIPDB", f"https://www.abuseipdb.com/check/{q}", f"denuncias contra {ip}"),
            _f("Shodan", f"https://www.shodan.io/host/{q}", f"puertos y programas vistos en {ip}"),
            _f("VirusTotal", f"https://www.virustotal.com/gui/ip-address/{q}", f"reputación de {ip}")]


def de_cve(cve: str) -> List[Dict[str, str]]:
    c = cve.upper()
    return [_f(c, f"https://nvd.nist.gov/vuln/detail/{quote(c)}", "ficha oficial del fallo")]


def de_nombre(host: str) -> List[Dict[str, str]]:
    q = quote(host, safe="")
    return [_f("SSL Labs", f"https://www.ssllabs.com/ssltest/analyze.html?d={q}&hideResults=on", f"examen del certificado de {host}"),
            _f("crt.sh", f"https://crt.sh/?q={q}", f"certificados emitidos para {host}")]


def de_dominio(d: str, *cuales: str) -> List[Dict[str, str]]:
    q = quote(d, safe="")
    todas = {"correo": _f("MXToolbox", f"https://mxtoolbox.com/SuperTool.aspx?action=dmarc%3a{q}", f"registro DMARC de {d}"),
             "dnssec": _f("DNSViz", f"https://dnsviz.net/d/{q}/dnssec/", f"firma del DNS de {d}"),
             "dns": _f("Google DNS", f"https://dns.google/query?name={q}", f"qué contesta hoy el DNS por {d}"),
             "certs": _f("crt.sh", f"https://crt.sh/?q={q}", f"certificados emitidos para {d}"),
             "robadas": _f("Hudson Rock", "https://www.hudsonrock.com/free-tools", f"cuentas robadas de {d} (buscar el dominio)"),
             "intelx": _f("IntelX", f"https://intelx.io/?s={q}", f"ficheros donde aparece {d}"),
             "urlscan": _f("urlscan.io", f"https://urlscan.io/domain/{q}", f"análisis públicos de {d}")}
    return [todas[c] for c in cuales if c in todas]


def _nombres(r: Dict) -> List[str]:
    vistos = list(r.get("hosts") or []) + [h for o in r.get("origen") or [] for h in o.get("hosts") or []]
    return [h for h in dict.fromkeys(vistos) if not _RE_IP.fullmatch(h)]


def de_accion(r: Dict, tope: int = 8) -> List[Dict[str, str]]:
    """Dónde comprobar por cuenta propia lo que dice una tarea. Una credencial publicada no
    lleva nunca la dirección del volcado: hay que cambiar la contraseña, no ir a por la lista."""
    tipo, origen = r.get("tipo", ""), r.get("origen") or []
    objeto = str(r.get("clave") or "").partition(":")[2]
    out: List[Dict[str, str]] = []
    for ip in dict.fromkeys(str(o["ip"]) for o in origen if o.get("ip")):
        out += de_ip(ip)
    if tipo == "ip_actores":
        out += [f for ip in list(r.get("elementos") or [])[:6] for f in de_ip(str(ip))[:1]]
    if tipo == "software_vulnerable":
        niveles = r.get("niveles") or {}
        cves = sorted((e for e in r.get("elementos") or [] if _RE_CVE.fullmatch(str(e))), key=lambda c: (-niveles.get(c, 0), c))
        out += [f for c in cves[:6] for f in de_cve(c)]
    if tipo.startswith("cert_") or tipo == "clave_privada_en_codigo":
        out += [f for h in _nombres(r)[:2] for f in de_nombre(h)]
    dominios = [objeto] if re.fullmatch(r"[\w-]+(?:\.[\w-]+)+", objeto) and not _RE_IP.fullmatch(objeto) else []
    for d in dominios:
        out += de_dominio(d, *{"correo_dns": ("correo", "dnssec"), "infostealer_clientes": ("robadas",),
                               "infostealer_empleados": ("robadas",), "dominio_en_volcados": ("intelx",),
                               "dns_borrar": ("dns",), "ip_privada_dns": ("dns",), "www_sin_destino": ("dns", "web"), "dominio_parecido": ("urlscan", "certs"),
                               "certificado_emisor_nuevo": ("certs",), "servicio_caido": ("urlscan",)}.get(tipo, ()))
    if tipo == "servicio_caido":
        out += [f for h in _nombres(r)[:3] for f in de_dominio(h, "dns")]
    if any(o.get("fuente") == "socradar" for o in origen):
        out.append(_f("SOCRadar", "https://platform.socradar.com/", "la alarma completa (hace falta cuenta)"))
    if any(o.get("fuente") == "codigo" for o in origen):
        out.append(_f("Código de la organización", "", "los ficheros están en la evidencia, con su repositorio y su ruta"))
    return list({(f["nombre"], f["url"]): f for f in out}.values())[:tope]


def referencias(tipo: str) -> List[Dict[str, str]]:
    return [_f(n, u, "guía") for n, u in REFERENCIAS.get(tipo, [])]


# ============================================================
# Acabado del texto
# ============================================================
_RE_PLURAL = re.compile(r"([^\W\d_]+)\((s|es|n)\)", re.UNICODE)
_RE_NUMERO = re.compile(r"(?<![\w.,/:-])(\d+)(?![\w/:-]|[.,]\d)")
_TILDE = str.maketrans("áéíóú", "aeiou")


def _en_plural(palabra: str, fin: str) -> str:
    if palabra.isupper() and len(palabra) <= 4:         # las siglas no cambian: «10 IP»
        return palabra
    if fin == "es" and palabra[-2:-1] in "áéíóú" and palabra[-1:] in "ns":
        palabra = palabra[:-2] + palabra[-2].translate(_TILDE) + palabra[-1]
    return palabra + fin


def plurales(texto: str, antes: str = "") -> str:
    """«1 día(s)» -> «1 día», «16 denuncia(s)» -> «16 denuncias». El número que manda es el
    más cercano por delante; `antes` es lo que había justo antes de este trozo."""
    def cambia(m: "re.Match") -> str:
        previo = (antes + texto[:m.start()])[-70:]
        numeros = _RE_NUMERO.findall(previo)
        return m.group(1) if numeros and int(numeros[-1]) == 1 else _en_plural(m.group(1), m.group(2))
    return _RE_PLURAL.sub(cambia, texto) if "(" in texto else texto


def sin_simbolos(t: str) -> str:
    """Cambia por signos de teclado las rayas, comillas y flechas de imprenta."""
    if t.isascii():
        return t
    t = re.sub(r"\s+—\s+", ": ", t, count=1) if t.count("—") == 1 else re.sub(r"\s+—\s+", ", ", t)
    t = re.sub(r"\b(\d+) → (\d+)\b", r"de \1 a \2", t)
    t = re.sub(r"‘([^’]*)’", r'"\1"', re.sub(r"\s*·\s*", ", ", t))
    t = re.sub(r"(?<![\w./-])(pre)?produccion(?![\w/-]|\.\w)", r"\1producción", t)
    for a, b in (("«", '"'), ("»", '"'), ("“", '"'), ("”", '"'), ("–", "-"), ("—", "-"), ("…", "..."), ("→", "->")):
        t = t.replace(a, b)
    return t


def limpio(texto: Any) -> str:
    """Texto para leer: plurales resueltos y sin signos de imprenta."""
    return sin_simbolos(plurales(str(texto if texto is not None else "")))


def fechas(texto: str) -> str:
    """2026-12-22 -> 22/12/2026, salvo que sea parte de un nombre, una ruta o una hora exacta."""
    return re.sub(r"(?<![\w/:.-])(\d{4})-(\d{2})-(\d{2})(?![\w/-]|[:.]\w)", r"\3/\2/\1", texto)


def ips_de(*datos: Any) -> Set[str]:
    """Las IP públicas que la herramienta conoce como tales. Fuera de ellas no se enlaza
    nada: «6.2.4.1» suele ser la versión de un programa."""
    out: Set[str] = set()

    def mete(ip: Any) -> None:
        if _publica(ip):
            out.add(str(ip))
    def dic(v: Any) -> Dict:                # un informe viejo o a medias puede traer cualquier cosa
        return v if isinstance(v, dict) else {}
    for d in map(dic, datos):
        disc, threat = dic(d.get("discovery")), dic(d.get("threat_intel"))
        activos = dic(disc.get("inventario")).get("activos")
        for a in map(dic, activos if isinstance(activos, list) else []):
            for ip in a["ips"] if isinstance(a.get("ips"), list) else []:
                mete(ip)
        for ip in [*dic(dic(threat.get("abuseipdb")).get("ips")), threat.get("ip_address"),
                   *dic(dic(dic(threat.get("vigilancia")).get("ips")).get("fichas"))]:
            mete(ip)
    return out


def a_html(f: Dict[str, str]) -> str:
    n = html.escape(f["nombre"])
    return (f"<a href='{html.escape(f['url'], quote=True)}' target='_blank' rel='noopener noreferrer'>{n}</a>" if f.get("url") else n)


def pie(seccion: str) -> str:
    """La línea de fuentes con la que acaba una sección del informe de un dominio."""
    fs = [FUENTES[c] for c in SECCIONES.get(seccion, ())]
    return ("<p class='muted'>De dónde sale: " + ", ".join(a_html({"nombre": n, "url": u}) for n, u, _ in fs) + ".</p>") if fs else ""


_RE_TROZO = re.compile(r"(<(script|style|title|a|button|textarea|option|select|small)\b.*?</\2\s*>|<code>[^<]*</code>|<!--.*?-->|<[^>]*>)",
                       re.DOTALL | re.IGNORECASE)
_RE_ENLAZABLE = re.compile(r"(?P<url>https?://[^\s<>\"'|]+)|(?P<cve>\bCVE-\d{4}-\d{4,7}\b)|(?P<ip>" + _RE_IP.pattern + ")")


def _enlazar(t: str, ips: Set[str]) -> str:
    def cambia(m: "re.Match") -> str:
        x = m.group()
        if m.lastgroup == "cve":
            u = de_cve(x)[0]["url"]
        elif m.lastgroup == "ip":
            if x not in ips:
                return x
            u = de_ip(x)[0]["url"]
        else:
            cola = re.search(r"(?:[.,;:)\]]|&(?:quot|#x27|gt|lt);.*)+$", x)
            x, resto = (x[:cola.start()], x[cola.start():]) if cola else (x, "")
            if urlsplit(html.unescape(x)).hostname not in _DE_CONFIANZA:
                return x + resto
            return f"<a href='{x}' target='_blank' rel='noopener noreferrer'>{x}</a>{resto}"
        return f"<a href='{u}' target='_blank' rel='noopener noreferrer'>{x}</a>"
    return _RE_ENLAZABLE.sub(cambia, t)


def acabar(pagina: str, ips: Iterable[str] = ()) -> str:
    """Última pasada de una página ya montada: solo toca el texto que se ve, nunca los
    atributos, los scripts, lo que ya es un enlace ni lo que va en <small>."""
    ips, out, antes, fin = set(ips), [], "", 0
    for m in _RE_TROZO.finditer(pagina):
        out.append(_texto_visible(pagina[fin:m.start()], antes, ips))
        antes = (antes + " " + pagina[fin:m.start()])[-70:]
        trozo, fin = m.group(), m.end()
        if trozo.startswith("<code>"):
            dentro = trozo[6:-7]
            if dentro in ips or _RE_CVE.fullmatch(dentro):
                trozo = re.sub(r">([^<>]+)</a>$", r"><code>\1</code></a>", _enlazar(dentro, ips))
        out.append(trozo)
    out.append(_texto_visible(pagina[fin:], antes, ips))
    return "".join(out)


def _texto_visible(t: str, antes: str, ips: Set[str]) -> str:
    return _enlazar(fechas(sin_simbolos(plurales(t, antes))), ips) if t.strip() else t
