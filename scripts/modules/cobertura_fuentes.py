"""Qué fuentes contestaron en un informe y cuáles no."""
from typing import Dict, List, Optional, Tuple

from . import estado


def _lista(items, n=12, donde: str = "") -> List[str]:
    """Los primeros `n`; si se recorta, cuántos faltan y (`donde`) en qué fichero están."""
    items = list(items)
    return items[:n] + ([f"… y {len(items) - n} más" + (f" (todos en {donde})" if donde else "")] if len(items) > n else [])


def _corto(texto, n: int) -> str:
    """Recorta por palabra y lo dice con «…»: media palabra parece un error del dato."""
    t = " ".join(str(texto or "").split())
    return t if len(t) <= n else t[:n].rsplit(" ", 1)[0].rstrip(" ,;:·") + "…"


# ------------------------------------------------------------
# Qué se ha consultado de verdad
# ------------------------------------------------------------
_NOMBRE_FUENTE = {
    "inventario": "Inventario de activos", "puertos": "Barrido de puertos", "fingerprinting": "Detección de tecnologías",
    "vulnerabilities": "Vulnerabilidades (CVE)", "abuseipdb": "Reputación de IP (AbuseIPDB)",
    "incidentes": "Alarmas de SOCRadar", "darkweb": "Fuentes de la dark web", "brechas": "Correos en brechas",
    "infostealer": "Infostealers (Hudson Rock)", "leaksites": "Sitios de filtraciones (ransomware)",
    "forum_hits": "Foros", "foros": "Foros", "pastes": "Pastes", "tor": "Buscadores .onion (Ahmia y otros)", "telegram": "Telegram",
    "intelx": "IntelX", "pulsedive": "Pulsedive", "ransomware": "Víctimas de ransomware",
    "hudson_rock": "Infostealers (Hudson Rock)", "vigilancia": "Lista de vigilancia", "higiene_dns": "Higiene DNS",
    "correo_dns": "Protección del correo (SPF, DKIM, DMARC)", "dominios_parecidos": "Dominios parecidos",
    "certificados_ct": "Certificados emitidos (registro público)", "historial": "Historial de git",
    "shodan": "Shodan", "virustotal": "VirusTotal", "censys": "Censys",
    "hunter": "Correos públicos (Hunter)", "urlscan": "urlscan.io", "alienvault": "AlienVault OTX", "ipinfo": "IPinfo",
    "github": "Menciones en GitHub", "gitlab": "Menciones en GitLab", "apis_de_reputacion": "Fuentes de reputación",
    "entities": "Grafo de entidades", "whois": "WHOIS", "netlas": "Netlas",
    "bevigil": "Apps móviles (BeVigil)", "route53": "Zona DNS de Route 53", "dns_records": "Registros DNS del dominio",
    "github_org": "Nombres en el código de la organización (GitHub)", "socradar": "SOCRadar",
}


# La misma fuente se pregunta por varios caminos (por el dominio, por cada correo, con la
# lista de vigilancia…): {clave de la fila: (fuente, por qué camino)}. En la tabla sale una vez.
_DOMINIO, _VIGIL = "por el dominio", "lista de vigilancia"
_MISMA_FUENTE = {
    "tor_engines": ("tor", _DOMINIO), "ahmia": ("tor", _DOMINIO), "tor": ("tor", _DOMINIO),
    "paste_sites": ("pastes", "sitios de pastes"), "pastes": ("pastes", "otros archivos"),
    "pastes:pastebin": ("pastes", "Pastebin"), "pastes:urlscan": ("urlscan", "historial de páginas"),
    "pastes:github": ("github", "código público"), "pastes:intelx": ("intelx", _DOMINIO),
    "ransomlook": ("ransomware", _DOMINIO), "infostealer": ("hudson_rock", _DOMINIO),
    "infostealer_correos": ("hudson_rock", "correo a correo"), "forum_hits": ("foros", _DOMINIO),
    "shodan_domain": ("shodan", "búsqueda del dominio"), "netlas_hosts": ("netlas", "IP propias"),
    "dns": ("inventario", "resolución de nombres"), "http": ("inventario", "servicios web"),
    "tls": ("inventario", "certificados"),
    "vigilancia:infostealers": ("hudson_rock", _VIGIL), "vigilancia:buscadores_onion": ("tor", _VIGIL),
    **{f"vigilancia:{k}": (k, _VIGIL) for k in ("telegram", "foros", "pastes", "github", "intelx", "urlscan", "leaksites")},
}


def fuente_unica(clave: str) -> str:
    """La fuente a la que pertenece una fila («vigilancia:foros» → «foros»)."""
    return _MISMA_FUENTE.get(clave, (clave, ""))[0]


def _sumar_estados(partes_: List[Tuple[str, Dict]]) -> Dict:
    """Un solo estado para una fuente consultada por varios caminos. Está bien solo si lo
    están todos, y el motivo dice cuál falló: ni se tapa un fallo ni se cuenta dos veces."""
    juntas: Dict[Tuple, List[str]] = {}
    for nombre, c in partes_:
        nombres = juntas.setdefault((c["estado"], c.get("motivo") or "", c.get("hechas"), c.get("previstas")), [])
        if nombre not in nombres:
            nombres.append(nombre)
    if len(juntas) == 1:
        return {k: v for k, v in partes_[0][1].items() if k not in ("clave", "fuente")}
    estados = {e for e, *_ in juntas}
    pedidas = estados & {estado.OK, estado.PARCIAL, estado.NO_COMPROBADO}
    final = (pedidas.pop() if len(pedidas) == 1 else estado.PARCIAL) if pedidas else \
        estado.NO_CONFIGURADO if estado.NO_CONFIGURADO in estados else estado.OMITIDO
    trozos = []
    for (e, motivo, hechas, previstas), nombres in juntas.items():
        if e != estado.OK:
            cuanto = f", {hechas or 0}/{previstas}" if e == estado.PARCIAL and previstas else \
                "" if e == estado.PARCIAL else f", {estado.TEXTO[e]}"
            trozos.append(f"{' y '.join(nombres)}{cuanto}" + (f": {motivo}" if motivo else ""))
    return estado.consulta(final, "; ".join(trozos))


def una_por_fuente(filas: List[Dict]) -> List[Dict]:
    """La tabla de cobertura con una fila por fuente. Vale también para las que se
    guardaron antes de unirlas."""
    grupos: Dict[str, List[Dict]] = {}
    for f in filas:
        grupos.setdefault(fuente_unica(f["clave"]), []).append(f)
    inventario = next((f for f in grupos.get("inventario") or [] if f["clave"] == "inventario"), {})
    if inventario.get("estado") not in (None, estado.OK):
        # Sus partes ya dicen qué falta, y la higiene que solo hereda ese hueco no es otra fuente.
        detalle = [f for f in grupos["inventario"] if f is not inventario]
        if any(f["estado"] == inventario["estado"] for f in detalle):
            grupos["inventario"] = detalle
        heredada = grupos.get("higiene_dns") or [{}]
        if str(heredada[0].get("motivo") or "").startswith("inventario"):
            del grupos["higiene_dns"]
    out = []
    for clave, fs in grupos.items():
        if len(fs) == 1 and fs[0]["clave"] == clave:
            out.append(fs[0])
            continue
        c = _sumar_estados([(_MISMA_FUENTE.get(f["clave"], ("", _DOMINIO))[1], f) for f in fs])
        out.append({"clave": clave, "fuente": _NOMBRE_FUENTE.get(clave, clave), **c})
    return out


_SIN_ESTADO = estado.leer({"x": 1})["motivo"]      # lo que dice estado.py de un resultado sin «status»


def _de_seccion(ds: Dict, *nombres: str) -> Optional[Dict]:
    """Bloque «consulta» de una parte de la dark web, venga donde venga: dentro del
    resultado de la fuente o en el bloque común `cobertura`. None si no lo hay."""
    for n in nombres:
        for sitio in (ds.get("cobertura") or {}).get(n), (ds.get(n) or {}).get("consulta") if isinstance(ds.get(n), dict) else None, \
                ds.get(f"{n}_consulta"):
            if isinstance(sitio, dict) and sitio.get("estado") in estado.ESTADOS:
                return sitio
    return None


def _consulta_fingerprint(threat: Dict) -> Dict:
    fp = threat.get("fingerprinting")
    c = estado.leer(fp)
    # En los informes antiguos, un lote entero perdido por tiempo se guardaba como
    # «success» con cero tecnologías: eso no es haber mirado.
    if c["estado"] == estado.OK and "consulta" not in (fp or {}) and not (fp or {}).get("results") and (fp or {}).get("urls_scanned"):
        return estado.consulta(estado.NO_COMPROBADO, f"0 tecnologías en {fp['urls_scanned']} direcciones: el análisis no terminó")
    return c


def _consulta_puertos(disc: Dict) -> Dict:
    inv = disc.get("inventario") or {}
    c = estado.leer(inv)
    if c["estado"] in (estado.OK, estado.PARCIAL):
        propia = (inv.get("cobertura") or {}).get("puertos")
        if isinstance(propia, dict) and propia.get("estado") in estado.ESTADOS:
            return propia
        if not inv.get("puertos_lista"):
            return estado.consulta(estado.OMITIDO, "este escaneo no barrió puertos")
    return c


def _consulta_vulnerabilidades(threat: Dict) -> Dict:
    vuln = threat.get("vulnerabilities")
    c, fp = estado.leer(vuln), _consulta_fingerprint(threat)
    # Los informes antiguos daban por buena la búsqueda de CVE aunque la detección de
    # tecnologías no hubiera terminado: sin saber qué hay no se han buscado sus fallos.
    if c["estado"] == estado.OK and "consulta" not in vuln and fp["estado"] != estado.OK:
        if fp["estado"] == estado.PARCIAL or vuln.get("results"):
            return estado.consulta(estado.PARCIAL, "no se analizaron todas las tecnologías")
        return estado.consulta(estado.NO_COMPROBADO, "no se pudieron detectar las tecnologías")
    return c


def _bloque(data: Dict, clave: str) -> Dict:
    """Un resultado que puede venir en `threat_intel` o en `discovery` ({} si no está)."""
    for sitio in ("threat_intel", "discovery"):
        v = (data.get(sitio) or {}).get(clave)
        if isinstance(v, dict) and v:
            return v
    return {}


def cobertura(data: Dict) -> List[Dict]:
    """Qué se buscó y qué no en un informe: [{clave, fuente, estado, motivo, hechas?,
    previstas?}]. Una sola tabla, con una fila por fuente, para la consola, los informes y
    la recomendación de fuentes sin datos. Lo que no aparece en el informe no se lista."""
    threat = data.get("threat_intel") or {}
    disc = data.get("discovery") or {}
    dw = threat.get("darkweb") or {}
    ds = dw.get("dark_sources") or {}
    filas: Dict[str, Dict] = {}

    def _pon(clave: str, c: Dict, nombre: str = "") -> None:
        if clave == "intelx" and c["estado"] == estado.PARCIAL and str(c.get("motivo")).startswith("reutilizado"):
            # Que saliera de la caché no explica que falte algo: es que hay más de lo que da.
            c = {**c, "motivo": f"solo los {c.get('hechas', '')} primeros registros"}
        filas.setdefault(clave, {"clave": clave, "fuente": nombre or _NOMBRE_FUENTE.get(clave, clave), **c})

    if disc.get("inventario"):
        inv = disc["inventario"]
        _pon("inventario", estado.leer(inv))
        _pon("puertos", _consulta_puertos(disc))
        for clave, nombre in (("dns", "Resolución de nombres"), ("http", "Servicios web"), ("tls", "Certificados")):
            c = (inv.get("cobertura") or {}).get(clave)
            if isinstance(c, dict) and c.get("estado") in estado.ESTADOS:
                _pon(clave, c, nombre)
    if threat.get("sin_portscan") and _consulta_puertos(disc)["estado"] != estado.NO_COMPROBADO:
        # Si el barrido se pidió y falló, manda su motivo: no es lo mismo que no pedirlo.
        filas.pop("puertos", None)
        _pon("puertos", estado.consulta(estado.OMITIDO, "se pidió el escaneo sin barrido de puertos"))
    for clave in ("correo_dns", "certificados_ct"):
        c = _bloque(data, clave)
        if isinstance(c.get("consulta"), dict):
            _pon(clave, estado.leer(c))
    caidas = disc.get("source_status")
    if isinstance(caidas, dict) and caidas:
        total = len(disc.get("source_counts") or {}) or len(caidas)
        hechas = max(0, total - len(caidas))
        _pon("descubrimiento", estado.consulta(estado.PARCIAL if hechas else estado.NO_COMPROBADO, "; ".join(
            f"{k}: {str(v)[:60]}" for k, v in sorted(caidas.items())), hechas, total), "Descubrimiento de nombres")
    for clave in ("whois", "netlas", "bevigil", "higiene_dns", "route53"):
        v = disc.get(clave)
        # Los informes antiguos sin ningún estado no se listan: no se sabe qué pasó.
        if isinstance(v, dict) and (isinstance(v.get("consulta"), dict) or v.get("status") or v.get("error")):
            c = estado.leer(v)
            if clave != "route53" or c["estado"] != estado.OMITIDO:
                _pon(clave, c)
    for clave, c in (("netlas_hosts", (disc.get("netlas") or {}).get("consulta_hosts")),
                     ("github_org", disc.get("github_consulta"))):
        if isinstance(c, dict) and c.get("estado") in estado.ESTADOS:
            _pon(clave, c)
    if disc.get("dns_records_fallidos"):
        _pon("dns_records", estado.consulta(estado.PARCIAL, "; ".join(
            f"{k}: {v}" for k, v in sorted(disc["dns_records_fallidos"].items()))))
    if threat.get("fingerprinting"):
        _pon("fingerprinting", _consulta_fingerprint(threat))
    if threat.get("vulnerabilities"):
        _pon("vulnerabilities", _consulta_vulnerabilidades(threat))
    if threat.get("abuseipdb"):
        _pon("abuseipdb", estado.leer(threat["abuseipdb"]))
    sr = threat.get("socradar") or {}
    if sr.get("incidents"):
        _pon("incidentes", _consulta_incidentes(threat))
        otras = _consulta_socradar(sr)
        if otras["estado"] != estado.OK:
            _pon("socradar", otras, "SOCRadar (resto de secciones)")
    elif sr:
        _pon("incidentes", estado.leer(sr))
    if dw:
        if dw.get("status") not in ("success", "partial"):
            _pon("darkweb", estado.leer(dw))
        br = dw.get("breaches") or {}
        if br:
            sin = int(br.get("unchecked_emails") or 0)
            hechos = int(br.get("checked_emails") or 0)
            if br.get("status") == "timeout":
                _pon("brechas", estado.consulta(estado.NO_COMPROBADO, "no terminó (sin datos en este escaneo)"))
            elif "consulta" in br or br.get("status"):
                _pon("brechas", estado.leer(br))
            elif sin:
                _pon("brechas", estado.por_cobertura(hechos, hechos + sin, "límite del servicio"))
            else:
                _pon("brechas", estado.consulta(estado.OK))
        comunes = ds.get("cobertura") if isinstance(ds.get("cobertura"), dict) else {}
        if ds.get("infostealer") and "hudson_rock" not in comunes:
            _pon("infostealer", estado.leer(ds["infostealer"]))
        for clave, c in comunes.items():
            if isinstance(c, dict) and c.get("estado") in estado.ESTADOS:
                _pon(clave, c)
        for origen in (ds, dw):
            for clave, v in origen.items():
                if comunes and origen is ds:
                    continue
                if clave == "pastes" and isinstance(v, dict) and isinstance(v.get("consultas"), dict):
                    # Es un resumen de otras fuentes: cada una a su fila.
                    for k, c in v["consultas"].items():
                        # La consulta de IntelX del dominio es una sola: la segunda es la misma.
                        if isinstance(c, dict) and c.get("estado") in estado.ESTADOS and not (k == "intelx" and k in filas):
                            _pon(f"pastes:{k}", c)
                    continue
                if isinstance(v, dict) and isinstance(v.get("consulta"), dict) and clave not in ("breaches", "dark_sources"):
                    _pon(clave, estado.leer(v))
    for clave, v in threat.items():
        if not isinstance(v, dict) or clave in ("darkweb", "socradar", "vigilancia"):
            continue
        # Sin bloque «consulta» solo cuenta el fallo: es lo que no se puede callar.
        if isinstance(v.get("consulta"), dict) or ((clave in _NOMBRE_FUENTE or clave in _MISMA_FUENTE) and v.get("status") in ("error", "timeout")):
            _pon(clave, estado.leer(v))
    from .vigilancia import consulta_fuente
    v = threat.get("vigilancia") or {}
    for c in v.get("cobertura") or []:
        nombre = f"Vigilancia · {c.get('fuente', c.get('clave', ''))}"
        _pon(f"vigilancia:{c.get('clave', '')}", consulta_fuente(c), nombre)
    return una_por_fuente(list(filas.values()))


_SECCIONES_SOCRADAR = {"dark_web": "dark web", "surface_web": "web abierta", "vip_protection": "directivos",
                       "asm": "activos", "vulnerabilities": "vulnerabilidades"}


def _consulta_socradar(sr: Dict) -> Dict:
    """Las secciones de SOCRadar que no son las alarmas: cuáles faltan y por qué."""
    leidas = {n: (sr[c], estado.leer(sr[c])) for c, n in _SECCIONES_SOCRADAR.items() if isinstance(sr.get(c), dict) and sr[c]}
    # Con la misma clave contestan las demás: un «sin permiso» es un módulo que no está contratado.
    fuera = [n for n, (d, _c) in leidas.items() if d.get("status") in ("invalid_key", "no_credits", "no_api_key", "advanced_key_required")]
    mal = {n: c for n, (_d, c) in leidas.items() if n not in fuera and c["estado"] in (estado.NO_COMPROBADO, estado.PARCIAL)}
    motivos = [f"{n}: {c.get('motivo') or estado.TEXTO[c['estado']]}" for n, c in mal.items()]
    if fuera:
        motivos.append(f"no incluido en el contrato o sin permiso: {', '.join(fuera)}")
    if mal:
        bien = len(leidas) - len(fuera) - sum(1 for c in mal.values() if c["estado"] == estado.NO_COMPROBADO)
        return estado.consulta(estado.PARCIAL if bien else estado.NO_COMPROBADO, "; ".join(motivos), bien, len(leidas) - len(fuera))
    return estado.consulta(estado.NO_CONFIGURADO if fuera else estado.OK, "; ".join(motivos))


def _consulta_incidentes(threat: Dict) -> Dict:
    sr = threat.get("socradar") or {}
    inc = sr.get("incidents") or {}
    c = estado.leer(inc)
    vistos = len(inc.get("incidents") or [])
    if c["estado"] == estado.OK and int(inc.get("total") or 0) > vistos:
        return estado.consulta(estado.PARCIAL, "no se han leído todas las alarmas", vistos, int(inc["total"]))
    return c
