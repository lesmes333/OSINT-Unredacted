#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Comprobación diaria ligera.

El escaneo completo es semanal y tarda un cuarto de hora por dominio. Un ataque
con cuentas robadas se organiza en días: una lista de credenciales que aparece
el lunes se está usando el martes. Esta pasada mira SOLO lo que cambia de un día
para otro y que ninguna otra parte de la organización ve:

  1. Lista de vigilancia (términos, correos, IP, huellas…) en todas sus fuentes.
  2. Infostealers: cuántas cuentas robadas hay por URL de acceso.
  3. Telegram: menciones de cada dominio en los canales de filtraciones.
  4. Reputación de las IP propias: ¿alguna máquina nuestra ha sido denunciada?

No descubre subdominios, no barre puertos, no busca CVE. Cada pasada se compara
con la última de OTRO día (diaria o completa) con las mismas reglas que el
informe semanal, y termina con un código de salida que recoge quien la programe
(cron): 0 sin novedades y todo comprobado; 10 hay novedades; 20 sin novedades PERO
alguna fuente no se pudo consultar, así que «sin novedades» no está asegurado.
"""

import glob
import hashlib
import ipaddress
import json
import os
import re
import time
from typing import Dict, List, Sequence

import requests

from .ioc_extractor import ocultar_credenciales
from .utils import escribir_atomico, get_logger, motivo_de_red
from . import avisos, cambios_amenazas, diffing, estado, pista_contrasena, vigilancia

log = get_logger()

SALIDA_SIN_NOVEDADES = 0
SALIDA_CON_NOVEDADES = 10
SALIDA_CON_FALLOS = 20          # sin novedades, pero algo no se pudo mirar

# Fuentes cuyo fallo no se avisa cada día porque no depende de hoy: los pastes casi
# nunca tienen buscador operativo. Se sigue diciendo en el informe.
FALLO_HABITUAL = ("pastes",)


def ips_propias(output_dir: str, dominio: str) -> Dict[str, List[str]]:
    """{ip: [nombres]} de las máquinas propias según el último inventario del
    dominio (sin terceros, sin lo que va tras una CDN y sin IP privadas)."""
    slug = dominio.replace(".", "_")
    rutas = glob.glob(os.path.join(output_dir, f"{slug}_*", f"{slug}_inventario_activos_*.json"))
    if not rutas:
        return {}
    try:
        with open(max(rutas, key=diffing._momento), encoding="utf-8") as fh:
            inv = json.load(fh)
    except (OSError, ValueError) as e:
        log.warning("   [!] Diario: inventario de %s ilegible (%s); hoy no se comprueban sus IP", dominio, e)
        return {}
    out: Dict[str, List[str]] = {}
    for a in inv.get("activos") or []:
        if not isinstance(a, dict) or a.get("es_tercero") or a.get("tras_cdn"):
            continue
        for ip in a.get("ips") or []:
            try:
                if ipaddress.ip_address(ip).is_global:
                    out.setdefault(ip, []).append(a.get("host", ""))
            except ValueError:
                continue
    return out


def reputacion(ips: Dict[str, List[str]], tope: int = None) -> Dict:
    """AbuseIPDB sobre las IP propias, con la misma forma que usa el informe semanal.
    Las IP que no contestan quedan en «sin_consultar»: no son IP limpias."""
    clave = os.getenv("ABUSEIPDB_API_KEY", "")
    if not ips:
        return {"status": "sin_ips", "consulta": estado.consulta(estado.NO_COMPROBADO, "no hay inventario con IP propias", 0, 0)}
    if not clave:
        return {"status": "no_api_key", "consulta": estado.consulta(estado.NO_CONFIGURADO, "falta ABUSEIPDB_API_KEY", 0, len(ips))}
    if tope is None:
        tope = int(vigilancia._num("DIARIO_ABUSE_MAX", 100))
    por_ip, motivos = {}, []
    if len(ips) > tope:
        motivos.append(f"tope de {tope} IP (DIARIO_ABUSE_MAX)")
    for ip in list(ips)[:tope]:
        try:
            r = requests.get("https://api.abuseipdb.com/api/v2/check",
                             headers={"Key": clave, "Accept": "application/json"},
                             params={"ipAddress": ip, "maxAgeInDays": "90", "verbose": ""}, timeout=15)
            if r.status_code != 200:
                motivos.append(f"AbuseIPDB respondió {r.status_code}")
                if r.status_code in (401, 403, 429):
                    break
                continue
            d = r.json()["data"]
            total = int(d.get("totalReports") or 0)
        except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError) as e:
            motivos.append(f"error al consultar: {motivo_de_red(e, 60)}")
            continue
        por_ip[ip] = {"status": "ok", "ip": ip, "abuse_score": d.get("abuseConfidenceScore", 0),
                      "total_reports": total, "distinct_reporters": d.get("numDistinctUsers", 0),
                      "last_reported": str(d.get("lastReportedAt") or "")[:19],
                      "reportada_como_atacante": total > 0, "hosts": sorted(h for h in ips[ip] if h)[:8],
                      "reports": [{"fecha": str(x.get("reportedAt") or "")[:19],
                                   "comentario": re.sub(r"\s+", " ", x.get("comment") or "")[:220]}
                                  for x in (d.get("reports") or [])[:6]]}
    consulta = estado.por_cobertura(len(por_ip), len(ips), "; ".join(dict.fromkeys(motivos)))
    sin_consultar = [ip for ip in ips if ip not in por_ip]
    if not por_ip:
        return {"status": "error", "consulta": consulta, "sin_consultar": sin_consultar}
    return {"status": "ok", "ips": por_ip, "ips_consultadas": len(por_ip), "sin_consultar": sin_consultar,
            "consulta": consulta,
            "atacantes": sorted((r for r in por_ip.values() if r["reportada_como_atacante"]),
                                key=lambda r: -r["abuse_score"])}


def anteriores(output_dir: str, dominio: str, hoy: str) -> List[Dict]:
    """Informes de OTROS días con los que comparar (diarios y completos), del más
    reciente al más antiguo. Solo se cargan los últimos de cada tipo."""
    slug = dominio.replace(".", "_")
    rutas = glob.glob(os.path.join(output_dir, "diario_*", f"{slug}_diario_*.json"))
    rutas += [r for r in glob.glob(os.path.join(output_dir, f"{slug}_*", f"{slug}_activos_*.json"))
              if "_inventario_activos_" not in os.path.basename(r)]
    # Las de hoy fuera ANTES de cortar: con una pasada cada hora, a mediodía ya no quedaba
    # ninguna de otro día con la que comparar y dejaba de avisar.
    dia = "-".join(reversed(hoy.split("-")))
    rutas = sorted((r for r in rutas if dia not in os.path.basename(os.path.dirname(r))), key=diffing._momento, reverse=True)
    out = []
    for ruta in rutas[:12]:
        try:
            with open(ruta, encoding="utf-8") as fh:
                d = json.load(fh)
        except (OSError, ValueError):
            continue
        if isinstance(d, dict) and str(d.get("timestamp", ""))[:10] != hoy:
            out.append(d)
        if len(out) >= 6:
            break
    out.sort(key=lambda d: str(d.get("timestamp", "")), reverse=True)
    return completar_referencia(out)


def completar_referencia(informes: List[Dict]) -> List[Dict]:
    """Rellena el informe más reciente con lo que ya se sabía por los anteriores.

    Cada sección se compara con UN informe. Si ayer Telegram no contestó, o una IP
    se quedó sin consultar, todo lo de siempre parecería nuevo hoy. Aquí se le suman
    las menciones y las IP que ya constaban en pasadas previas."""
    menciones, ref_tg, ref_ip = {}, None, None
    for d in informes:                      # del más reciente al más antiguo
        threat = d.get("threat_intel") or {}
        dark = threat.get("darkweb") or {}
        if dark.get("status") == "success" and isinstance(dark.get("dark_sources"), dict):
            ref_tg = dark["dark_sources"] if ref_tg is None else ref_tg
            for h in dark["dark_sources"].get("telegram_hits") or []:
                if isinstance(h, dict):
                    menciones.setdefault(str(h.get("url") or h.get("enlace") or h.get("extracto")), h)
        rep = threat.get("abuseipdb") or {}
        if rep.get("status") == "ok" and isinstance(rep.get("ips"), dict):
            if ref_ip is None:
                ref_ip = rep
            for ip, r in rep["ips"].items():
                ref_ip["ips"].setdefault(ip, r)
    if ref_tg is not None and menciones:
        ref_tg["telegram_hits"] = list(menciones.values())
    return informes


def _telegram(ds, dominio: str) -> Dict:
    """Menciones del dominio en Telegram, sin contraseñas y diciendo si se pudo mirar."""
    try:
        tg = ds.search_telegram(dominio)
    except Exception as e:  # noqa: BLE001
        motivo = motivo_de_red(e, 100)
        log.warning("   [!] Diario: Telegram no se pudo consultar para %s (%s)", dominio, motivo)
        return {"hits": [], "mode": "", "consulta": estado.consulta(estado.NO_COMPROBADO, motivo)}
    hits = []
    for h in tg.get("hits") or []:
        h = dict(h)
        for campo in ("extracto", "texto"):
            if isinstance(h.get(campo), str):
                h[campo] = ocultar_credenciales(h[campo])[0]
        if isinstance(h.get("iocs"), dict):
            h["iocs"] = {k: v for k, v in h["iocs"].items() if k != "credenciales"}
        hits.append(h)
    consulta = tg.get("consulta")
    if not isinstance(consulta, dict):
        # Sin dato de cobertura no se afirma que un cero sea cero.
        consulta = (estado.consulta(estado.OK) if hits or tg.get("mode") == "mtproto" else
                    estado.consulta(estado.PARCIAL, "vista web pública: no dice qué canales contestaron"))
    return {"hits": hits, "mode": tg.get("mode", ""), "consulta": consulta}


def _solo_nuevo(cambios: List[Dict], vig: Dict) -> List[Dict]:
    """Quita los «cambios» de la lista de vigilancia que la memoria ya conocía: si una
    fuente estaba caída ayer, lo de siempre volvería a salir hoy como nuevo. Sin
    memoria (intel.db no disponible) no se quita nada."""
    if (vig.get("registro") or {}).get("estado") != "ok":
        return cambios
    nuevos = {h["termino"].lower() for h in vig.get("coincidencias") or [] if h.get("verificado") and h.get("nueva", True)}
    return [c for c in cambios if not str(c.get("clave", "")).startswith("vigilancia:")
            or c["clave"].split(":", 1)[1] in nuevos]


def salud(vig: Dict, por_dominio: Dict[str, Dict]) -> Dict[str, List[str]]:
    """{"fallos": lo que hoy no se pudo mirar, "incompletas": lo mirado a medias}."""
    fallos, incompletas = [], []

    def _anotar(nombre: str, bloque: Dict, habitual: bool = False) -> None:
        c = estado.leer(bloque)
        if c["estado"] == estado.NO_COMPROBADO and not habitual:
            fallos.append(f"{nombre}: {estado.texto(bloque)}")
        elif c["estado"] in (estado.PARCIAL, estado.NO_COMPROBADO):
            incompletas.append(f"{nombre}: {estado.texto(bloque)}")
    if vig.get("status") == "error":
        _anotar("Lista de vigilancia", vig)
    for c in vig.get("cobertura") or []:
        _anotar(c.get("fuente", "?"), {"consulta": c.get("consulta"), "status": c.get("estado"), "message": c.get("motivo")},
                c.get("clave") in FALLO_HABITUAL)
    if (vig.get("registro") or {}).get("estado") == "error":
        fallos.append(f"Memoria (intel.db): {vig['registro'].get('motivo', '')}")
    if isinstance((vig.get("ja3") or {}).get("consulta"), dict):
        _anotar("Huellas JA3", vig["ja3"])
    for dominio, inf in por_dominio.items():
        t = inf["threat_intel"]
        ds = t["darkweb"]["dark_sources"]
        _anotar(f"{dominio}, infostealers", ds.get("infostealer") or {})
        if "telegram" in ds:
            _anotar(f"{dominio}, Telegram", ds["telegram"])
        ab = t.get("abuseipdb") or {}
        if ab.get("status") != "sin_ips":
            _anotar(f"{dominio}, reputación de IP propias", ab)
        else:
            incompletas.append(f"{dominio}, reputación de IP propias: no hay inventario con IP (hace falta un escaneo completo)")
    return {"fallos": fallos, "incompletas": incompletas}


def detalle_novedades(graves: List[Dict], vig: Dict) -> List[Dict]:
    """Novedades listas para avisar: cada una con un identificador estable (`id`) para
    no avisar dos veces de lo mismo, y sin contraseñas ni direcciones de volcados."""
    out = []
    for c in graves:
        d = {"id": "", "severidad": c["severidad"], "categoria": c["categoria"], "dominio": c.get("dominio", ""),
             "titulo": c["titulo"], "detalle": c.get("detalle", ""), "evidencia": list(c.get("evidencia") or []),
             "comparado_con": c.get("base", ""), "coincidencias": []}
        clave = str(c.get("clave") or "")
        base = f"{clave}|{c['titulo']}"
        if clave.startswith("vigilancia:"):
            hs = [h for h in vig.get("coincidencias") or [] if h["termino"].lower() == clave.split(":", 1)[1]
                  and h.get("verificado") and h.get("nueva", True)]
            d["coincidencias"] = [{"id": h.get("id", ""), "fuente": h["fuente"], "fecha": h.get("fecha", ""), "grado": h.get("grado", ""),
                                   "donde": vigilancia.donde(h), "incluye_contrasena": bool(h.get("incluye_contrasena"))} for h in hs]
            base = clave + "|" + ",".join(sorted(h.get("id", "") for h in hs))
        else:
            base += "|" + d["dominio"]
        d["id"] = hashlib.sha256(base.encode("utf-8")).hexdigest()[:16]
        out.append(d)
    return out


def ejecutar(dominios: List[str], output_dir: str, lista: Dict = None, usar_tor: bool = True,
             con_telegram: bool = True, mal_escritos: Sequence[str] = ()) -> Dict:
    """Ejecuta la comprobación diaria y escribe outputs/diario_<fecha>/. `mal_escritos`: lo que se
    pidió y no es un dominio, para que conste en el informe.

    Nada de lo que mañana servirá para saber qué es nuevo (los JSON de cada dominio e
    intel.db) se graba hasta tener las novedades escritas: si la pasada muere antes, la
    siguiente las vuelve a sacar."""
    from . import darkweb_sources as ds
    pista_contrasena.registrar(dominios)
    t0 = time.time()
    run_ts = time.strftime("%Y-%m-%d %H:%M:%S")
    hoy = run_ts[:10]
    fecha, hora = time.strftime("%d-%m-%Y"), time.strftime("%Hh%M")
    destino = os.path.join(output_dir, f"diario_{fecha}")
    os.makedirs(destino, exist_ok=True)

    # Los dominios propios, antes que la lista de vigilancia: esta pregunta por correos al
    # mismo servicio y puede gastar el límite que necesita la consulta importante.
    equipos = {d: ds.check_hudson_rock(d) for d in dominios}

    vig = {"status": "sin_lista"}
    if (lista or {}).get("ilegible"):
        vig = {"status": "error", "message": f"no se puede leer: {lista['ilegible']}"}
    elif lista and not vigilancia.vacia(lista):
        log.info("[diario] Lista de vigilancia…")
        try:
            vig = vigilancia.anotar(vigilancia.ejecutar(lista, usar_tor=usar_tor, cache_dir=output_dir, rapido=True),
                                    output_dir, run_ts)
        except Exception as e:  # noqa: BLE001 — el resto de la pasada sigue; el fallo sale en el código de salida
            motivo = motivo_de_red(e, 160)
            log.warning("   [!] Diario: la lista de vigilancia falló: %s", motivo)
            vig = {"status": "error", "message": motivo, "consulta": estado.consulta(estado.NO_COMPROBADO, motivo)}

    por_dominio, cambios_todos = {}, []
    for dominio in dominios:
        log.info("[diario] %s: infostealers, Telegram y reputación de IP propias…", dominio)
        fuentes: Dict = {"infostealer": equipos[dominio]}
        if con_telegram:
            tg = _telegram(ds, dominio)
            fuentes["telegram_hits"], fuentes["telegram_mode"] = tg["hits"], tg["mode"]
            fuentes["telegram"] = {"consulta": tg["consulta"]}
        threat = {"darkweb": {"status": "success", "dark_sources": fuentes},
                  "abuseipdb": reputacion(ips_propias(output_dir, dominio)),
                  "vigilancia": vig}
        informe = {"dominio_analizado": dominio, "tipo": "diario", "discovery": {}, "threat_intel": threat,
                   "timestamp": run_ts}
        # La foto de leak sites y de correos en brechas no se hace en la pasada diaria:
        # hay que decirlo para que «sin cambios» no se lea como «comprobado».
        comp = cambios_amenazas.comparar(informe, anteriores(output_dir, dominio, hoy))
        # Las «mejoras» no valen aquí: esta pasada no ejecuta todas las fuentes y
        # «ya no aparece» sería, casi siempre, «hoy no se ha mirado».
        utiles = _solo_nuevo([c for c in comp["cambios"] if c["severidad"] != "mejora"
                              and c["categoria"] not in ("Certificados", "Disponibilidad", "Software vulnerable")], vig)
        informe["cambios"] = {**comp, "cambios": utiles}
        por_dominio[dominio] = informe
        for c in utiles:
            cambios_todos.append({**c, "dominio": dominio})

    # La misma novedad de la lista de vigilancia sale en cada dominio: una sola vez.
    vistos, unicos = set(), []
    for c in cambios_todos:
        k = c.get("clave") if str(c.get("clave", "")).startswith("vigilancia") else (c["dominio"], c.get("clave"), c["titulo"])
        if k in vistos:
            continue
        vistos.add(k)
        unicos.append(c)
    graves = [c for c in unicos if c["severidad"] in ("critica", "alta", "media")]
    estado_fuentes = salud(vig, por_dominio)
    nuevas_vig = [h for h in (vig.get("coincidencias") or []) if h.get("nueva") and h.get("verificado")]
    res = {"status": "ok", "fecha": run_ts, "destino": destino, "dominios": dominios, "cambios": unicos,
           "novedades": len(graves), "vigilancia": vig, "vigilancia_nuevas": len(nuevas_vig),
           "mal_escritos": list(mal_escritos),
           "por_dominio": por_dominio, "segundos": round(time.time() - t0, 1),
           "novedades_detalle": detalle_novedades(graves, vig), **estado_fuentes,
           "codigo_salida": (SALIDA_CON_NOVEDADES if graves else
                             SALIDA_CON_FALLOS if estado_fuentes["fallos"] else SALIDA_SIN_NOVEDADES)}
    ruta_md = os.path.join(destino, f"diario_{fecha}.md")
    escribir_atomico(ruta_md, a_markdown(res))
    if graves:
        ruta_nov = os.path.join(destino, "NOVEDADES.txt")
        with open(ruta_nov, "a", encoding="utf-8") as fh:
            os.chmod(ruta_nov, 0o600)
            fh.write(f"=== {run_ts} — {len(graves)} novedad(es) ===\n")
            for c in graves:
                fh.write(f"[{c['severidad'].upper()}] {c.get('dominio', '')}: {c['titulo']}\n")
                for e in c.get("evidencia") or []:
                    fh.write(f"    {e}\n")
            fh.write("\n")
    avisos.apuntar(avisos.desde_cambios(unicos, informe=destino), output_dir)

    # Las novedades ya constan: esta pasada puede ser la referencia de la siguiente.
    for dominio, informe in por_dominio.items():
        escribir_atomico(os.path.join(destino, f"{dominio.replace('.', '_')}_diario_{fecha}_{hora}.json"),
                         json.dumps(informe, ensure_ascii=False, indent=2))
    if (vig.get("registro") or {}).get("estado") == "ok":
        vigilancia.registrar(vig, output_dir, run_ts)
        if vig["registro"]["estado"] != "ok":
            res.update(salud(vig, por_dominio))
            if not graves:
                res["codigo_salida"] = SALIDA_CON_FALLOS
            escribir_atomico(ruta_md, a_markdown(res))
    return res


def _menciones_tg(ds: Dict) -> str:
    """Número de menciones, o por qué un cero no es un cero."""
    n = len(ds.get("telegram_hits") or [])
    if "telegram" not in ds:
        return str(n) if n else "no se pidió"
    c = estado.leer(ds["telegram"])["estado"]
    return "sin comprobar" if c == estado.NO_COMPROBADO else (f"{n} (en parte)" if c == estado.PARCIAL else str(n))


# Nombres internos de las menciones: la huella de cada aviso sale de ellos, así que solo se traducen al enseñarlos.
_NOMBRE_CLASE = {"telegram_hits": "Telegram", "tor_search_hits": "Buscador .onion", "paste_hits": "Paste", "forum_hits": "Foro",
                 "ransomlook_hits": "Ransomware (RansomLook)"}


def _legible(evidencia: str) -> str:
    clase, dos_puntos, resto = str(evidencia).partition(": ")
    return _NOMBRE_CLASE.get(clase, clase) + dos_puntos + resto


def a_markdown(res: Dict) -> str:
    md = vigilancia._md         # los títulos y las evidencias llevan texto que escribe cualquiera en un canal
    fallos = [*(res.get("mal_escritos") or []), *(res.get("fallos") or [])]
    out = [f"# Comprobación diaria — {res['fecha']}", "",
           f"Dominios: {', '.join(res['dominios'])} · {res['segundos']} s · "
           f"**{res['novedades']} novedad(es)** respecto a la última pasada de otro día.", ""]
    if fallos:
        out += ["## ⚠️ Lo que hoy NO se ha podido mirar", ""] + [f"- {f}" for f in fallos] + [""]
    if res["cambios"]:
        out += ["## Qué ha cambiado", ""]
        for c in res["cambios"]:
            out.append(f"- **[{c['severidad'].upper()}] {md(c['titulo'])}** ({c.get('dominio', '')}; {c['categoria']}; "
                       f"comparado con {c.get('base', '')})")
            if c.get("detalle"):
                out.append(f"  - {md(c['detalle'])}")
            out += [f"  - {md(_legible(e))}" for e in c.get("evidencia") or []]
        out.append("")
    else:
        out += ["Sin cambios en lo que se ha podido mirar (ver arriba lo que no)." if fallos
                else "Sin cambios en lo que mira esta pasada.", ""]
    out += ["## Cómo está hoy", "", "| Dominio | Cuentas de clientes en infostealers | Empleados | Menciones en Telegram | IP propias denunciadas |",
            "|---|---|---|---|---|"]
    sin_ref = set()
    for dominio, inf in res["por_dominio"].items():
        t = inf["threat_intel"]
        hr = t["darkweb"]["dark_sources"].get("infostealer") or {}
        ab = t.get("abuseipdb") or {}
        out.append(f"| {dominio} | {hr.get('users', '?') if hr.get('status') == 'success' else 'sin datos'} | "
                   f"{hr.get('employees', '?') if hr.get('status') == 'success' else 'sin datos'} | "
                   f"{_menciones_tg(t['darkweb']['dark_sources'])} | "
                   + (f"{len(ab.get('atacantes') or [])} de {ab.get('ips_consultadas', 0)}"
                      + (f" ({len(ab['sin_consultar'])} sin comprobar)" if ab.get("sin_consultar") else "")
                      if ab.get("status") == "ok" else "sin datos") + " |")
        sin_ref |= set(inf["cambios"].get("sin_referencia") or [])
    out.append("")
    for dominio, inf in res["por_dominio"].items():
        accesos = (inf["threat_intel"]["darkweb"]["dark_sources"].get("infostealer") or {}).get("por_acceso") or []
        if accesos:
            out += [f"**{dominio} — cuentas robadas por punto de acceso:** "
                    + "; ".join(f"`{a['acceso']}` {a['ocurrencias']}" for a in accesos[:12]), ""]
    if sin_ref:
        out += [f"*Sin referencia anterior (no se puede decir si ha cambiado): {', '.join(sorted(sin_ref))}.*", ""]
    if res.get("incompletas"):
        out += ["**Mirado solo en parte:**", ""] + [f"- {i}" for i in res["incompletas"]] + [""]
    out += ["*Esta pasada no mira subdominios, puertos, certificados, CVE, leak sites ni brechas por correo: "
            "eso sigue siendo del escaneo semanal.*", ""]
    seccion = vigilancia.a_markdown(res.get("vigilancia") or {}, "Lista de vigilancia")
    if seccion:
        out += [seccion]
    return "\n".join(out)
