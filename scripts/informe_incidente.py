#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Informe corto de un incidente a partir de lo que la herramienta ya ha generado.

No busca nada: lee los resultados del día (lista de vigilancia, comprobación de
correos, informes por dominio) y los ordena para quien tiene que decidir:

  1. Qué se ha encontrado, con su origen, su fecha, su grado y un enlace al dato.
  2. Qué se ha buscado sin resultado: en qué fuente y con qué términos.
  3. Qué no se ha podido buscar, y por qué.
  4. A quién hay que avisar o forzar el cambio de contraseña.

    venv/bin/python3 scripts/informe_incidente.py [--fecha DD-MM-AAAA] [--outputs outputs]

Escribe outputs/incidente_<fecha>/INFORME_INCIDENTE.html y .md (permisos 600).
El texto de contexto del incidente, si se quiere, va en la clave "contexto" de
la lista de vigilancia (fichero ignorado por git). Sin LLM: todo sale de los datos.
"""

import argparse
import glob
import json
import os
import re
import sys
import time
from html import escape
from typing import Dict, List, Optional

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)

if __name__ == "__main__":       # antes de importar lo demás: varios módulos leen el entorno al cargarse
    from scripts.modules.arranque import preparar
    preparar()
from scripts.modules import comprobar_correos as cc, estado, hallazgos, personas as mod_personas, pista_contrasena, vigilancia as vig  # noqa: E402
from scripts.modules.informe_bloques import md  # noqa: E402
from scripts.modules.utils import escribir_atomico  # noqa: E402


# ============================================================
# Carga
# ============================================================
def _json(ruta: str) -> Dict:
    try:
        with open(ruta, encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        print(f"AVISO: no se pudo leer {ruta} ({e}); el informe sale sin esos datos.", file=sys.stderr)
        return {}


def _cuando(ruta: str):
    """La fecha está en la carpeta o en el nombre; la de modificación cambia al copiar outputs."""
    m = re.findall(r"(\d{2})-(\d{2})-(\d{4})(?:_(\d{2})h(\d{2}))?", ruta)
    return (*((m[-1][2], m[-1][1], m[-1][0], m[-1][3], m[-1][4]) if m else ("",) * 5), os.path.getmtime(ruta))


def _ultimo(patron: str) -> str:
    rutas = glob.glob(patron)
    return max(rutas, key=_cuando) if rutas else ""


def cargar(outputs: str, fecha: str) -> Dict:
    """Reúne los resultados del día. Lo que falte se queda vacío y el informe lo dice."""
    datos = {"fecha": fecha, "origen": {}}
    ruta = _ultimo(os.path.join(outputs, f"vigilancia_{fecha}", "vigilancia_*.json"))
    datos["vigilancia"], datos["origen"]["vigilancia"] = _json(ruta) if ruta else {}, ruta
    ruta = os.path.join(outputs, f"correos_{fecha}", "comprobacion_correos.json")
    datos["correos"], datos["origen"]["correos"] = _json(ruta), ruta if os.path.isfile(ruta) else ""
    datos["dominios"] = {}
    for ruta in sorted(glob.glob(os.path.join(outputs, f"*_{fecha}_*", "*_activos_*.json"))):
        if "_inventario_activos_" in os.path.basename(ruta):
            continue
        d = _json(ruta)
        if d.get("dominio_analizado"):
            threat = d.get("threat_intel") or {}
            threat["personas_a_avisar"] = hallazgos.sin_atendidas(
                threat.get("personas_a_avisar") or mod_personas.personas_a_avisar(threat), outputs)
            datos["dominios"][d["dominio_analizado"]] = d
            # Si la lista se ejecutó dentro del escaneo y no hay pasada propia, vale esa.
            v = (d.get("threat_intel") or {}).get("vigilancia") or {}
            if not datos["vigilancia"] and v.get("status") == "ok":
                datos["vigilancia"], datos["origen"]["vigilancia"] = v, ruta
    return datos


# ============================================================
# Bloques (un solo contenido, dos salidas)
# ============================================================
# Cambios que importan en un incidente de cuentas (categorías de cambios_amenazas).
_CATEGORIAS = ("Credenciales robadas (infostealer)", "Lista de vigilancia", "Dark web y Telegram",
               "Reputación de IPs propias")


def E(texto: str, url: str) -> Dict:
    """Celda con enlace."""
    return {"t": str(texto), "u": str(url or "")}


def enlaces_ip(ip: str) -> List[Dict]:
    return [E("AbuseIPDB", f"https://www.abuseipdb.com/check/{ip}"), E("IPinfo", f"https://ipinfo.io/{ip}"),
            E("OTX", f"https://otx.alienvault.com/indicator/ip/{ip}"), E("Shodan", f"https://www.shodan.io/host/{ip}")]


def _lugar(h: Dict) -> object:
    d = vig.donde(h)
    return E("abrir", d) if d.startswith("http") and not h.get("incluye_contrasena") else d


def _con_pista(texto: str, h: Dict) -> str:
    pista = pista_contrasena.en_texto(h)
    return f"{texto}. {pista}" if pista else texto


def bloques(datos: Dict) -> List:
    v, c = datos.get("vigilancia") or {}, datos.get("correos") or {}
    b: List = [("h1", f"Informe del incidente — {v.get('nombre') or 'lista de vigilancia'}"),
               ("p", f"Generado el {time.strftime('%d/%m/%Y %H:%M')} con los resultados del {datos['fecha']}. Cada dato lleva su "
                     "fuente, su fecha, su grado de confianza (A: varias fuentes independientes y fiables · B: una fuente "
                     "fiable · C: fuente de fiabilidad media · D: pista sin verificar) y, cuando existe, un enlace para "
                     "verlo en origen. No se guarda ninguna contraseña ni se enlaza ningún volcado; ninguna credencial "
                     "se ha probado contra ningún sistema.")]
    if v.get("contexto"):
        b += [("h2", "Contexto"), ("p", v["contexto"])]

    if pista_contrasena.recoger([v, c]):
        b.append(("p", pista_contrasena.CONSEJO))

    # ---------- 1. Resumen ----------
    hits = list(v.get("coincidencias") or [])
    buenas = [h for h in hits if h.get("verificado")]
    propias = [h for h in buenas if h.get("tipo") not in ("ip", "ja3")]
    clases = vig.por_clase(hits)
    filas = c.get("filas") or []
    mal = [f for f in filas if f.get("comprometido")]
    # Una cuenta sin hallazgos solo está limpia si contestaron todas las fuentes. Los ficheros
    # antiguos no traen «sin_comprobar_en».
    en_duda = [f for f in filas if not f.get("comprometido") and f.get("sin_comprobar_en")]
    resumen = []
    if v.get("status") == "ok":
        resumen.append(f"Lista de vigilancia ({len(v.get('elementos') or [])} elementos): "
                       + (f"{len(propias)} coincidencia(s) verificadas de {len({h['termino'] for h in propias})} elemento(s)"
                          if propias else "ninguna coincidencia verificada de los términos, correos, alias y dominios")
                       + f"; {len(clases['pista'])} pista(s) sin verificar y {len(clases['mencion'])} mención(es) suelta(s) del nombre."
                       + (f" Otras {len(v['revisadas'])} ya estaban revisadas y descartadas." if v.get("revisadas") else ""))
        flojas = [x["fuente"] for x in v.get("cobertura") or [] if x.get("estado") in ("parcial", "error")]
        if flojas:
            resumen.append("Búsqueda INCOMPLETA en: " + ", ".join(flojas) + ". Lo que no aparece ahí no está descartado (apartado 6).")
        # Lo que no se puede leer pero importa: el acceso propio dentro de ficheros
        # de contraseñas robadas (origen probable de un relleno de credenciales).
        from scripts.modules import recomendaciones as _rec
        for r in _rec.desde_vigilancia(v):
            if r["tipo"] == "dominio_en_volcados":
                resumen.append("Pista principal (sin verificar): " + r["resumen"]
                               + " Son la materia prima de un relleno de credenciales; no se sabe de qué cuentas son.")
    else:
        resumen.append("Lista de vigilancia: no hay resultados de este día.")
    if filas:
        stealer = [f for f in mal if f.get("tipo") == "infostealer"]
        resumen.append(f"Cuentas comprobadas: {len(mal)} de {len(filas)} comprometidas"
                       + (f", {c.get('antes_del_corte', 0)} con algo en circulación antes del {c['corte']}" if c.get("corte") else "")
                       + (f"; {len(stealer)} por equipo infectado con infostealer" if stealer else "")
                       + (f"; {len(en_duda)} sin concluir, porque alguna fuente no contestó." if en_duda else "."))
    for dom, d in (datos.get("dominios") or {}).items():
        hr = (((d.get("threat_intel") or {}).get("darkweb") or {}).get("dark_sources") or {}).get("infostealer") or {}
        if hr.get("status") == "success":
            resumen.append(f"{dom}: {hr.get('users', 0)} cuenta(s) de clientes y {hr.get('employees', 0)} de empleados en "
                           "registros de infostealers (Hudson Rock).")
        else:
            resumen.append(f"{dom}: cuentas en registros de infostealers SIN COMPROBAR (la fuente no contestó en este escaneo).")
    b += [("h2", "1. Resumen"), ("ul", resumen)]

    # ---------- 2. Cuentas ----------
    if filas:
        b += [("h2", "2. Cuentas comprobadas: de dónde salieron las credenciales"),
              ("p", f"Fuentes: {', '.join(c.get('fuentes') or [])}"
                    + (" + Telegram, foros, buscadores .onion, pastes y GitHub" if c.get("cobertura") else "")
                    + f". Consulta del {c.get('fecha', '')}.")]
        b.append(("tabla", ["Cuenta", "Comprometida", "Tipo más grave", "Antes del corte", "Con contraseña antes del corte",
                            "Lo más antiguo", "Lectura"],
                  [[f["correo"] + (f" ({cc._contexto(f)})" if cc._contexto(f) else ""), cc._veredicto(f),
                    cc.NOMBRE_TIPO.get(f.get("tipo"), "—"), f.get("antes_del_corte") or "—",
                    cc.clave_antes_del_corte(f, c.get("corte", "")) or "—", f.get("fecha_mas_antigua") or "—",
                    f.get("lectura") or "—"] for f in filas]))
        for f in mal:
            b.append(("h3", f["correo"]))
            orden = sorted(f["hallazgos"], key=lambda h: (cc.GRAVEDAD[h["tipo"]], h.get("fecha") or "9999"))
            b.append(("tabla", ["Qué", "Fuente", "Fecha", "Respecto al corte", "Incluye contraseña", "Grado", "Detalle", "Prueba"],
                      [[cc.NOMBRE_TIPO[h["tipo"]], h["fuente"], h.get("fecha") or "sin fecha", h.get("respecto_al_corte") or "—",
                        "sí" if h["incluye_contrasena"] else "no", h.get("grado", ""), _con_pista(h.get("detalle", ""), h),
                        E("ver en la fuente", h["prueba"]) if str(h.get("prueba", "")).startswith("http") else "no se enlaza"]
                       for h in orden]))
            if f.get("pistas"):
                b.append(("ul", [f"Pista sin verificar — {p['fuente']} · {p.get('fecha') or 'sin fecha'} · "
                                 + _con_pista(f"{p.get('nota', '')}: «{p.get('extracto', '')[:160]}»", p) for p in f["pistas"][:8]]))
        fuentes_usadas = {h["fuente"] for f in mal for h in f["hallazgos"]}
        como = {"Hudson Rock": cc.COMO["hudson"], "LeakCheck": cc.COMO["leakcheck"], "XposedOrNot": cc.COMO["xon"],
                "Recopilación pública de 2021": cc.COMO["comb"], "Have I Been Pwned": cc.COMO["hibp"]}
        b.append(("h3", "Qué demuestra cada fuente (y qué no)"))
        b.append(("ul", [f"{n}: {t}" for n, t in como.items() if n in fuentes_usadas]
                  + ["Ninguna fuente gratuita enseña QUÉ credencial concreta salió de cada equipo: que la del servicio "
                     "estuviera entre ellas es una inferencia por fechas. Se confirma contra los hashes (Desarrollo) o con "
                     "la consulta de pago de la misma fuente."]))
        resto = [f for f in filas if not f.get("comprometido") and not f.get("sin_comprobar_en")]
        limpias = [f["correo"] for f in resto if not f.get("pistas")]
        if limpias:
            b.append(("p", "Sin ningún hallazgo en ninguna fuente: " + ", ".join(limpias) + "."))
        con_pistas = [f"{f['correo']} ({len(f['pistas'])})" for f in resto if f.get("pistas")]
        if con_pistas:
            b.append(("p", "Sin hallazgos confirmados, pero con pistas sin verificar que hay que leer (están en la comprobación "
                           "de correos): " + ", ".join(con_pistas) + "."))
        if en_duda:
            b.append(("p", "Sin concluir: no se ha encontrado nada, pero no se pueden dar por limpias porque hubo fuentes que no contestaron."))
            b.append(("ul", [f"{f['correo']}: no contestaron {cc._texto_sin_comprobar(c, f)}"
                             + (f". Tiene además {len(f['pistas'])} pista(s) sin verificar" if f.get("pistas") else "") for f in en_duda]))

    # ---------- 3. Lista de vigilancia ----------
    b.append(("h2", "3. Lista de vigilancia: qué ha aparecido"))
    if v.get("status") != "ok":
        b.append(("p", "Sin datos."))
    else:
        if propias:
            b.append(("tabla", ["Elemento", "Grado", "Fuente", "Fecha", "Vista por primera vez", "Incluye contraseña", "Dónde", "Extracto"],
                      [[h["termino"], h.get("grado", "?"), h["fuente"], h.get("fecha") or "sin fecha",
                        str(h.get("primera_vez") or "")[:10] or "—", "sí" if h.get("incluye_contrasena") else "no", _lugar(h),
                        _con_pista(h.get("extracto", "")[:260], h)] for h in sorted(propias, key=lambda h: (h.get("grado", "Z"), h["termino"]))]))
        else:
            b.append(("p", "Ninguna coincidencia verificada de los términos, correos, alias ni dominios vigilados."))
        citas = [h for h in buenas if h.get("tipo") in ("ip", "ja3")]
        if citas:
            b.append(("h3", "Citas de las IP y huellas de los actores en fuentes abiertas (contexto, no fuga)"))
            b.append(("tabla", ["IP o huella", "Fuente", "Fecha", "Dónde", "Extracto"],
                      [[h["termino"], h["fuente"], h.get("fecha") or "sin fecha", _lugar(h), h.get("extracto", "")[:200]]
                       for h in citas[:60]]))
            if len(citas) > 60:
                b.append(("p", f"Y {len(citas) - 60} cita(s) más que no se listan aquí; están todas en el JSON de la lista de vigilancia."))
        # Las de las IP y huellas de los atacantes no son pistas sobre nosotros.
        dudosas = [h for h in hits if not h.get("verificado") and h.get("tipo") not in ("ip", "ja3")]
        if dudosas:
            por = {}
            for h in dudosas:
                por.setdefault((h["termino"], h["fuente"], h.get("nota", "")), []).append(h)
            b.append(("h3", f"Pistas sin verificar ({len(dudosas)})"))
            b.append(("p", "No se dan por buenas: la fuente no deja leer el contenido, o es una mención del nombre sin "
                           "contexto de cuentas ni de ataque. Se listan agrupadas para revisarlas a mano."))
            b.append(("tabla", ["Elemento", "Fuente", "Cuántas", "Motivo", "Ejemplo"],
                      [[t, fu, str(len(hs)), nota or "contenido no leído", _lugar(hs[0])]
                       for (t, fu, nota), hs in sorted(por.items(), key=lambda kv: -len(kv[1]))[:40]]))
            if len(por) > 40:
                b.append(("p", f"Y {len(por) - 40} grupo(s) más que no se listan aquí; están en el JSON de la lista de vigilancia."))

        # ---------- 4. IP ----------
        fichas = (v.get("ips") or {}).get("fichas") or {}
        if fichas:
            b.append(("h2", "4. IP de los actores"))
            filas_ip = []
            for ip, f in fichas.items():
                r = f.get("resumen") or {}
                filas_ip.append([ip, f"{r.get('pais', '')} {r.get('ciudad', '')}".strip(),
                                 f"{r.get('operador', '')} ({r.get('asn', '')})" + (f" · {r['rdns']}" if r.get("rdns") else ""),
                                 r.get("tipo", ""),
                                 vig.texto_denuncias(f)
                                 + (f", última {str(r.get('ultima_denuncia'))[:10]}" if r.get("ultima_denuncia") else ""),
                                 "; ".join((r.get("listas") or [])[:8]) or "—",
                                 "; ".join((r.get("campanas") or [])[:4]) or "—",
                                 (f"{r['equipos_infectados']} ({', '.join(r.get('infecciones') or [])})"
                                  if r.get("equipos_infectados") else "—"),
                                 enlaces_ip(ip)])
            b.append(("tabla", ["IP", "País", "Operador", "Tipo de red", "Denuncias de terceros", "Listas de bloqueo",
                                "Campañas que la citan", "Equipos infectados tras la IP", "Pruebas"], filas_ip))
            redes = (v.get("ips") or {}).get("redes_comunes") or []
            notas = [f"Misma red — {g['red']}: {', '.join(g['ips'])}" for g in redes]
            notas.append("Los equipos infectados y las denuncias de una IP compartida (red móvil, CGNAT, proxy residencial) "
                         "son de todos los abonados que salen por ella: no se pueden atribuir al actor.")
            b.append(("ul", notas))
        ja3 = v.get("ja3") or {}
        for h in ja3.get("comprobadas") or []:
            b.append(("p", f"Huella JA3 {h}: {vig.texto_ja3(ja3, h)}. Lista: https://sslbl.abuse.ch/ja3-fingerprints/"))

        # ---------- 5. Identidades ----------
        ident = v.get("identidades") or {}
        if ident.get("identidades"):
            b.append(("h2", "5. Rastro público de las identidades vigiladas"))
            b.append(("p", "Solo consultas públicas de lectura (no se han usado formularios de registro ni de recuperación de "
                           "contraseña). Un perfil hallado por el correo es de esa identidad (B); por el alias, solo una pista (D)."))
            for o in ident["identidades"]:
                hallados = [f for f in o["filas"] if f["estado"] == "existe"]
                b.append(("h3", f"{o['valor']} ({o['tipo']})"))
                if hallados:
                    b.append(("tabla", ["Sitio", "Grado", "Detalle", "Enlace"],
                              [[f["sitio"], f["grado"], f["detalle"] or "—", E("abrir", f["url"])] for f in hallados]))
                b.append(("p", "Sin perfil en: " + (", ".join(f["sitio"] for f in o["filas"] if f["estado"] == "no existe") or "—")
                          + ". Sin comprobar (el servicio no respondió): "
                          + (", ".join(f["sitio"] for f in o["filas"] if f["estado"] == "sin comprobar") or "ninguno") + "."))

        # ---------- 6. Buscado sin resultado ----------
        b.append(("h2", "6. Qué se ha buscado sin resultado, y qué no se ha podido buscar"))
        b.append(("tabla", ["Fuente", "Estado", "Buscado sin resultado", "Con resultado", "SIN BUSCAR", "No se puede buscar ahí", "Detalle"],
                  [[x["fuente"], x["estado"] + (f" — {x['motivo']}" if x["motivo"] else ""), ", ".join(x["sin_resultado"]) or "—",
                    ", ".join(x["con_resultado"]) or "—",
                    "; ".join(t for t in (", ".join(x["sin_buscar"]), "falta el historial, sí vistos en mensajes recientes: "
                                          + ", ".join(x["solo_recientes"]) if x["solo_recientes"] else "") if t) or "—",
                    ", ".join(x["no_aplica"]) or "—", x["detalle"][:700]]
                   for x in vig.sin_resultado(v)]))
        piv = v.get("pivot") or {}
        if piv:
            b.append(("p", "Segunda vuelta (pivot) con: " + (", ".join(piv.get("semillas") or []) or "nada: no salió nada con lo que pivotar")
                      + f". Coincidencias: {len(piv.get('coincidencias') or [])}."))
    if c.get("cobertura"):
        b.append(("h3", "Búsqueda de los correos de las cuentas"))
        b.append(("tabla", ["Fuente", "Estado", "Correos buscados", "Sin buscar", "Detalle"],
                  [[x["fuente"], x["estado"] + (f" — {x['motivo']}" if x.get("motivo") else ""), str(len(x.get("terminos_buscados") or [])),
                    str(len(x.get("terminos_pendientes") or [])), str(x.get("detalle", ""))[:700]] for x in c["cobertura"]]))

    # ---------- 7. Infostealers por dominio ----------
    if datos.get("dominios"):
        b.append(("h2", "7. Cuentas en infostealers por dominio y cambios desde el escaneo anterior"))
        for dom, d in datos["dominios"].items():
            hr = (((d.get("threat_intel") or {}).get("darkweb") or {}).get("dark_sources") or {}).get("infostealer") or {}
            b.append(("h3", dom))
            if hr.get("status") != "success":
                b.append(("p", "Infostealers: " + estado.texto(hr) + ". No se puede decir que no haya cuentas robadas."))
            else:
                b.append(("p", f"Clientes: {hr.get('users', 0)} · empleados: {hr.get('employees', 0)} · terceros: "
                               f"{hr.get('third_parties', 0)}. Fuente: Hudson Rock, consulta por dominio (da el número y la "
                               "dirección de inicio de sesión, no quiénes son)."))
                if hr.get("por_acceso"):
                    b.append(("tabla", ["Punto de acceso", "Cuentas robadas", "Direcciones distintas"],
                              [[a["acceso"], str(a["ocurrencias"]), str(a["urls"])] for a in hr["por_acceso"][:15]]))
            ch = d.get("changes_since_last_scan") or {}
            amenazas = ch.get("amenazas") or {}
            cambios = [x for x in amenazas.get("cambios") or [] if x.get("categoria") in _CATEGORIAS]
            if ch.get("status") != "ok" or amenazas.get("error"):
                b.append(("p", "Cambios: no se ha podido comparar con un escaneo anterior, así que no se sabe qué hay de nuevo."))
            elif not cambios:
                a_medias = [str(x) for k in ("no_ejecutadas", "parciales", "sin_referencia") for x in amenazas.get(k) or []]
                b.append(("p", "Cambios desde el escaneo anterior en credenciales, vigilancia, dark web y reputación: ninguno"
                               + (f" en lo que se ha podido comparar (sin comparar del todo: {', '.join(a_medias)})." if a_medias
                                  else ".")))
            else:
                b.append(("p", "Cambios desde el escaneo anterior:"))
                b.append(("ul", [f"[{str(x.get('severidad') or 'info').upper()}] {x.get('titulo', '')} (comparado con {x.get('base', '?')})"
                                 + (": " + "; ".join(x.get("evidencia") or [])[:300] if x.get("evidencia") else "") for x in cambios]))

    # ---------- 8. A quién avisar ----------
    b.append(("h2", "8. A quién avisar o forzar el cambio de contraseña"))
    if mal:
        personas = cc.personas_de_lista(c)
        b.append(("tabla", ["Cuenta", "Motivo principal", "Antes del corte", "Qué hacer"],
                  [[p["correo"] + (f" ({p['nombre']})" if p.get("nombre") else ""), p["motivos"][0]["que"],
                    p.get("antes_del_corte") or "—", p["motivos"][0]["que_hacer"]] for p in personas]))
        b.append(("ul", ["Cerrar sesiones y forzar el cambio en todas; no se ha probado ninguna credencial: si hay que saber "
                         "si la contraseña filtrada sigue valiendo, lo comprueba Desarrollo contra los hashes.",
                         "A quien tiene el equipo infectado: que lo limpie ANTES de poner la contraseña nueva."]))
    elif filas:
        b.append(("p", f"Lista de cuentas: ninguna de las {len(filas)} comprobadas aparece comprometida"
                       + (f", pero {len(en_duda)} {'está' if len(en_duda) == 1 else 'están'} sin concluir: hay que repetir la comprobación antes de descartarlas."
                          if en_duda else ".")))
    else:
        b.append(("p", "Lista de cuentas: no se ha comprobado ninguna en esta fecha, así que de esas personas no se sabe nada."))
    # Las que ha encontrado el escaneo de cada dominio; la misma persona sale en varios.
    halladas: Dict[str, Dict] = {}
    for d in (datos.get("dominios") or {}).values():
        threat = d.get("threat_intel") or {}
        for p in threat.get("personas_a_avisar") or []:
            ya = halladas.setdefault(p["correo"], {**p, "motivos": []})
            ya["motivos"] += [m for m in p.get("motivos") or [] if m not in ya["motivos"]]
    if halladas:
        b.append(("h3", f"Personas que han salido en los escaneos de los dominios ({len(halladas)})"))
        b.append(("tabla", ["Cuenta", "Qué le ha pasado", "Fecha", "Qué hacer"],
                  [[p["correo"] + (f" ({p['nombre']})" if p.get("nombre") else ""),
                    m["que"] + (f". {m['detalle']}" if m.get("detalle") else ""), m.get("fecha") or "sin fecha",
                    m.get("que_hacer", "")] for _, p in sorted(halladas.items()) for m in p["motivos"]]))
    elif datos.get("dominios"):
        b.append(("p", "Los escaneos de los dominios no han encontrado a nadie más con las credenciales comprometidas "
                       "en las fuentes que han contestado."))
    else:
        b.append(("p", "No hay escaneos de dominios de esta fecha: tampoco se sabe si hay empleados afectados."))
    b.append(("p", "Ficheros de origen: " + "; ".join(f"{k}: {r}" for k, r in (datos.get("origen") or {}).items() if r)))
    return b


# ============================================================
# Salidas
# ============================================================
def _celda_md(x) -> str:
    if isinstance(x, dict):
        return f"[{x['t']}]({x['u']})" if x["u"].startswith("http") else x["t"]
    if isinstance(x, list):
        return " · ".join(_celda_md(i) for i in x)
    return str(x).replace("|", "/").replace("\n", " ").replace("<", "&lt;").replace("[", "\\[")


def _celda_html(x) -> str:
    if isinstance(x, dict):
        return (f"<a href='{escape(x['u'])}' target='_blank' rel='noreferrer noopener'>{escape(x['t'])}</a>"
                if x["u"].startswith("http") else escape(x["t"]))
    if isinstance(x, list):
        return " · ".join(_celda_html(i) for i in x)
    return escape(str(x))


def a_markdown(b: List) -> str:
    out = []
    for bl in b:
        t = bl[0]
        # Los extractos y los títulos los escribe cualquiera: sin escapar colarían enlaces.
        if t in ("h1", "h2", "h3"):
            out += ["#" * int(t[1]) + " " + md(bl[1]), ""]
        elif t == "p":
            out += [md(bl[1]), ""]
        elif t == "ul":
            out += [f"- {md(i)}" for i in bl[1]] + [""]
        elif t == "tabla":
            out += ["| " + " | ".join(bl[1]) + " |", "|" + "---|" * len(bl[1])]
            out += ["| " + " | ".join(_celda_md(c) for c in fila) + " |" for fila in bl[2]] + [""]
    return "\n".join(out)


_CSS = ("body{font:14px/1.5 system-ui,sans-serif;max-width:1250px;margin:24px auto;padding:0 16px;color:#1c2128}"
        "table{border-collapse:collapse;width:100%;margin:10px 0 22px;font-size:13px}th,td{border:1px solid #d0d7de;"
        "padding:6px 9px;text-align:left;vertical-align:top}th{background:#f6f8fa}h2{margin-top:36px;border-bottom:2px solid "
        "#d0d7de;padding-bottom:4px}h3{margin-top:24px}a{color:#0969da}.w{overflow-x:auto}")


def a_html(b: List) -> str:
    out = [f"<!doctype html><html lang='es'><head><meta charset='utf-8'><title>Informe del incidente</title>"
           f"<style>{_CSS}</style></head><body>"]
    for bl in b:
        t = bl[0]
        if t in ("h1", "h2", "h3"):
            out.append(f"<{t}>{escape(bl[1])}</{t}>")
        elif t == "p":
            out.append(f"<p>{escape(bl[1])}</p>")
        elif t == "ul":
            out.append("<ul>" + "".join(f"<li>{escape(i)}</li>" for i in bl[1]) + "</ul>")
        elif t == "tabla":
            out.append("<div class='w'><table><tr>" + "".join(f"<th>{escape(h)}</th>" for h in bl[1]) + "</tr>"
                       + "".join("<tr>" + "".join(f"<td>{_celda_html(c)}</td>" for c in fila) + "</tr>" for fila in bl[2])
                       + "</table></div>")
    out.append("</body></html>")
    return "\n".join(out)


def generar(outputs: str, fecha: str) -> Optional[str]:
    datos = cargar(outputs, fecha)
    if not datos["vigilancia"] and not datos["correos"]:
        return None
    b = bloques(datos)
    destino = os.path.join(outputs, f"incidente_{fecha}")
    os.makedirs(destino, exist_ok=True)
    for nombre, texto in (("INFORME_INCIDENTE.md", a_markdown(b)), ("INFORME_INCIDENTE.html", a_html(b))):
        ruta = os.path.join(destino, nombre)
        escribir_atomico(ruta, texto)
    return destino


def main() -> int:
    p = argparse.ArgumentParser(description="Informe corto de un incidente a partir de los resultados del día.")
    p.add_argument("--fecha", default=time.strftime("%d-%m-%Y"), help="Día de los resultados (DD-MM-AAAA). Def.: hoy.")
    p.add_argument("--outputs", default=os.path.join(RAIZ, "outputs"))
    a = p.parse_args()
    destino = generar(a.outputs, a.fecha)
    if not destino:
        print(f"No hay resultados de vigilancia ni de comprobación de correos del {a.fecha} en {a.outputs}.")
        return 2
    print(f"Informe del incidente → {destino}/INFORME_INCIDENTE.html")
    return 0


if __name__ == "__main__":
    sys.exit(main())
