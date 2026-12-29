"""La lista de vigilancia escrita en Markdown y en HTML."""
import re
from typing import Dict, List, Tuple

from . import estado, pista_contrasena
from .vigilancia_ip import texto_ja3
from .vigilancia_clases import CLASES, clase_de


def donde(hit: Dict) -> str:
    """Ubicación que se puede enseñar en un informe. Si el hallazgo lleva
    contraseñas no se da la dirección del volcado: solo el tipo de sitio."""
    if hit.get("incluye_contrasena"):
        capa = hit.get("capa", "")
        return {"telegram": "canal de Telegram de listas de credenciales",
                "infostealers": "registro de un equipo infectado (infostealer)",
                "foros": "foro de credenciales", "pastes": "sitio de pastes",
                "buscadores_onion": "servicio .onion"}.get(capa, "fuente de credenciales")
    return hit.get("url") or hit.get("fuente", "")


# ============================================================
# Salida en texto
# ============================================================
def sin_resultado(resultado: Dict) -> List[Dict]:
    """Por fuente: qué se buscó sin encontrar nada, qué solo se miró en los mensajes
    recientes (falta su historial) y qué no se llegó a buscar."""
    con = {}
    for h in resultado.get("coincidencias") or []:
        con.setdefault(h["capa"], set()).add(h["termino"].lower())
    out = []
    for c in resultado.get("cobertura") or []:
        hallados = con.get(c.get("clave", ""), set())
        recientes = {t.lower() for t in c.get("terminos_recientes") or []}
        pendientes = c.get("terminos_pendientes") or []
        out.append({"fuente": c["fuente"], "estado": c["estado"], "motivo": c.get("motivo", ""),
                    "detalle": c.get("detalle", ""),
                    "sin_resultado": [t for t in c.get("terminos_buscados") or [] if t.lower() not in hallados],
                    "con_resultado": [t for t in c.get("terminos_buscados") or [] if t.lower() in hallados],
                    "sin_buscar": [t for t in pendientes if t.lower() not in recientes],
                    "solo_recientes": [t for t in pendientes if t.lower() in recientes],
                    "no_aplica": c.get("terminos_no_aplicables") or []})
    return out


def por_clase(hits: List[Dict]) -> Dict[str, List[Dict]]:
    """Coincidencias agrupadas por clase (ver `clase_de`), lo nuevo primero. Vale
    también para resultados guardados antes de que existiera la clase."""
    out: Dict[str, List[Dict]] = {c: [] for c in CLASES}
    for h in hits or []:
        out[h.get("clase") if h.get("clase") in out else clase_de(h)].append(h)
    for filas in out.values():
        filas.sort(key=lambda h: not h.get("nueva"))
    return out


def agrupar(hits: List[Dict]) -> List[Dict]:
    """Una fila por término y fuente, con cuántas hay y un ejemplo que abrir."""
    grupos: Dict[Tuple[str, str], Dict] = {}
    for h in hits:
        g = grupos.setdefault((h["termino"].lower(), h["fuente"]),
                              {"termino": h["termino"], "fuente": h["fuente"], "veces": 0, "nuevas": 0, "ejemplo": donde(h)})
        g["veces"] += 1
        g["nuevas"] += bool(h.get("nueva"))
    return sorted(grupos.values(), key=lambda g: (-g["nuevas"], -g["veces"]))


def texto_denuncias(ficha: Dict) -> str:
    """Denuncias de una IP. Sin respuesta de AbuseIPDB no se escribe «0», que se
    leería como «IP limpia»."""
    r = ficha.get("resumen") or {}
    if not ficha.get("abuseipdb"):
        return "sin comprobar"
    fecha = (ficha.get("conservado") or {}).get("abuseipdb")
    return f"{r.get('denuncias', 0)} ({r.get('nota', 0)} %)" + (f", dato del {fecha}" if fecha else "")


def frase_sin_coincidencias(resultado: Dict) -> str:
    """«Nada encontrado» solo se afirma de lo que de verdad se ha mirado."""
    flojas = [c["fuente"] for c in resultado.get("cobertura") or []
              if c.get("estado") in ("parcial", "error") or c.get("terminos_pendientes")]
    if flojas:
        return ("Ninguna coincidencia en lo que se ha podido consultar, pero la búsqueda está incompleta en: "
                + ", ".join(flojas) + ".")
    return "✅ Ninguna coincidencia en las fuentes consultadas (ver al final qué se buscó y dónde)."


def _md(texto) -> str:
    """Texto ajeno dentro de una tabla Markdown: sin romperla ni colar HTML o enlaces."""
    t = re.sub(r"\s+", " ", str(texto or ""))
    return t.replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace("[", "\\[").replace("`", "'")


def a_markdown(resultado: Dict, titulo: str = "Vigilancia e incidentes", breve: bool = False) -> str:
    """Sección en Markdown: coincidencias, IP de actores, huellas y cobertura.
    `breve`: solo lo que habla de nosotros, para no repetir la sección entera en el
    informe de cada dominio."""
    if not isinstance(resultado, dict) or resultado.get("status") != "ok":
        return ""
    hits = resultado.get("coincidencias") or []
    clases = por_clase(hits)
    out = [f"## {titulo}", ""]
    if resultado.get("nombre"):
        out += [f"Lista: **{_md(resultado['nombre'])}** · {len(resultado.get('elementos') or [])} elemento(s) vigilados · "
                f"{resultado.get('fecha', '')}", ""]
    if (resultado.get("registro") or {}).get("estado") == "error":
        out += [f"⚠️ No se pudo guardar en la memoria ({_md(resultado['registro'].get('motivo'))}): hoy no se sabe qué es nuevo.", ""]
    if not hits:
        out += [frase_sin_coincidencias(resultado), ""]

    def _tabla(filas):
        t = ["| Término | Grado | Fuente | Fecha | Incluye contraseña | Dónde | Extracto |", "|---|---|---|---|---|---|---|"]
        for h in filas:
            nota = f" _({_md(h['nota'])})_" if h.get("nota") else ""
            if pista := pista_contrasena.en_md(h):
                nota += f" **{pista}**"
            t.append(f"| `{_md(h['termino'])}`{' **NUEVA**' if h.get('nueva') else ''} | {h.get('grado', '')} | {_md(h['fuente'])} | "
                     f"{_md(h.get('fecha')) or 's/f'} | {'sí' if h.get('incluye_contrasena') else 'no'} | {_md(donde(h))} | "
                     f"{_md(h.get('extracto', '')[:220])}{nota} |")
        return t + (["", pista_contrasena.CONSEJO] if any(map(pista_contrasena.de, filas)) else [])

    def _grupos(filas):
        t = ["| Término | Fuente | Veces | Nuevas | Ejemplo |", "|---|---|---|---|---|"]
        return t + [f"| `{_md(g['termino'])}` | {_md(g['fuente'])} | {g['veces']} | {g['nuevas'] or '—'} | {_md(g['ejemplo'])} |"
                    for g in agrupar(filas)]
    if clases["propia"]:
        out += [f"### Sobre nosotros: coincidencias verificadas ({len(clases['propia'])})", ""] + _tabla(clases["propia"]) + [""]
    if clases["pista"]:
        out += [f"### Sobre nosotros: pistas sin verificar ({len(clases['pista'])})", "",
                "La fuente repite la consulta, no deja leer el contenido o falta contexto: no se dan por buenas hasta "
                "revisarlas a mano.", ""]
        out += _tabla(clases["pista"]) + [""]
    if clases["mencion"]:
        out += [f"### Menciones sueltas del nombre ({len(clases['mencion'])})", "",
                "El nombre aparece sin nada que lo relacione con la empresa ni con un ataque. Agrupadas; el detalle está en el JSON.", ""]
        out += _grupos(clases["mencion"]) + [""]
    if clases["actor"]:
        out += [f"### Sobre los atacantes: dónde se citan sus IP y huellas ({len(clases['actor'])})", "",
                "Listas y repositorios públicos que nombran las IP y huellas vigiladas. Describen al atacante, no una fuga nuestra.", ""]
        out += _grupos(clases["actor"]) + [""]
    if resultado.get("revisadas"):
        out += [f"{len(resultado['revisadas'])} coincidencia(s) más ya estaban revisadas y descartadas en la lista de vigilancia.", ""]
    if breve:
        flojas = [c["fuente"] for c in resultado.get("cobertura") or [] if c.get("estado") in ("parcial", "error")]
        if hits and flojas:
            out += [f"Búsqueda incompleta en: {', '.join(flojas)}.", ""]
        return "\n".join(out)
    fichas = (resultado.get("ips") or {}).get("fichas") or {}
    if fichas:
        out += [f"### IP de los actores ({len(fichas)})", "",
                "| IP | País | Operador | Tipo de red | Denuncias (nota) | Puertos vistos | Campañas que la citan |",
                "|---|---|---|---|---|---|---|"]
        for ip, f in fichas.items():
            r = f.get("resumen") or {}
            out.append(f"| {ip} | {_md(r.get('pais', ''))} {_md(r.get('ciudad', ''))} | {_md(r.get('operador', ''))} {_md(r.get('asn', ''))} | "
                       f"{_md(r.get('tipo', ''))} | {texto_denuncias(f)} | "
                       f"{', '.join(map(str, r.get('puertos') or [])) or '—'} | "
                       f"{_md('; '.join(r.get('campanas') or [])) or '—'} |")
        out.append("")
        for g in (resultado.get("ips") or {}).get("redes_comunes") or []:
            out.append(f"- Misma red: {_md(g['red'])} → {', '.join(g['ips'])}")
        if not estado.comprobado(resultado["ips"]) and resultado["ips"].get("consulta"):
            out.append(f"- Datos de las IP {_md(estado.texto(resultado['ips']))}.")
        out.append("")
    ja3 = resultado.get("ja3") or {}
    if ja3.get("comprobadas"):
        out += ["### Huellas JA3", ""] + [f"- `{h}`: {_md(texto_ja3(ja3, h))}" for h in ja3["comprobadas"]] + [""]
    if resultado.get("identidades"):
        from . import identidad
        out += [identidad.a_markdown(resultado["identidades"]), ""]
    piv = resultado.get("pivot") or {}
    if piv:
        out += ["### Segunda vuelta (pivot)", "",
                f"Semillas: {', '.join(f'`{s}`' for s in piv.get('semillas') or []) or 'ninguna (no salió nada con lo que pivotar)'}", ""]
        if piv.get("coincidencias"):
            out += _tabla(piv["coincidencias"]) + [""]
    out += ["### Qué se ha buscado y dónde", "",
            "| Fuente | Estado | Buscado sin resultado | Con resultado | Sin buscar | No se puede buscar ahí | Detalle |",
            "|---|---|---|---|---|---|---|"]
    for c in sin_resultado(resultado):
        fmt = lambda xs: ", ".join(f"`{_md(x)}`" for x in xs) or "—"  # noqa: E731
        out.append(f"| {c['fuente']} | {c['estado']}{' — ' + _md(c['motivo']) if c['motivo'] else ''} | "
                   f"{fmt(c['sin_resultado'])} | {fmt(c['con_resultado'])} | {fmt(c['sin_buscar'])}"
                   f"{' Solo en mensajes recientes: ' + fmt(c['solo_recientes']) if c['solo_recientes'] else ''} | {fmt(c['no_aplica'])} | "
                   f"{_md(c['detalle'])} |")
    out.append("")
    return "\n".join(out)


def a_html(resultado: Dict, titulo: str = "🎯 Vigilancia e incidentes", breve: bool = False) -> str:
    """La misma sección para el informe HTML (usa las clases CSS del informe).
    `breve`: solo lo que habla de nosotros (para el informe de cada dominio)."""
    from html import escape as e
    if not isinstance(resultado, dict) or resultado.get("status") != "ok":
        return ""
    hits = resultado.get("coincidencias") or []
    clases = por_clase(hits)
    clase = {"A": "crit", "B": "high", "C": "med", "D": "unk"}
    nueva = " <span class='badge low'>NUEVA</span>"

    def _tabla(filas: List[Dict]) -> str:
        cuerpo = ""
        consejo = f"<p class='muted'>{e(pista_contrasena.CONSEJO)}</p>" if any(map(pista_contrasena.de, filas)) else ""
        for h in filas:
            pista = pista_contrasena.en_texto(h)
            sitio = donde(h)
            sitio = (f"<a href='{e(sitio)}' rel='noreferrer noopener'>{e(sitio[:70])}</a>"
                     if sitio.startswith("https://") and not h.get("incluye_contrasena") else f"<code>{e(sitio[:90])}</code>")
            cuerpo += (f"<tr><td><code>{e(h['termino'])}</code><br><span class='muted'>{e(h['tipo'])}</span></td>"
                       f"<td><span class='badge {clase.get(h.get('grado'), 'unk')}'>{e(h.get('grado', '?'))}</span>"
                       f"{nueva if h.get('nueva') else ''}</td>"
                       f"<td>{e(h['fuente'])}</td><td>{e(h.get('fecha') or 's/f')}"
                       f"{'<br><span class=muted>vista desde ' + e(str(h.get('primera_vez'))[:10]) + '</span>' if h.get('primera_vez') else ''}</td>"
                       f"<td>{'<b>sí</b>' if h.get('incluye_contrasena') else 'no'}</td><td>{sitio}</td>"
                       f"<td>{e(h.get('extracto', '')[:260])}"
                       f"{'<br><span class=muted>' + e(h['nota']) + '</span>' if h.get('nota') else ''}"
                       f"{'<br><b>' + e(pista) + '</b>' if pista else ''}</td></tr>")
        return ("<div class='tablewrap'><table><thead><tr><th>Término</th><th>Grado</th><th>Fuente</th><th>Fecha</th>"
                "<th>Incluye contraseña</th><th>Dónde</th><th>Extracto</th></tr></thead><tbody>" + cuerpo + "</tbody></table></div>" + consejo)

    out = [f"<section id='vigilancia'><h2>{e(titulo)}</h2>",
           "<div class='help'>Búsqueda de la <b>lista de vigilancia</b> (términos, correos, usuarios, IP, huellas y dominios "
           "que interesan ahora) en buscadores .onion, foros, pastes, GitHub, IntelX, urlscan, leak sites y Telegram. Una "
           "coincidencia solo cuenta si el término aparece como palabra completa en el texto recuperado; las contraseñas "
           "nunca se guardan y, cuando las hay, no se enseña la dirección del volcado.</div>",
           f"<p class='muted'>{e(resultado.get('nombre') or 'Lista de vigilancia')} · "
           f"{len(resultado.get('elementos') or [])} elemento(s) · {e(str(resultado.get('fecha', '')))} · "
           f"{len(clases['propia'])} coincidencia(s) verificadas sobre nosotros, {len(clases['pista'])} pista(s) sin verificar, "
           f"{len(clases['mencion'])} mención(es) suelta(s) y {len(clases['actor'])} cita(s) de los atacantes</p>"]
    if (resultado.get("registro") or {}).get("estado") == "error":
        out.append(f"<p>⚠️ No se pudo guardar en la memoria ({e(str(resultado['registro'].get('motivo')))}): hoy no se sabe qué es nuevo.</p>")
    if not hits:
        out.append(f"<p>{e(frase_sin_coincidencias(resultado))}</p>")
    if clases["propia"]:
        out.append(f"<h3>Sobre nosotros: coincidencias verificadas ({len(clases['propia'])})</h3>" + _tabla(clases["propia"]))
    if clases["pista"]:
        out.append(f"<h3>Sobre nosotros: pistas sin verificar ({len(clases['pista'])})</h3><p class='muted'>La fuente repite la "
                   "consulta, no deja leer el contenido o falta contexto: no se dan por buenas hasta revisarlas a mano.</p>"
                   + _tabla(clases["pista"]))
    if clases["mencion"]:
        out.append(f"<details><summary><b>Menciones sueltas del nombre ({len(clases['mencion'])})</b>: sin nada que las relacione "
                   "con la empresa ni con un ataque</summary>" + _tabla(clases["mencion"]) + "</details>")
    if clases["actor"]:
        out.append(f"<details><summary><b>Sobre los atacantes: dónde se citan sus IP y huellas ({len(clases['actor'])})</b>. "
                   "Describen al atacante, no una fuga nuestra</summary>" + _tabla(clases["actor"]) + "</details>")
    if resultado.get("revisadas"):
        filas = "".join(f"<li><code>{e(h['termino'])}</code> · {e(h['fuente'])} · {e(donde(h)[:90])}: "
                        f"{e((h.get('descartada_por') or {}).get('motivo') or 'sin motivo anotado')} "
                        f"{e((h.get('descartada_por') or {}).get('fecha') or '')}</li>" for h in resultado["revisadas"])
        out.append(f"<details><summary>Ya revisadas y descartadas en la lista ({len(resultado['revisadas'])})</summary><ul>{filas}</ul></details>")
    if breve:
        flojas = [c["fuente"] for c in resultado.get("cobertura") or [] if c.get("estado") in ("parcial", "error")]
        if hits and flojas:
            out.append(f"<p class='muted'>Búsqueda incompleta en: {e(', '.join(flojas))}.</p>")
        return "\n".join(out + ["</section>"])
    fichas = (resultado.get("ips") or {}).get("fichas") or {}
    if fichas:
        filas = ""
        for ip, f in fichas.items():
            r = f.get("resumen") or {}
            filas += (f"<tr><td><code>{e(ip)}</code></td><td>{e(str(r.get('pais', '')))} {e(str(r.get('ciudad', '')))}</td>"
                      f"<td>{e(str(r.get('operador', '')))}<br><span class='muted'>{e(str(r.get('asn', '')))}</span></td>"
                      f"<td>{e(str(r.get('tipo', '')))}</td><td>{e(texto_denuncias(f))}"
                      f"{'<br><span class=muted>última ' + e(str(r.get('ultima_denuncia'))[:10]) + '</span>' if r.get('ultima_denuncia') else ''}</td>"
                      f"<td>{e(', '.join(map(str, r.get('puertos') or [])) or '—')}"
                      f"{'<br><span class=muted>' + e(', '.join(r.get('nombres') or [])[:120]) + '</span>' if r.get('nombres') else ''}</td>"
                      f"<td>{e('; '.join(r.get('campanas') or [])[:400] or '—')}</td>"
                      f"<td>{r.get('equipos_infectados', 0) or '—'}</td></tr>")
        out.append(f"<h3>IP de los actores ({len(fichas)})</h3><div class='tablewrap'><table><thead><tr><th>IP</th><th>País</th>"
                   "<th>Operador</th><th>Tipo de red</th><th>Denuncias (nota)</th><th>Puertos y nombres vistos</th>"
                   "<th>Campañas que la citan</th><th>Equipos infectados tras esa IP</th></tr></thead><tbody>" + filas
                   + "</tbody></table></div>")
        redes = (resultado.get("ips") or {}).get("redes_comunes") or []
        if redes:
            out.append("<ul>" + "".join(f"<li>Misma red — {e(g['red'])}: <code>{e(', '.join(g['ips']))}</code></li>"
                                        for g in redes) + "</ul>")
        if resultado["ips"].get("consulta") and not estado.comprobado(resultado["ips"]):
            out.append(f"<p class='muted'>Datos de las IP {e(estado.texto(resultado['ips']))}.</p>")
    ja3 = resultado.get("ja3") or {}
    if ja3.get("comprobadas"):
        items = ""
        for h in ja3["comprobadas"]:
            items += f"<li><code>{e(h)}</code>: {e(texto_ja3(ja3, h))}</li>"
        out.append("<h3>Huellas JA3</h3><ul>" + items + "</ul>")
    if resultado.get("identidades"):
        from . import identidad
        out.append(identidad.a_html(resultado["identidades"]))
    piv = resultado.get("pivot") or {}
    if piv:
        out.append("<h3>Segunda vuelta (pivot)</h3><p class='muted'>Semillas: "
                   + (e(", ".join(piv.get("semillas") or [])) or "ninguna: no salió nada con lo que pivotar") + "</p>"
                   + (_tabla(piv["coincidencias"]) if piv.get("coincidencias") else ""))
    filas = ""
    fmt = lambda xs: e(", ".join(xs)) or "—"  # noqa: E731
    for c in sin_resultado(resultado):
        filas += (f"<tr><td><b>{e(c['fuente'])}</b></td><td>{e(c['estado'])}"
                  f"{'<br><span class=muted>' + e(c['motivo']) + '</span>' if c['motivo'] else ''}</td>"
                  f"<td>{fmt(c['sin_resultado'])}</td><td>{fmt(c['con_resultado'])}</td><td>{fmt(c['sin_buscar'])}"
                  f"{'<br><span class=muted>Solo en mensajes recientes:</span> ' + fmt(c['solo_recientes']) if c['solo_recientes'] else ''}</td>"
                  f"<td>{fmt(c['no_aplica'])}</td>"
                  f"<td class='muted'>{e(c['detalle'][:600])}</td></tr>")
    out.append("<details><summary><b>Qué se ha buscado y dónde</b> (incluido lo que no dio resultado)</summary>"
               "<div class='tablewrap'><table><thead><tr><th>Fuente</th><th>Estado</th><th>Buscado sin resultado</th>"
               "<th>Con resultado</th><th>Sin buscar</th><th>No se puede buscar ahí</th><th>Detalle</th></tr></thead><tbody>" + filas
               + "</tbody></table></div></details></section>")
    return "\n".join(out)
