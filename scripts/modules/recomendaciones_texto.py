"""Las recomendaciones escritas: HTML, Markdown por equipo, guías y personas a avisar."""
import html
import os
import re
from typing import Dict, List, Optional, Tuple

from . import enlaces, estado
from .informe_bloques import Cod, md
from .utils import escribir_atomico
from .guias import EQUIPOS, GUIAS, PLAZOS
from .cobertura_fuentes import _SIN_ESTADO, _corto, _lista, cobertura
from .utils import get_logger

log = get_logger()


_ORDEN_PLAZO = {p: i for i, p in enumerate(PLAZOS)}


def sin_vigilar(data: Dict) -> Optional[List[Dict]]:
    """Propuestas de dominios sin vigilar del informe, o None si no se buscaron."""
    for sitio in ("threat_intel", "discovery"):
        v = (data.get(sitio) or {}).get("dominios_sin_vigilar")
        if isinstance(v, list):
            return v
    return None


def _identidad(parte: Dict) -> Tuple:
    """Qué fuente la vio y sobre qué, sin las listas (nombres, puertos) que cambian de un
    día a otro: dos piezas con la misma identidad son la misma comprobación."""
    return tuple(sorted((k, str(v)) for o in (parte.get("origen") or [])[:1] for k, v in o.items() if not isinstance(v, list)))


_DE_PIEZA = ("resumen", "equipo", "apoyo", "plazo", "evidencia", "dominios", "origen", "elementos", "niveles", "marcas",
             "hosts", "maquinas", "puertos", "lineas", "aparte", "certificado", "fuentes_mal", "lugares", "entornos", "plantilla",
             "plantilla_puertos", "vivas", "visto")


def partes(r: Dict) -> Dict[Tuple, Dict]:
    """Las piezas de una ficha, una por origen: {identidad: pieza}. Cada una guarda lo
    suyo (nombres, evidencia, plazo) para poder conservar o quitar una sin tocar las demás."""
    if r.get("partes"):
        return {_identidad(p): p for p in r["partes"]}
    base = {k: r[k] for k in _DE_PIEZA if k in r}
    return {_identidad(p): p for p in ({**base, "origen": [o] if o else []} for o in r.get("origen") or [None])}


# ============================================================
# Salida
# ============================================================
_PASOS = (("verificar", "1. Comprobar"), ("contener", "2. Contener"),
          ("corregir", "3. Corregir"), ("cerrado_cuando", "Se da por cerrado cuando"))


def para_hoy(recs: List[Dict]) -> Tuple[List[Dict], List[Dict]]:
    """(las que tienen plazo HOY, las demás con el plazo vencido). La única cuenta que usan
    la portada del día y el informe de cada dominio: así dan la misma cifra."""
    hoy = [r for r in recs if r.get("plazo") == "HOY"]
    return hoy, [r for r in recs if r.get("plazo") != "HOY" and (r.get("seguimiento") or {}).get("vencida")]


def _md_guia(tipo: str, por_que: str = "", pasos: Dict = None) -> str:
    g = {**GUIAS[tipo], **(pasos or {})}
    out = [f"**Por qué importa.** {por_que or g['por_que']}", ""]
    for campo, titulo in _PASOS:
        if g.get(campo):
            out.append(f"**{titulo}**")
            out += [f"- {p}" for p in g[campo]]
            out.append("")
    return "\n".join(out)


def _texto_seguimiento(r: Dict) -> str:
    """«NUEVA», «abierta desde hace 12 día(s)», «sin comprobar desde…», y quién la lleva."""
    s = r.get("seguimiento") or {}
    partes = [s.get("texto", ""), f"la lleva {s['responsable']}" if s.get("responsable") else "",
              f"tique {s['tique']}" if s.get("tique") else "", s.get("reabierto_por", ""), s.get("nota", "")]
    return " · ".join(p for p in partes if p)


def _lineas_seguimiento(seg: Dict) -> List[Tuple[str, str, List[str]]]:
    """[(título, explicación, líneas)] de lo que no es una acción pendiente."""
    from .hallazgos import _bonita
    out = []
    if seg.get("avisos"):
        out.append(("Avisos de este informe", "Lo que no se ha podido leer o entender al prepararlo.", list(seg["avisos"])))
    if seg.get("resueltas"):
        out.append((f"Resueltas desde el último escaneo ({len(seg['resueltas'])})",
                    "La fuente se ha vuelto a comprobar y ya no aparecen, o alguien las cerró a mano.",
                    [f"{h['titulo']}: {h['resumen']} ({h['resuelto_por']})" for h in seg["resueltas"]]))
    if seg.get("aceptadas"):
        out.append((f"Aceptadas ({len(seg['aceptadas'])})",
                    "Se ha decidido convivir con ellas; vuelven a la lista al caducar o si crecen.",
                    [f"{h['titulo']}: {h['resumen']} Motivo: {h['motivo']}. Hasta el {_bonita(h['caduca'])}"
                     + (f", responsable {h['responsable']}" if h.get("responsable") else "") for h in seg["aceptadas"]]))
    if seg.get("falsos_positivos"):
        out.append((f"Falsos positivos ({len(seg['falsos_positivos'])})",
                    "Alguien comprobó que no eran un problema; vuelven a la lista si aparece algo distinto.",
                    [f"{h['titulo']}: {h['resumen']} Motivo: {h['motivo']}." for h in seg["falsos_positivos"]]))
    return out


_EVOLUCION = (("fecha", "Escaneo"), ("abiertas", "Abiertas"), ("nuevas", "Nuevas"), ("primera_vista", "Vistas por primera vez"),
              ("resueltas", "Resueltas"), ("en_curso", "En curso"), ("sin_comprobar", "Sin comprobar"),
              ("aceptadas", "Aceptadas"), ("falsos_positivos", "Falsos positivos"))


def tabla_evolucion(seg: Dict, tope: int = 15) -> List[List[str]]:
    """Cómo ha ido la lista de un escaneo a otro: cabecera y una fila por fecha, la más
    reciente primero. [] si aún no hay dos fechas que comparar."""
    from .hallazgos import _bonita
    filas = list(seg.get("evolucion") or [])[-tope:]
    if len(filas) < 2:
        return []
    return [[t for _, t in _EVOLUCION]] + [[_bonita(f.get("fecha"))] + [str(f.get(k, "?")) for k, _ in _EVOLUCION[1:]]
                                           for f in reversed(filas)]


_EXPLICA_EVOLUCION = ("Nuevas y resueltas se cuentan desde el escaneo de la fecha anterior. «Vistas por primera vez»: "
                      "no consta que el problema sea nuevo.")


def _frase_seguimiento(seg: Dict) -> str:
    if "abiertas" not in seg:
        return ""
    return (f"{seg['abiertas']} abierta(s): {seg['nuevas']} nueva(s), "
            + (f"{seg['primera_vista']} vista(s) por primera vez sin que conste que sean nuevas, " if seg.get("primera_vista") else "")
            + (f"{seg['en_curso']} en curso, " if seg.get("en_curso") else "")
            + f"{seg['sin_comprobar']} sin comprobar hoy. "
            f"{len(seg['resueltas'])} resuelta(s) desde el último escaneo. Llevan abiertas {seg['dias_medios']} día(s) de media.")


# ------------------------------------------------------------
# Portada del día: qué hacer, qué ha cambiado, qué no se ha mirado
# ------------------------------------------------------------
_SEV_ORDEN = {"critica": 0, "alta": 1, "media": 2, "info": 3, "mejora": 4}
_SEV_TEXTO = {"critica": "CRÍTICA", "alta": "ALTA", "media": "MEDIA", "info": "INFO", "mejora": "MEJORA"}


def sin_constar(recs: List[Dict]) -> set:
    """Claves de ficha y CVE que hoy se ven por primera vez sin que conste que sean nuevos:
    la lista de cambios, que solo compara dos informes, no puede anunciarlos como novedad."""
    fichas = [r for r in recs or [] if r.get("tipo") == "software_vulnerable"]
    dudosas = [r for r in fichas if (r.get("seguimiento") or {}).get("no_consta_nueva")]
    ciertas = {e for r in fichas if r not in dudosas for e in r.get("elementos") or []}
    return {r["clave"].lower() for r in dudosas} | {e for r in dudosas for e in r.get("elementos") or []} - ciertas


def _cambios_de(data: Dict, dudosos: set = frozenset()) -> List[Tuple[int, str]]:
    """[(orden, frase)] de lo que un informe dice que ha cambiado desde el anterior.
    `dudosos`: lo que devuelve `sin_constar`, que tiene su propia frase."""
    from .cambios_amenazas import puertos_abiertos_nuevos
    from .diffing import nombres_nuevos
    dominio, ch = data.get("dominio_analizado", ""), data.get("changes_since_last_scan") or {}
    if ch.get("status") != "ok":
        por = {"desactivado": "la comparación se desactivó en este escaneo",
               "error": "la comparación falló"}.get(str(ch.get("status")), "no hay un escaneo de otro día con el que comparar")
        return [(9, f"{dominio}: no se sabe qué ha cambiado, {por}.")]
    out = []
    for c in (ch.get("amenazas") or {}).get("cambios") or []:
        sev = str(c.get("severidad") or "info")
        if str(c.get("clave") or "").lower() in dudosos:
            continue
        out.append((_SEV_ORDEN.get(sev, 3), f"[{_SEV_TEXTO.get(sev, sev.upper())}] {c.get('titulo', '')}"))
    # Los del barrido propio no están entre las amenazas. Lo que ya sale aquí no se repite con lo de Shodan.
    puertos = puertos_abiertos_nuevos((data.get("discovery") or {}).get("inventario") or {})
    out += [(_SEV_ORDEN[c["severidad"]], f"[{_SEV_TEXTO[c['severidad']]}] {c['titulo']}") for c in puertos]
    ya = {c["clave"].partition(":")[2] for c in puertos}
    for orden, texto, vals in ((2, "nombre(s) nuevo(s)", nombres_nuevos(data)),
                               (1, "puerto(s) nuevo(s) según Shodan", [p for p in ch.get("puertos_nuevos") or [] if p not in ya]),
                               (2, "CVE nuevo(s)", [c for c in ch.get("cves_nuevos") or [] if c not in dudosos]),
                               (3, "nombre(s) que ya no aparece(n)", ch.get("subdominios_eliminados") or [])):
        if vals:
            out.append((orden, f"{dominio}: {len(vals)} {texto}: {', '.join(_lista([str(v) for v in vals], 6))}"))
    if (ch.get("amenazas") or {}).get("error"):
        out.append((9, f"{dominio}: los cambios en amenazas no se han podido calcular."))
    return out


def reabierta(r: Dict) -> str:
    """Por qué ha vuelto a la lista desde el último escaneo algo que ya se había cerrado, o ""."""
    s = r.get("seguimiento") or {}
    return str(s.get("reabierto_por") or "vuelve a aparecer") if s.get("reabierta", "REABIERTA" in str(s.get("texto") or "")) else ""


def portada(recs: List[Dict], informes: Dict[str, Dict], seguimiento: Dict = None) -> Dict:
    """Los tres datos de la primera pantalla del día, con todos los dominios juntos:

      hoy            [{n, titulo, resumen, equipo, estado}] acciones con plazo HOY
      vencidas       lo mismo de las que tienen otro plazo y ya se les ha pasado
      semana         cuántas hay para esta semana
      cambios        [frase], lo más grave primero, sin repetir entre dominios
      sin_comprobar  [frase] fuentes que se pidieron y no contestaron o quedaron a medias
      no_pedido      [frase] lo que este escaneo no miró a propósito o no está configurado
    """
    seg = seguimiento or {}
    hoy, vencidas = ([{"n": r["n"], "titulo": r["titulo"], "resumen": r["resumen"], "equipo": r["equipo"],
                       "estado": (r.get("seguimiento") or {}).get("texto", "")} for r in rs] for rs in para_hoy(recs))
    cambios: Dict[str, int] = {}
    de_quien: Dict[str, List[str]] = {}
    for dominio, data in informes.items():
        for orden, frase in _cambios_de(data, sin_constar(recs)):
            cambios[frase] = min(orden, cambios.get(frase, 9))
            de_quien.setdefault(frase, []).append(dominio)
    # «de 3 a 4» sin decir de qué dominio no sirve de nada.
    frases = [f if len(de_quien[f]) == len(informes) or f.startswith(de_quien[f][0]) else f"{f} ({', '.join(de_quien[f])})"
              for f, _ in sorted(cambios.items(), key=lambda kv: kv[1])]
    nuevas = [r for r in recs if (r.get("seguimiento") or {}).get("nueva")]
    if nuevas:
        frases.insert(0, f"{len(nuevas)} acción(es) nueva(s) en esta lista: "
                         + ", ".join(_lista([f"{r['n']}. {r['titulo']}" for r in nuevas], 6)))
    vistas = [r for r in recs if (r.get("seguimiento") or {}).get("no_consta_nueva")]
    if vistas:
        frases.insert(bool(nuevas), f"Hoy se ven por primera vez {len(vistas)} acción(es), pero no consta que el problema sea nuevo: "
                                    + ", ".join(_lista([f"{r['n']}. {r['titulo']}" for r in vistas], 8)))
    vuelven = [r for r in recs if reabierta(r)]
    if vuelven:
        frases.insert(0, f"De vuelta en la lista, {len(vuelven)} acción(es): "
                         + "; ".join(_lista([f"{r['n']}. {r['titulo']} ({_corto(reabierta(r), 160)})" for r in vuelven], 6)))
    if seg.get("resueltas"):
        frases.append(f"{len(seg['resueltas'])} resuelta(s) desde el último escaneo: "
                      + "; ".join(_lista([h["resumen"] for h in seg["resueltas"]], 4)))
    # La misma fuente caída sale en el informe de cada dominio: una línea, con sus dominios.
    mal: Dict[Tuple[str, str], List[str]] = {}
    fuera: Dict[Tuple[str, str], List[str]] = {}
    for dominio, data in informes.items():
        for c in cobertura(data):
            if c["estado"] == estado.OK or c.get("motivo") == _SIN_ESTADO:
                continue
            destino = mal if c["estado"] in (estado.NO_COMPROBADO, estado.PARCIAL) else fuera
            destino.setdefault((c["fuente"], estado.texto({"consulta": c})), []).append(dominio)

    def _frases(d: Dict) -> List[str]:
        """Una línea por fuente, aunque en cada dominio le haya pasado algo distinto."""
        por_fuente: Dict[str, List[str]] = {}
        for (fuente, texto), doms in d.items():
            por_fuente.setdefault(fuente, []).append(
                _corto(texto, 400) + (f" [{', '.join(doms)}]" if len(doms) < len(informes) else ""))
        return [f"{fuente}: {' | '.join(textos)}" for fuente, textos in por_fuente.items()]

    sin = sorted(_frases(mal), key=lambda f: "sin comprobar" not in f)      # lo que falta entero, antes
    return {"hoy": hoy, "vencidas": vencidas, "semana": sum(1 for r in recs if r["plazo"] == "ESTA SEMANA"), "cambios": frases,
            "sin_comprobar": list(seg.get("avisos") or []) + sin, "no_pedido": _frases(fuera)}


def _frase_vencidas(p: Dict) -> str:
    vs = p.get("vencidas") or []
    return f"Con el plazo vencido, aunque no era de hoy ({len(vs)}): " + ", ".join(
        f"{v['n']}. {v['titulo']}" for v in vs) if vs else ""


def _portada_md(p: Dict) -> List[str]:
    out = [f"## Qué hacer hoy ({len(p['hoy'])})", ""]
    out += [f"- **{h['n']}. {md(h['titulo'])}** ({md(h['equipo'])}): {md(h['resumen'])}"
            + (f" — {md(h['estado'])}" if h["estado"] else "") for h in p["hoy"]] or ["- Nada con plazo de hoy" + (" en lo que se ha podido comprobar." if p["sin_comprobar"] else ".")]
    if _frase_vencidas(p):
        out.append(f"- {md(_frase_vencidas(p))}")
    if p["semana"]:
        out.append(f"- Además, {p['semana']} acción(es) para esta semana.")
    out += ["", "## Qué ha cambiado", ""] + ([f"- {md(c)}" for c in _lista(p["cambios"], 25)] or ["- Sin cambios desde el último escaneo."])
    out += ["", "## Qué no se ha podido comprobar", ""]
    out += [f"- {md(c)}" for c in p["sin_comprobar"]] or ["- Todas las fuentes pedidas han contestado."]
    if p["no_pedido"]:
        out += ["", "No se ha pedido o no está configurado: " + "; ".join(md(c) for c in p["no_pedido"]) + "."]
    return out + ["", "---", ""]


def _portada_html(p: Dict, informes: List[Tuple[str, str]] = None) -> str:
    def _ul(filas: List[str]) -> str:
        return f"<ul>{''.join(f'<li>{f}</li>' for f in filas)}</ul>"

    hoy = [f"<a href='#r{h['n']}'><b>{h['n']}. {_h(h['titulo'])}</b></a> "
           f"<span class='mu'>({_h(h['equipo'])}{' · ' + _h(h['estado']) if h['estado'] else ''})</span><br>{_h(h['resumen'])}"
           for h in p["hoy"]]
    hoy = hoy or ["Nada con plazo de hoy" + (" en lo que se ha podido comprobar." if p["sin_comprobar"] else ".")]
    vencidas = p.get("vencidas") or []
    if vencidas:
        hoy.append(f"<details open><summary>Otras {len(vencidas)} con el plazo vencido, aunque no eran de hoy</summary>" + _ul(
            [f"<a href='#r{v['n']}'>{v['n']}. {_h(v['titulo'])}</a> <span class='mu'>({_h(v['equipo'])})</span><br>{_h(v['resumen'])}"
             for v in vencidas]) + "</details>")
    if p["semana"]:
        hoy.append(f"Además, {p['semana']} acción(es) para esta semana.")
    cambios, resto = p["cambios"][:12], p["cambios"][12:]
    enlaces = (" · ".join(f"<a href='{html.escape(u, quote=True)}'>{html.escape(t)}</a>" for t, u in informes or []))
    return ("<div class='portada'>"
            f"<section class='rec p0'><h2>Qué hacer hoy ({len(p['hoy'])})</h2>{_ul(hoy)}</section>"
            "<section class='rec p2'><h2>Qué ha cambiado</h2>"
            + _ul([_h(c) for c in cambios] or ["Sin cambios desde el último escaneo."])
            + (f"<details><summary>{len(resto)} cambio(s) más</summary>{_ul([_h(c) for c in resto])}</details>" if resto else "")
            + f"</section><section class='rec p1'><h2>Qué no se ha podido comprobar ({len(p['sin_comprobar'])})</h2>"
            + _ul([_h(c) for c in p["sin_comprobar"]] or ["Todas las fuentes pedidas han contestado."])
            + (f"<details><summary>No pedido o sin configurar ({len(p['no_pedido'])})</summary>"
               f"{_ul([_h(c) for c in p['no_pedido']])}</details>" if p["no_pedido"] else "")
            + "</section>" + (f"<p class='mu'>Informes del día: {enlaces}</p>" if enlaces else "") + "</div>")


def _md_rec(r: Dict) -> str:
    # Los comentarios de una denuncia o el texto de un foro los escribe cualquiera: van
    # siempre por md(), que no deja pasar enlaces, imágenes ni formato.
    apoyo = f" (con apoyo de {r['apoyo']})" if r.get("apoyo") else ""
    out = [f"## {r['n']}. {md(r['titulo'])}", "",
           f"**Plazo:** {r['plazo']} · **Responsable:** {md(r['equipo'])}{md(apoyo)}"
           + (f" · **Dominio(s):** {md(', '.join(r['dominios']))}" if r["dominios"] else "")
           + (f" · **Estado:** {md(_texto_seguimiento(r))}" if _texto_seguimiento(r) else ""),
           f"Clave para `hallazgos.json`: {Cod(r['clave']).md()}", "",
           f"**Qué se ha visto.** {md(r['resumen'])}", "", "**Evidencia**"]
    out += [f"- {md(e)}" for e in r["evidencia"]] or ["- (ver el informe)"]
    out += ["", _md_guia(r["tipo"], r.get("por_que", ""), r.get("pasos")), "---", ""]
    return "\n".join(out)


def _celda(texto) -> str:
    """Texto ajeno dentro de una tabla: además de escaparlo, un «|» la descuadraría entera."""
    return md(texto).replace("|", "\\|")


def a_markdown(recs: List[Dict], fecha: str, equipo: str = None, seguimiento: Dict = None, portada: Dict = None) -> str:
    sel = [r for r in recs if equipo is None or r["equipo"] == equipo or r.get("apoyo") == equipo]
    titulo = f"Recomendaciones para {equipo}" if equipo else "Recomendaciones del escaneo"
    seg = seguimiento or {}
    con_estado = any(r.get("seguimiento") for r in sel)
    out = [f"# {titulo} — {fecha}", ""] + (_portada_md(portada) if portada else []) + [
           f"{len(sel)} acción(es), ordenadas por plazo. Cada una trae la evidencia del escaneo y los pasos."]
    if equipo is None and _frase_seguimiento(seg):
        out += ["", _frase_seguimiento(seg)]
    out += ["", "| # | Plazo | " + ("Estado | " if con_estado else "") + "Responsable | Qué | Resumen |",
            "|---|-------|" + ("--------|" if con_estado else "") + "-------------|-----|---------|"]
    out += [f"| {r['n']} | {r['plazo']} | "
            + (f"{_celda((r.get('seguimiento') or {}).get('texto', ''))} | " if con_estado else "")
            + f"{_celda(r['equipo'])} | {_celda(r['titulo'])} | {_celda(r['resumen'])} |" for r in sel]
    out += ["", "---", ""]
    out += [_md_rec(r) for r in sel]
    if equipo is None:
        for tit, exp, lineas in _lineas_seguimiento(seg):
            out += [f"## {tit}", "", exp, ""] + [f"- {md(li)}" for li in lineas] + [""]
        tabla = tabla_evolucion(seg)
        if tabla:
            out += ["## Evolución", "", _EXPLICA_EVOLUCION, "", f"| {' | '.join(tabla[0])} |", "|---" * len(tabla[0]) + "|"]
            out += [f"| {' | '.join(map(_celda, f))} |" for f in tabla[1:]] + [""]
    return "\n".join(out)


def guia_markdown(tipo: str) -> str:
    g = GUIAS[tipo]
    apoyo = f" (con apoyo de {g['apoyo']})" if g.get("apoyo") else ""
    return (f"# Guía: {g['titulo']}\n\n**Responsable habitual:** {g['equipo']}{apoyo} · "
            f"**Plazo orientativo:** {g['plazo']}\n\n{_md_guia(tipo)}")


_CSS = enlaces.paleta(fg="tinta", mu="gris", bg="papel", card="hoja", bd="raya", hoy="rojo", sem="naranja", mes="link", lib="gris") + """
*{box-sizing:border-box}body{font:16px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:var(--fg);background:var(--bg);margin:0;padding:24px 16px}
a{color:var(--mes)}main{max-width:980px;margin:0 auto}h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:0 0 6px}.mu{color:var(--mu)}
.filtros{display:flex;flex-wrap:wrap;gap:8px;margin:18px 0}.filtros button{font:inherit;padding:6px 12px;border:1px solid var(--bd);background:var(--card);color:var(--fg);border-radius:999px;cursor:pointer}
.filtros button.on{background:var(--fg);color:var(--bg)}
.rec{background:var(--card);border:1px solid var(--bd);border-left:5px solid var(--lib);border-radius:8px;padding:16px 18px;margin:0 0 14px}
.rec.p0{border-left-color:var(--hoy)}.rec.p1{border-left-color:var(--sem)}.rec.p2{border-left-color:var(--mes)}
.chip{display:inline-block;font-size:12px;font-weight:600;padding:2px 8px;border-radius:999px;border:1px solid var(--bd);margin-right:6px}
.p0 .plazo{color:var(--hoy);border-color:var(--hoy)}.p1 .plazo{color:var(--sem);border-color:var(--sem)}.p2 .plazo{color:var(--mes);border-color:var(--mes)}
ul{margin:6px 0 12px;padding-left:20px}li{margin:3px 0;overflow-wrap:anywhere}h3{font-size:14px;margin:12px 0 2px}
code{font:13px ui-monospace,Menlo,Consolas,monospace;background:rgba(127,127,127,.15);padding:1px 4px;border-radius:4px}
details{margin-top:8px}summary{cursor:pointer;font-weight:600}
.ancha{overflow-x:auto}table{border-collapse:collapse;font-size:14px}th,td{text-align:right;padding:5px 10px;border-bottom:1px solid var(--bd)}th:first-child,td:first-child{text-align:left;white-space:nowrap}
@media print{.filtros{display:none}details{display:block}body{background:#fff}}
"""


def _h(texto: str) -> str:
    """Escapa y convierte `código` en <code>."""
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", html.escape(str(texto)))


def _lis(fuentes: List[Dict]) -> str:
    return "".join(f"<li>{enlaces.a_html(f)}{': <small>' + _h(f['para']) + '</small>' if f['para'] != 'guía' else ''}</li>" for f in fuentes)


def a_html(recs: List[Dict], fecha: str, dominios: List[str], personas: List[Dict] = None,
           clientes: List[Dict] = None, de_lista: List[Dict] = None, seguimiento: Dict = None,
           portada: Dict = None, informes: List[Tuple[str, str]] = None, comprobacion: Dict = None) -> str:
    """Todo en una página. Con `portada` (ver la función del mismo nombre) la primera
    pantalla dice qué hacer hoy, qué ha cambiado y qué no se ha podido comprobar;
    `informes` son (texto, enlace) de los informes técnicos del día."""
    seg = seguimiento or {}
    bloque_personas = ""
    if personas is not None:
        filas = "".join(
            f"<li><b>{html.escape(p['correo'])}</b>{' (' + html.escape(p['nombre']) + ')' if p.get('nombre') else ''}: "
            + "; ".join(f"{html.escape(m['que'])}{' · ' + html.escape(m['fecha']) if m.get('fecha') else ''}"
                        for m in p["motivos"]) + "</li>" for p in personas)
        sin_id = "".join(
            f"<li>{c['total']} cuenta(s) de clientes de {html.escape(c.get('dominio', ''))} robadas: la fuente no "
            f"dice quiénes son, solo en qué URL.</li>" for c in clientes or [] if c.get("total"))
        bloque_personas = (
            f"<section class='rec p0'><h2>Personas a avisar ({len(personas)})</h2>"
            f"<ul>{filas or '<li>' + html.escape(sin_personas(comprobacion)) + '</li>'}{sin_id}</ul>"
            f"<p class='mu'>Detalle y mensaje listo para enviar en <code>PERSONAS_A_AVISAR.md</code>.</p></section>")
    if de_lista:
        filas = "".join(
            f"<li><b>{html.escape(p['correo'])}</b>{' (' + html.escape(p['nombre']) + ')' if p.get('nombre') else ''}: "
            + "; ".join(dict.fromkeys(html.escape(m['que']) for m in p["motivos"]))
            + (f" · antes del corte: {html.escape(p['antes_del_corte'])}" if p.get("antes_del_corte") else "") + "</li>"
            for p in de_lista)
        bloque_personas += (
            f"<section class='rec p0'><h2>Clientes de la lista comprobada a avisar ({len(de_lista)})</h2><ul>{filas}</ul>"
            f"<p class='mu'>Cerrar sesiones y forzar cambio de contraseña. Detalle en <code>PERSONAS_A_AVISAR.md</code>.</p></section>")
    equipos = [e for e in EQUIPOS if any(r["equipo"] == e or r.get("apoyo") == e for r in recs)]
    botones = "<button class='on' data-e=''>Todas</button>" + "".join(
        f"<button data-e='{html.escape(e)}'>{html.escape(e)}</button>" for e in equipos)
    tarjetas = []
    for r in recs:
        g = {**GUIAS[r["tipo"]], **(r.get("pasos") or {})}
        pasos = "".join(
            f"<h3>{html.escape(t)}</h3><ul>{''.join(f'<li>{_h(p)}</li>' for p in g[c])}</ul>"
            for c, t in _PASOS if g.get(c))
        apoyo = f" · apoyo: {html.escape(r['apoyo'])}" if r.get("apoyo") else ""
        tarjetas.append(
            f"<section id='r{r['n']}' class='rec p{_ORDEN_PLAZO[r['plazo']]}' data-e='{html.escape(r['equipo'])}|{html.escape(r.get('apoyo', ''))}'>"
            f"<div><span class='chip plazo'>{r['plazo']}</span><span class='chip'>{html.escape(r['equipo'])}{apoyo}</span>"
            + (f"<span class='chip'>{html.escape(', '.join(r['dominios']))}</span>" if r["dominios"] else "")
            + (f"<span class='chip'>{html.escape(_texto_seguimiento(r))}</span>" if _texto_seguimiento(r) else "")
            + f"</div><h2>{r['n']}. {html.escape(r['titulo'])}</h2><p>{_h(r['resumen'])}</p>"
            f"<h3>Evidencia</h3><ul>{''.join(f'<li>{_h(e)}</li>' for e in r['evidencia'])}</ul>"
            f"<p class='mu'>{_h(r.get('por_que') or g['por_que'])}</p><details open><summary>Qué hacer</summary>{pasos}</details>"
            + "".join(f"<h3>{t}</h3><ul>{_lis(fs)}</ul>"
                      for t, fs in (("Dónde comprobarlo", enlaces.de_accion(r)), ("Para saber más", enlaces.referencias(r["tipo"]))) if fs)
            + f"<p class='mu'>Clave en hallazgos.json: <code>{html.escape(r['clave'])}</code></p></section>")
    otras = "".join(
        f"<section class='rec'><h2>{html.escape(t)}</h2><p class='mu'>{html.escape(e)}</p>"
        f"<ul>{''.join(f'<li>{_h(li)}</li>' for li in ls)}</ul></section>" for t, e, ls in _lineas_seguimiento(seg))
    tabla = tabla_evolucion(seg)
    if tabla:
        otras += (f"<section class='rec'><h2>Evolución</h2><p class='mu'>{html.escape(_EXPLICA_EVOLUCION)}</p><div class='ancha'><table>"
                  f"<tr>{''.join(f'<th>{html.escape(c)}</th>' for c in tabla[0])}</tr>"
                  + "".join(f"<tr>{''.join(f'<td>{html.escape(c)}</td>' for c in f)}</tr>" for f in tabla[1:]) + "</table></div></section>")
    frase = _frase_seguimiento(seg)
    ips = [str(o["ip"]) for r in recs for o in r.get("origen") or [] if o.get("ip")]
    return enlaces.acabar(
            f"<!doctype html><html lang='es'><head><meta charset='utf-8'><meta name='referrer' content='no-referrer'>"
            f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>Recomendaciones {html.escape(fecha)}</title><style>{_CSS}</style></head><body><main>"
            f"<h1>Recomendaciones del escaneo</h1><p class='mu'>{html.escape(fecha)} · {html.escape(', '.join(dominios))} · "
            f"{len(recs)} acción(es) ordenadas por plazo</p>" + (f"<p class='mu'>{html.escape(frase)}</p>" if frase else "")
            + (_portada_html(portada, informes) if portada else "")
            + f"{bloque_personas}<div class='filtros'>{botones}</div>{''.join(tarjetas)}{otras}"
            "<script>document.querySelectorAll('.filtros button').forEach(b=>b.onclick=()=>{"
            "document.querySelectorAll('.filtros button').forEach(x=>x.classList.toggle('on',x===b));"
            "const e=b.dataset.e;document.querySelectorAll('.rec[data-e]').forEach(r=>{"
            "r.style.display=(!e||r.dataset.e.split('|').includes(e))?'':'none'})})</script></main></body></html>", enlaces.ips_de(
                *({"threat_intel": {"ip_address": ip}} for ip in ips)))


def sin_personas(comprobacion: Optional[Dict]) -> str:
    """Qué decir cuando no hay a quién avisar. Solo tranquiliza si se ha mirado de verdad."""
    c = comprobacion or {}
    hechos = c.get("consultados") or 0
    if c.get("ya_avisadas"):
        return (f"Nadie nuevo a quien avisar. {c['ya_avisadas']} persona(s) con un aviso ya cerrado no se repiten; volverán a "
                "salir si aparece una alarma distinta.")
    if not hechos:
        return ("No se ha comprobado ningún correo: la herramienta no conoce ninguno de este dominio o la fuente no "
                "contestó. Pon los de la plantilla en MONITOR_EMAILS.")
    if c.get("sin_comprobar") or not estado.comprobado(c):
        return (f"Ningún correo corporativo aparece comprometido en lo que se ha podido comprobar, que no es todo "
                f"({hechos} hechos, {len(c.get('sin_comprobar') or [])} pendientes).")
    if hechos == 1:
        return "El único correo corporativo conocido no aparece comprometido."
    return f"Ninguno de los {hechos} correos corporativos conocidos aparece comprometido."


def personas_markdown(personas: List[Dict], clientes: List[Dict], comprobacion: Dict, fecha: str,
                      de_lista: List[Dict] = None) -> str:
    """Fichero para quien tiene que AVISAR a la gente: a quién, por qué y un
    mensaje listo para enviar. `de_lista`: personas (clientes) que salen de una
    lista comprobada con `--emails-file`."""
    from .personas import MENSAJE_AVISO, MENSAJE_CLIENTE
    out = [f"# Personas a avisar — {fecha}", "",
           f"{len(personas)} persona(s) con credenciales comprometidas. Ordenadas por gravedad.", ""]
    if personas:
        out += ["| A quién | Qué le ha pasado | Fecha | Qué tiene que hacer |", "|---|---|---|---|"]
        for p in personas:
            quien = p["correo"] + (f" ({p['nombre']})" if p.get("nombre") else "")
            for m in p["motivos"]:
                out.append("| " + " | ".join(map(_celda, (quien, f"{m['que']}. " + " · ".join(x for x in (m.get("detalle"), m.get("pista")) if x),
                                                         m.get("fecha", ""), m.get("que_hacer", "")))) + " |")
        out.append("")
    if not personas:
        out += [sin_personas(comprobacion), ""]
    if comprobacion:
        out += [f"Correos corporativos comprobados contra la fuente de infostealers: "
                f"{comprobacion.get('consultados', 0)}"
                + (f"; sin comprobar por límite del servicio: {len(comprobacion.get('sin_comprobar') or [])}"
                   if comprobacion.get("sin_comprobar") else "")
                + f"; con el equipo infectado: {len(comprobacion.get('infectados') or {})}.",
                "Solo se comprueban los correos que la herramienta conoce (fuentes públicas, autores de "
                "commits y la lista `MONITOR_EMAILS` del `.env`). Para cubrir a toda la plantilla, pon ahí "
                "todos los correos corporativos.", ""]
    for c in clientes:
        if not c.get("total"):
            continue
        out += [f"## Clientes de {md(c.get('dominio', ''))}: {c['total']} cuenta(s) robada(s), sin identificar", "",
                "Son usuarios de la aplicación con el equipo infectado. La fuente gratuita da cuántos son y en "
                "qué URL, **no quiénes**: desde este informe no se les puede avisar uno a uno. Para "
                "identificarlos hace falta el plan de pago de la fuente o cruzar con los registros de acceso "
                "de la aplicación (inicios de sesión desde dispositivos o países nuevos).", ""]
        out += [f"- {Cod(u.get('url')).md()}: {u.get('cuentas')} cuenta(s)" for u in c.get("urls") or []]
        out.append("")
    if de_lista:
        out += [f"## Clientes de la lista comprobada: {len(de_lista)} a avisar", "",
                "Salen de una lista que se le dio a la herramienta (cuentas afectadas por un incidente, por ejemplo), "
                "no de un descubrimiento. A todos: cerrar sesiones y forzar el cambio de contraseña. No se ha probado "
                "ninguna credencial; si hay que saber si la contraseña filtrada es la actual, lo comprueba Desarrollo "
                "contra los hashes.", "",
                "| A quién | Qué le ha pasado | Fecha | Ya antes del corte | Qué hay que hacer |", "|---|---|---|---|---|"]
        for p in de_lista:
            quien = p["correo"] + (f" ({p['nombre']})" if p.get("nombre") else "") + (f" · {p['grupo']}" if p.get("grupo") else "")
            for m in p["motivos"]:
                out.append("| " + " | ".join(map(_celda, (quien, f"{m['que']}. {m.get('detalle', '')}", m.get("fecha", ""),
                                                         p.get("antes_del_corte") or "—", m.get("que_hacer", "")))) + " |")
        out += ["", "### Mensaje para clientes", "", "```", MENSAJE_CLIENTE.rstrip(), "```", ""]
    out += ["## Mensaje para enviar", "",
            "Rellena el nombre y el motivo (columna «Qué le ha pasado») y envíalo desde el buzón de "
            "seguridad o por un canal que la persona reconozca. No incluyas enlaces.", "", "```",
            MENSAJE_AVISO.format(nombre="<nombre>", motivo="<qué le ha pasado>").rstrip(), "```", ""]
    return "\n".join(out)


def codigo_markdown(codigo: Dict, fecha: str, sin_vigilar: List[Dict] = None) -> str:
    """Resumen de la lectura completa del código de la organización. Las
    credenciales se listan por UBICACIÓN; el valor nunca se guarda. `sin_vigilar`: lo
    que devuelve `codigo_org.dominios_sin_vigilar` (None si no se calculó)."""
    repos = codigo.get("repos") or []
    out = [f"# Código de la organización «{codigo.get('org', '')}» — lectura del {str(codigo.get('fecha', ''))[:10]}", "",
           f"{len(repos)} repositorios, {sum(r.get('leidos', 0) for r in repos)} ficheros de texto leídos "
           f"({sum(r.get('bytes', 0) for r in repos) // 2**20} MB). Informe generado el {fecha}.", ""]
    if codigo.get("errores"):
        out += ["**No se pudieron leer:** " + "; ".join(codigo["errores"]), ""]
    if codigo.get("avisos"):
        out += ["**Avisos de la lectura**", ""] + [f"- {a}" for a in codigo["avisos"]] + [""]
    atrasados = [r for r in repos if r.get("error")]
    if atrasados:
        out += ["**Repositorios que hoy no se han podido leer** (lo que sigue es de su última lectura buena)", "",
                "| Repositorio | Última lectura | Motivo |", "|---|---|---|"]
        out += [f"| {r.get('nombre', '')} | {str(r.get('comprobado_el') or r.get('leido_el') or '')[:10] or 'nunca'} | "
                f"{_celda(r['error'])[:160]} |" for r in atrasados] + [""]

    out += ["## Versiones de software fijadas en el código", "",
            "Es donde hay que tocar para actualizar: la imagen que se despliega sale de estas líneas.", "",
            "| Imagen | Dónde |", "|---|---|"]
    out += [f"| `{img}` | {', '.join(d[:6])} |" for img, d in (codigo.get("imagenes") or {}).items()]

    certs = [c for c in codigo.get("certificados") or [] if c.get("con_clave")]
    if certs:
        out += ["", "## Certificados con su clave privada en el repositorio", "",
                "| Certificado | Caduca | Dónde |", "|---|---|---|"]
        vistos = set()
        for c in certs:
            if c["huella"] in vistos:
                continue
            vistos.add(c["huella"])
            sitios = sorted({x["donde"] for x in certs if x["huella"] == c["huella"]})
            out.append(f"| {c['cn']} | {c['caduca_el']} | {', '.join(sitios[:6])} |")

    secretos = codigo.get("secretos") or []
    out += ["", "## Credenciales y ficheros sensibles (ubicaciones)", "",
            "Cada línea es un sitio que hay que abrir y revisar. Gravedad: **alta** = clave de nube, clave "
            "privada, URL con contraseña o fichero de entorno; **media** = contraseña escrita en claro; "
            "**info** = clave pública por diseño (apps móviles), solo hay que restringirla.", ""]
    for grav in ("alta", "media", "info", "baja"):
        grupo = [s for s in secretos if s.get("gravedad") == grav]
        if not grupo:
            continue
        out += [f"### Gravedad {grav} ({len(grupo)})", ""]
        por_repo: Dict[str, List[str]] = {}
        for s in grupo:
            repo, ruta = s["donde"].split(":", 1)
            por_repo.setdefault(repo, []).append(f"{ruta}" + (f":{s['linea']}" if s.get("linea") else "")
                                                 + f" — {s['tipo']}")
        for repo, filas in sorted(por_repo.items(), key=lambda kv: -len(kv[1])):
            out += [f"**{repo}** ({len(filas)})", ""] + [f"- `{f}`" for f in sorted(set(filas))] + [""]

    hist = codigo.get("historial") or {}
    if hist:
        hs = hist.get("hallazgos") or []
        out += [f"## Historial de git ({len(hs)})", "",
                f"Leído el {str(hist.get('fecha') or '?')[:10]}: {estado.texto(hist)}. Una clave borrada en un commit "
                "posterior sigue aquí y sigue valiendo si nadie la cambió.", ""]
        if hs:
            sigue = {True: "sí", False: "no", None: "sin comparar"}
            out += ["| Gravedad | Tipo | Dónde | Commit | Fecha | Retirada | ¿Sigue en la versión actual? |",
                    "|---|---|---|---|---|---|---|"]
            out += [f"| {h.get('gravedad', '')} | {_celda(h.get('tipo', ''))} | `{h.get('repo')}:{_celda(h.get('ruta', ''))}` | "
                    f"{str(h.get('commit') or '')[:10]} | {str(h.get('fecha') or '')[:10]} | "
                    f"{str(h.get('retirado_el') or '')[:10] or '—'} | {sigue.get(h.get('en_version_actual'), '')} |" for h in hs[:200]]
            if len(hs) > 200:
                out.append(f"\n… y {len(hs) - 200} más.")
        out.append("")

    if sin_vigilar is not None:
        out += [f"## Dominios que nadie vigila ({len(sin_vigilar)})", "",
                "Salen del código o de nuestros certificados y no están entre los dominios que se escanean. Confianza "
                "**alta** o **media**: parecen de la empresa; **baja**: lo más probable es que sean de un proveedor.", ""]
        if sin_vigilar:
            out += ["| Dominio | Confianza | Por qué | Dónde |", "|---|---|---|---|"]
            out += [f"| `{f['dominio']}` | {f.get('confianza', '')} | {_celda('; '.join(f.get('motivos') or []))} | "
                    f"{_celda(', '.join((f.get('donde') or [])[:3]))} |" for f in sin_vigilar[:60]]
    elif codigo.get("dominios"):
        out += ["## Otros dominios que aparecen en la infraestructura", "",
                "Candidatos a dominio hermano (propio pero fuera de los objetivos) o a proveedor.", ""]
        out += [f"- `{d}` ({n} menciones)" for d, n in list(codigo["dominios"].items())[:30]]
    if codigo.get("ips"):
        out += ["", f"## IPs públicas escritas en el código ({len(codigo['ips'])})", ""]
        out += [f"- `{ip}` — {', '.join(d[:2])}" for ip, d in list(codigo["ips"].items())[:120]]
    out += ["", f"## Nombres de los dominios propios en el código: {len(codigo.get('hosts') or {})}", "",
            f"Correos corporativos de autores de commits: {len(codigo.get('correos') or {})} "
            "(se usan para la comprobación de personas a avisar).", ""]
    return "\n".join(out)


def escribir_carpeta(recs: List[Dict], destino: str, fecha: str, dominios: List[str],
                     personas: List[Dict] = None, clientes: List[Dict] = None,
                     comprobacion: Dict = None, codigo: Dict = None, de_lista: List[Dict] = None,
                     seguimiento: Dict = None, portada: Dict = None, informes: List[Tuple[str, str]] = None,
                     sin_vigilar: List[Dict] = None) -> List[str]:
    """Escribe la carpeta de recomendaciones. Devuelve las rutas creadas. Lleva correos
    de personas y fallos sin corregir: solo la puede leer quien lanza la herramienta."""
    os.makedirs(os.path.join(destino, "guias"), exist_ok=True)
    try:
        os.chmod(destino, 0o700)
    except OSError as e:
        log.warning("   [!] No se han podido restringir los permisos de %s: %s", destino, e)
    rutas = []

    def _w(nombre: str, texto: str) -> None:
        ruta = os.path.join(destino, nombre)
        escribir_atomico(ruta, texto)
        rutas.append(ruta)

    _w(f"recomendaciones_{fecha}.html", a_html(recs, fecha, dominios, personas, clientes, de_lista=de_lista,
                                               seguimiento=seguimiento, portada=portada, informes=informes,
                                               comprobacion=comprobacion))
    _w("00_TODAS.md", a_markdown(recs, fecha, seguimiento=seguimiento, portada=portada))
    if personas is not None:
        _w("PERSONAS_A_AVISAR.md", personas_markdown(personas, clientes or [], comprobacion or {}, fecha,
                                                     de_lista=de_lista))
    if codigo:
        _w("CODIGO_DE_LA_ORGANIZACION.md", codigo_markdown(codigo, fecha, sin_vigilar))
    de_equipo = []
    for equipo in EQUIPOS:
        if any(r["equipo"] == equipo or r.get("apoyo") == equipo for r in recs):
            de_equipo.append(f"{equipo.upper().replace(' ', '_')}.md")
            _w(de_equipo[-1], a_markdown(recs, fecha, equipo))
    for tipo in GUIAS:
        _w(os.path.join("guias", f"GUIA_{tipo}.md"), guia_markdown(tipo))
    por_plazo = {p: sum(1 for r in recs if r["plazo"] == p) for p in PLAZOS}
    _w("LEEME.txt", "\n".join([
        f"RECOMENDACIONES DEL ESCANEO — {fecha} — {', '.join(dominios)}", "",
        f"{len(recs)} acciones: " + " · ".join(f"{n} {p}" for p, n in por_plazo.items() if n), "",
        f"Para verlo todo junto: informe_{fecha}/INFORME.html, o ULTIMO_INFORME.html, que siempre abre el más reciente.",
        f"Para dárselo a una IA: informe_{fecha}/PARA_LA_IA.md, con los correos tapados.", "",
        f"  recomendaciones_{fecha}.html   Arriba: qué hacer hoy, qué ha cambiado y qué no se ha podido comprobar.",
        "                                 Debajo, todas las acciones, con filtro por equipo.",
        *([f"  TAREAS_SISTEMAS_Y_DESARROLLO_{fecha}.xlsx",
           "                                 El Excel para repartir: tareas por equipo, limpieza de DNS y dónde está cada nombre."]
          if os.path.isfile(os.path.join(destino, f"TAREAS_SISTEMAS_Y_DESARROLLO_{fecha}.xlsx")) else []),
        "  00_TODAS.md                    Lo mismo en texto, para pegar en un ticket.",
        # Solo lo que de verdad se ha escrito.
        *(["  PERSONAS_A_AVISAR.md           A quién hay que escribir hoy, por qué, y el mensaje listo para enviar."]
          if personas is not None else []),
        *(["  CODIGO_DE_LA_ORGANIZACION.md   Lo que sale de leer los repositorios: versiones fijadas, claves y",
           "                                 ficheros sensibles (solo dónde están), certificados con su clave."]
          if codigo else []),
        *([f"  {' / '.join(de_equipo)}",
           "                                 Solo lo que le toca a cada equipo (como responsable o como apoyo)."]
          if de_equipo else []),
        "  guias/                         Procedimiento general de cada tipo de hallazgo, haya salido hoy o no:",
        "                                 qué hacer si un día pasa.", "",
        "Cada recomendación trae: qué se ha visto, la evidencia del escaneo, por qué importa,",
        "cómo comprobarlo, cómo contenerlo, cómo corregirlo y cuándo se da por cerrado.", "",
        "Los plazos son orientativos y los pone la herramienta según la gravedad:",
        "  HOY           posible intrusión, credenciales en uso o un fallo crítico que ya se está atacando",
        "  ESTA SEMANA   fallo grave, con exploit público, o que se está atacando aunque no sea crítico",
        "  ESTE MES      deuda con riesgo acotado",
        "  CUANDO SE PUEDA  orden e inventario", "",
        "El estado de cada hallazgo (abierto, en curso, aceptado, falso positivo, resuelto), su responsable y sus fechas están en",
        "outputs/hallazgos.json, que se puede editar a mano o con python3 -m scripts.modules.hallazgos.", ""]))
    # Al regenerar, lo que ya no toca (un equipo que se ha quedado sin tareas) se borra:
    # si no, seguiría ahí con la lista vieja. Solo ficheros con nombre propio de esta carpeta.
    propios = [f"{e.upper().replace(' ', '_')}.md" for e in EQUIPOS] + ["PERSONAS_A_AVISAR.md", "CODIGO_DE_LA_ORGANIZACION.md"]
    for nombre in propios:
        ruta = os.path.join(destino, nombre)
        if ruta not in rutas and os.path.isfile(ruta):
            os.remove(ruta)
    return rutas
