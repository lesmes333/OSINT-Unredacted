#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Capa de interfaz de usuario para terminal.

Usa la librería `rich` para ofrecer una salida visual y agradable (paneles,
tablas con colores, severidades coloreadas, barras de progreso). Si `rich` no
está instalada, todo degrada con elegancia a texto plano, de modo que la
herramienta sigue funcionando.

Las cifras salen de las mismas funciones que los informes (report.py): un cero solo
se enseña si la fuente se consultó de verdad.
"""

import os
import re
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Sequence, Tuple

from . import estado
from .informe_bloques import texto_plano
from .report import Informe, _d, _dd, _l, _n, cifra, consulta_de, en_texto, frase, orden_cve, puertos_barridos
from .report_util import _entorno
from .utils import ocultar_secretos

try:
    from rich.console import Console, Group
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich.align import Align
    from rich import box

    _RICH = True
    console = Console()
except Exception:  # pragma: no cover
    _RICH = False
    console = None


# Colores por severidad (consistentes en toda la herramienta)
SEV_STYLE = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "yellow",
    "LOW": "green",
    "UNKNOWN": "dim",
}
SEV_ICON = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢", "UNKNOWN": "⚪"}


def enabled() -> bool:
    return _RICH


# ============================================================
# Mensajes simples
# ============================================================
def _plain(msg):
    print(msg)


def info(msg: str):
    if _RICH:
        console.print(msg)
    else:
        _plain(msg)


def success(msg: str):
    if _RICH:
        console.print(f"[bold green]✓[/] {msg}")
    else:
        _plain(f"[OK] {msg}")


def warn(msg: str):
    if _RICH:
        console.print(f"[bold yellow]⚠[/] {msg}")
    else:
        _plain(f"[!] {msg}")


def error(msg: str):
    if _RICH:
        console.print(f"[bold red]✗[/] {msg}")
    else:
        _plain(f"[X] {msg}")


def rule(title: str = ""):
    if _RICH:
        console.rule(f"[bold cyan]{title}")
    else:
        _plain("\n" + "=" * 70 + f"\n{title}\n" + "=" * 70)


# ============================================================
# Banner
# ============================================================
CREDIT = os.getenv("OSINT_MARCA", "").strip() or "Inventario y exposición de activos"


def banner():
    title = "OSINT-UNREDACTED"
    subtitle = "Descubrimiento pasivo · DNS · Fingerprint · CVEs"
    if _RICH:
        art = Text()
        pie = Text(justify="center")
        art.append("\n ██████  ███████ ██ ███    ██ ████████\n", style="bold cyan")
        art.append("██    ██ ██      ██ ████   ██    ██   \n", style="bold cyan")
        art.append("██    ██ ███████ ██ ██ ██  ██    ██   \n", style="bold blue")
        art.append("██    ██      ██ ██ ██  ██ ██    ██   \n", style="bold blue")
        art.append(" ██████  ███████ ██ ██   ████    ██   \n", style="bold magenta")
        pie.append("\nU N R E D A C T E D\n", style="bold white")
        pie.append(f"\n★ {CREDIT} ★\n", style="bold yellow")
        body = Group(Align.center(art), pie)
        console.print(
            Panel(
                body,
                title=f"[bold white]{title}[/]",
                subtitle=f"[dim]{subtitle}[/]",
                border_style="cyan",
                box=box.DOUBLE,
                padding=(0, 2),
            )
        )
    else:
        _plain("=" * 78)
        _plain(f"  {title}")
        _plain(f"  {subtitle}")
        _plain(f"  ★ {CREDIT} ★")
        _plain("=" * 78)


def phase(number: str, title: str, desc: str = ""):
    """Cabecera de fase destacada."""
    if _RICH:
        text = f"[bold white]{number}[/]  [bold cyan]{title}[/]"
        if desc:
            text += f"\n[dim]{desc}[/]"
        console.print(Panel(text, border_style="blue", box=box.ROUNDED, padding=(0, 2)))
    else:
        _plain("\n" + "=" * 70)
        _plain(f"{number}  {title}")
        if desc:
            _plain(desc)
        _plain("=" * 70)


def domain_header(domain: str, idx: int, total: int):
    if _RICH:
        console.print(
            Panel(
                Align.center(f"[bold white]🎯 {domain}[/]"),
                subtitle=f"[dim]objetivo {idx}/{total}[/]",
                border_style="magenta",
                box=box.HEAVY,
                padding=(0, 2),
            )
        )
    else:
        _plain(f"\n########## [{idx}/{total}] {domain} ##########")


# ============================================================
# Pintar sin que el texto ajeno se interprete
# ============================================================
class _C(NamedTuple):
    """Trozo de texto con estilo."""
    texto: Any
    estilo: str = ""


def _s(v: Any) -> str:
    """Texto ajeno (títulos de webs, extractos de foros) sin caracteres de control: una
    secuencia de escape podría borrar o falsear lo que se ve en la terminal."""
    return re.sub(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", " ", texto_plano(v))


def _trozo(v: Any) -> Tuple[str, str]:
    return (_s(v.texto), v.estilo) if isinstance(v, _C) else (_s(v), "")


def _linea(*trozos: Any) -> None:
    """Una línea. Se pinta como `Text`: los corchetes del texto ajeno no son formato."""
    if _RICH:
        console.print(Text.assemble(*(t if t[1] else t[0] for t in map(_trozo, trozos))))
    else:
        _plain("".join(_trozo(t)[0] for t in trozos))


def _aviso(*trozos: Any) -> None:
    _linea(_C("⚠ " if _RICH else "[!] ", "bold yellow"), *trozos)


def _tabla(titulo: str, columnas: Sequence[Tuple[str, Dict]], filas: Iterable[Sequence[Any]], tope: int = 40,
           estilo: str = "bold cyan") -> None:
    """Tabla con `rich` o en texto plano. Las celdas son textos o `_C`. Lo que no cabe se dice."""
    filas = list(filas)
    if not filas:
        return
    if _RICH:
        t = Table(title=Text(_s(titulo)), box=box.SIMPLE_HEAVY, header_style=estilo)
        for nombre, kw in columnas:
            t.add_column(nombre, **kw)
        for f in filas[:tope]:
            t.add_row(*[Text(*_trozo(c)) for c in f])
        console.print(t)
    else:
        _plain(f"\n{_s(titulo)}:")
        for f in filas[:tope]:
            _plain("  " + " | ".join(_trozo(c)[0].replace("\n", ", ") for c in f))
    if len(filas) > tope:
        _linea(_C(f"  y {len(filas) - tope} más (en el informe)", "dim"))


def _recorta(items: Any, n: int = 8, sep: str = ", ") -> str:
    items = _l(items)
    return (sep.join(_s(x) for x in items[:n]) + (f" y {len(items) - n} más" if len(items) > n else "")) or "-"


def _sin_datos(nombre: str, res: Any) -> bool:
    """True si la fuente no trae nada que enseñar. Un fallo se dice; lo que no se pidió, no."""
    res = _d(res)
    if res.get("status") in ("success", "partial", "ok"):
        return False
    if res:
        c = consulta_de(res)
        if c["estado"] in (estado.NO_COMPROBADO, estado.PARCIAL):
            _aviso(f"{nombre}: {en_texto(c)}")
    return True


# ============================================================
# Tablas de resultados
# ============================================================
def table_subdomains(subdomains: List[str], sources: Dict, activos: Dict, limit: int = 40):
    if not subdomains:
        warn("Ningún subdominio que enseñar: mira si alguna fuente del descubrimiento falló.")
        return
    por_host = {r.get("host"): r for r in _dd(_d(activos).get("resultados_detallados"))}

    def est(sub: str) -> _C:
        r = _d(por_host.get(sub))
        if r.get("estado") == "ACTIVA":
            return _C(f"● responde ({r.get('metodo_deteccion', '')})", "green")
        return _C("○ no responde", "dim") if r.get("estado") else _C("sin comprobar", "dim")
    _tabla(f"🌐 Subdominios ({len(subdomains)})",
           [("#", {"justify": "right", "style": "dim"}), ("Subdominio", {}), ("Estado", {"justify": "center"}),
            ("Fuentes", {"style": "dim"})],
           [[i, s, est(s), ", ".join(_l(_d(sources).get(s)))] for i, s in enumerate(subdomains, 1)], limit)


# Colores por nivel de riesgo del inventario (misma escala que las severidades
# de CVE, para que el ojo no tenga que aprender dos códigos distintos).
RIESGO_STYLE = {"CRÍTICO": "bold white on red", "ALTO": "bold red", "MEDIO": "yellow", "BAJO": "green",
                "SIN EVALUAR": "bold magenta"}
RIESGO_ICON = {"CRÍTICO": "🔴", "ALTO": "🟠", "MEDIO": "🟡", "BAJO": "🟢", "SIN EVALUAR": "⚪"}


def _riesgo(nivel: Any) -> _C:
    nivel = str(nivel or "SIN EVALUAR")
    return _C(f"{RIESGO_ICON.get(nivel, '')} {nivel}", RIESGO_STYLE.get(nivel, "dim"))


def table_inventory(inv: Dict, limit: int = 60):
    """Listado de activos con su hosting y su exposición.

    Es la tabla que se mira primero en la revisión semanal: va ordenada por
    riesgo, así que lo que hay que atender está siempre en las primeras filas.
    """
    if _sin_datos("Inventario de activos", inv):
        return
    activos = _dd(inv.get("activos"))
    c = consulta_de(inv)
    if c["estado"] != estado.OK:
        _aviso(f"Inventario: {en_texto(c)}")
    if not activos:
        warn("El inventario no ha podido resolver ningún activo.")
        return
    con_puertos = puertos_barridos(inv)
    _tabla(f"🏢 Activos por proveedor de hosting: {_s(inv.get('dominio'))}",
           [("Proveedor", {"style": "bold white"}), ("Activos", {"justify": "right", "style": "cyan"}),
            ("IP", {"justify": "right", "style": "dim"}),
            ("País o región", {"style": "dim"}), ("Ejemplos", {"style": "dim"})],
           [[p, _n(d.get("activos")), _n(d.get("total_ips")),
             _recorta(_l(d.get("paises")) + _l(d.get("regiones"))[:2]), _recorta(_l(d.get("hosts"))[:3])]
            for p, d in _d(inv.get("por_proveedor")).items() if isinstance(d, dict)])
    ent = _d(inv.get("por_entorno"))
    if ent:
        _linea(_C("  Entornos: ", "dim"), ", ".join(f"{_entorno(k)} {v}" for k, v in sorted(ent.items(),
                key=lambda kv: -_n(kv[1]))))

    def puertos(a: Dict) -> _C:
        ps = _dd(a.get("puertos_abiertos"))
        if ps:      # los puertos nuevos se marcan: son el cambio que hay que revisar
            return _C(" ".join(f"{p.get('puerto')}{'🆕' if p.get('es_nuevo') else ''}"
                               for p in ps[:8]) + (f" (+{len(ps) - 8})" if len(ps) > 8 else ""))
        if not a.get("resuelve"):
            return _C("no resuelve", "dim")
        return _C("ninguno" if a.get("puertos_comprobados", con_puertos) else "sin barrer", "dim")

    def destino(a: Dict) -> str:
        if not a.get("resuelve") and _l(a.get("cnames")):
            return f"alias de {_s(a['cnames'][0])[:32]}"
        return _recorta((_l(a.get("ips")) or _l(a.get("ipv6")))[:2])
    _tabla(f"📋 Inventario de activos ({len(activos)})",
           [("Activo", {"no_wrap": True}), ("Entorno", {"justify": "center"}), ("Proveedor", {"style": "cyan"}),
            ("IP", {"style": "dim", "no_wrap": True}),
            ("Puertos abiertos", {}), ("Riesgo", {"justify": "center"})],
           [[_s(a.get("host")) + (" 🆕" if a.get("es_nuevo") else ""),
             _C(_entorno(_d(a.get("entorno_info")).get("entorno")), "bold yellow"
                if _d(a.get("entorno_info")).get("no_productivo") else "dim"),
             _s(a.get("proveedor")) + (" (CDN)" if a.get("tras_cdn") else ""), destino(a), puertos(a),
             _riesgo(_d(a.get("riesgo")).get("nivel"))]
            for a in activos], limit)
    if not con_puertos:
        _aviso("Puertos sin barrer en este escaneo: no se sabe qué hay abierto a Internet.")

    alertas = [a for a in activos if _d(a.get("riesgo")).get("nivel") in ("CRÍTICO", "ALTO")]
    _tabla("⚠️  Activos que requieren revisión", [("Activo", {"style": "bold white", "no_wrap": True}), ("Riesgo",
            {"justify": "center"}), ("Motivo", {})],
           [[a.get("host"), _riesgo(a["riesgo"]["nivel"]), _recorta(_l(a["riesgo"].get("motivos"))[:3], 3, "; ")]
            for a in alertas], 25, "bold red")
    if _l(inv.get("sin_evaluar")):
        _aviso(f"{len(inv['sin_evaluar'])} activo(s) SIN EVALUAR (no se han mirado sus puertos o el DNS no contestó): ",
               _recorta(inv["sin_evaluar"], 10))
    for rotulo, clave in (("Nombres que un tercero podría reclamar", "cnames_reclamables"),
                          ("Alias a un destino inexistente (riesgo de secuestro)", "cnames_colgantes")):
        vals = _dd(inv.get(clave))
        if vals:
            _aviso(_C(f"{rotulo}: ", "bold yellow"), _recorta([f"{x.get('host')} -> {x.get('cname')}" for x in vals],
                                                              10))
    fic = _dd(inv.get("ficheros_expuestos"))
    if fic:
        _aviso(_C("Ficheros que no deberían estar publicados: ", "bold red"),
               _recorta([x.get("url") for x in fic], 10))
    ext = [x for x in _dd(inv.get("puertos_externos_sin_confirmar")) if _n(x.get("puerto")) not in (80, 443)]
    if ext:
        _aviso("Puertos que ven otras fuentes y nuestro barrido no confirma: ",
               _recorta([f"{x.get('ip')}:{x.get('puerto')}" for x in ext], 10))
    if _l(inv.get("nombres_en_certificados")):
        _linea(_C("  🔐 Nombres vistos solo en los certificados (candidatos a inventariar): ", "cyan"),
               _recorta(inv["nombres_en_certificados"], 10))


def table_inventory_changes(cambios: Dict):
    """Diferencias del inventario respecto al escaneo anterior.

    Con la herramienta pasándose cada semana, esto es lo que de verdad se lee:
    no la foto completa, sino qué se movió en siete días.
    """
    cambios = _d(cambios)
    if not cambios:
        return
    if cambios.get("status") in ("error", "sin_datos"):
        _aviso(f"No se han podido calcular los cambios del inventario: {_s(cambios.get('message') or 'sin detalle')}")
        return
    if cambios.get("es_primer_escaneo"):
        _linea(_C("📋 Primer inventario registrado: queda como referencia para comparar la próxima vez.", "dim"))
        return

    def cambio(c: Dict) -> str:
        return f"{c.get('host')}: {_recorta(c.get('antes'), 8, ' ') if isinstance(c.get('antes'), list) else c.get('antes')} -> " \
               f"{_recorta(c.get('ahora'), 8, ' ') if isinstance(c.get('ahora'), list) else c.get('ahora')}"
    filas = []
    for titulo, clave, estilo, pinta in (
            ("🆕 Activos nuevos", "activos_nuevos", "bold green",
             lambda c: f"{c.get('host')} ({c.get('proveedor', '')}, {_entorno(c.get('entorno'))})"),
            ("🔌 Puertos abiertos nuevos", "puertos_nuevos", "bold red",
             lambda c: f"{c.get('host')}:{c.get('puerto')} {c.get('servicio', '')}"),
            ("🔒 Puertos ya cerrados", "puertos_cerrados", "green", lambda c: f"{c.get('host')}:{c.get('puerto')}"),
            ("➖ Activos desaparecidos", "activos_desaparecidos", "yellow", _s),
            ("🔀 Cambio de proveedor", "cambios_proveedor", "bold magenta", cambio),
        ("🔀 Cambio de IP", "cambios_ip", "magenta", cambio)):
        vals = _l(cambios.get(clave))
        if vals:
            filas.append([_C(f"{titulo} ({len(vals)})", estilo),
                          "\n".join(pinta(v) if isinstance(v, dict) else _s(v)
                                    for v in vals[:15]) + (f"\ny {len(vals) - 15} más" if len(vals) > 15 else "")])
    if filas:
        _tabla("🔁 Inventario: cambios desde el escaneo anterior", [("Cambio", {"no_wrap": True}), ("Detalle", {})],
               filas)
    else:
        _linea(_C("Inventario sin cambios en lo que se ha podido comparar con el escaneo anterior.", "green"))
    nombres = {"nuevos_sin_resolver": "nuevos que no resuelven", "reaparecidos": "reaparecidos",
               "cambios_ip_rutinarios": "cambios de IP rutinarios",
               "no_vistos": "no vistos esta vez", "dns_sin_respuesta": "sin respuesta del DNS",
               "sin_buscar_antes": "que ninguna pasada anterior había buscado"}
    info_ = [f"{len(_l(v))} {nombres.get(k, k)}" for k, v in _d(cambios.get("informativos")).items() if _l(v)]
    if info_:
        _linea(_C("  Sin tarea: " + ", ".join(info_), "dim"))


def table_dns_hygiene(h: Dict, limit: int = 12):
    """Lista de trabajo para Sistemas: qué DNS borrar, arreglar o revisar.

    En consola solo se enseña lo accionable; el detalle completo (OK,
    inactivos, cruce con la zona) está en el .txt y en el informe.
    """
    if _sin_datos("Higiene DNS", h):
        return
    r, ac, cmp_, zona = (_d(h.get(k)) for k in ("resumen", "acciones", "comparativa", "zona"))
    c = consulta_de(h)
    filas = []
    for titulo, clave, estilo in (("🗑️  BORRAR", "borrar", "bold red"), ("🔧 ARREGLAR", "arreglar", "bold yellow"),
                                  ("👀 REVISAR", "revisar", "yellow")):
        items = _dd(ac.get(clave))
        if not items:
            filas.append([_C(f"{titulo} (0)" if c["estado"] == estado.OK else f"{titulo}: nada en lo comprobado",
                             "dim"), "", "", ""])
        for i, x in enumerate(items[:limit]):
            filas.append([_C(f"{titulo} ({len(items)})", estilo) if i == 0 else "", x.get("host"),
                          _s(x.get("donde") or x.get("ip"))[:28], _s(x.get("motivo"))[:110]])
        if len(items) > limit:
            filas.append(["", f"y {len(items) - limit} más", "", ""])
    _tabla(f"🧹 Higiene DNS: {_s(h.get('dominio'))} (migrados: {_n(r.get('migrados'))}, correctos: {_n(r.get('ok'))}, inactivos: {_n(r.get('inactivos'))}, sin comprobar: {_n(r.get('sin_comprobar'))})",
           [("Acción", {"no_wrap": True, "min_width": 17}), ("Activo", {"no_wrap": True}),
            ("Dónde", {"style": "dim", "no_wrap": True, "max_width": 26}), ("Motivo", {})],
           filas, 200)
    if c["estado"] != estado.OK or c.get("motivo"):
        _aviso(f"Higiene DNS: {en_texto(c)}")
    if cmp_.get("disponible"):
        partes = [f"{len(_l(cmp_.get(k)))} {t}" for k, t in (("limpiados", "limpiados"), ("borrados", "borrados"),
                                                             ("nuevos", "nuevos"),
                                                             ("nuevos_sin_dns", "nuevos que no resuelven"),
                                                            ("ausentes_vivos", "no vistos, pero vivos"),
                                                             ("sin_comprobar", "sin comprobar (el DNS no contestó)"))
                  if _l(cmp_.get(k))]
        _linea(_C(f"  ↳ desde {_s(cmp_.get('fecha_anterior') or '?')}: ", "dim"), ", ".join(partes)
               or "sin cambios de nombres")
    if zona.get("disponible"):
        _linea(_C("  ↳ zona: ", "dim"),
               f"{_n(zona.get('en_zona'))} nombres, {len(_l(zona.get('zona_no_resuelve')))} no resuelven, "
               + (f"{len(_l(zona.get('zona_sin_comprobar')))} sin comprobar, " if _l(zona.get("zona_sin_comprobar")) else "")
               + f"{len(_l(zona.get('fuera_de_zona_vivos')))} vivos fuera de la zona")
    elif zona.get("ilegible"):
        _linea(_C(f"  ↳ la zona DNS no se pudo leer: {_s(zona['ilegible'])}", "yellow"))
    else:
        _linea(_C("  ↳ sin zona DNS (dns_zones/<dominio>.json)", "dim"))
    propias = _dd(ac.get("inventariar"))
    if propias:
        _linea(_C(f"  ↳ {len(propias)} IP propias sin declarar en infra_conocida.json: ", "yellow"),
               _recorta([e.get("ip") for e in propias], 6),
               _C(" (bloque para pegar al final del TXT)", "dim"))
    if h.get("ruta_txt"):
        _linea(_C("  ↳ TXT para Sistemas: ", "dim"), _C(h["ruta_txt"], "cyan"))


def table_dns(dns_records: Dict, fallidos: Optional[Dict] = None):
    """`fallidos` ({tipo: motivo}): registros que no se pudieron consultar."""
    fallidos = _d(fallidos)
    _tabla("🔍 Registros DNS", [("Tipo", {"style": "bold yellow"}), ("Valores", {})],
           [[k, _recorta(v, 5)] for k, v in _d(dns_records).items() if v]
           + [[k, _C(f"sin comprobar ({_s(v)})", "yellow")] for k, v in fallidos.items()])


def table_correo_dns(res: Dict):
    """Protección del correo del dominio (SPF, DKIM, DMARC): ¿se puede suplantar?"""
    res = _d(res)
    c = consulta_de(res)
    if not res or c["estado"] == estado.OMITIDO:
        return
    if c["estado"] != estado.OK:
        _aviso(f"Protección del correo: {en_texto(c)}")
    if res.get("veredicto"):
        _linea(_C("📧 Correo: ", "bold"), _C(res["veredicto"], {"no": "green", "si": "bold red",
                                                               "sí": "bold red"}.get(str(res.get("suplantable")),
                                                                       "yellow")))
    estilo = {"ok": "green", "debil": "yellow", "falta": "bold red", "error": "bold red"}
    _tabla("Controles del correo", [("Control", {"style": "cyan"}), ("Estado", {}), ("Detalle", {"style": "dim"})],
           [[str(k).upper().replace("_", "-"), _C({"debil": "débil"}.get(str(v.get("estado")), str(v.get("estado")
                   or "sin comprobar").replace("_", " ")),
                                                  estilo.get(str(v.get("estado")), "dim")),
             _s(v.get("detalle"))[:120]]
            for k, v in _d(res.get("controles")).items() if isinstance(v, dict)])


def table_changes(diff: Dict):
    """Muestra los cambios respecto al escaneo anterior (modo monitorización)."""
    diff = _d(diff)
    if diff.get("status") == "error":
        _aviso("No se ha podido comparar con el escaneo anterior; no se sabe si hay cambios: "
               + _s(diff.get("message") or "sin detalle"))
        return
    if diff.get("status") == "sin_referencia":
        _linea(_C("Sin un escaneo anterior de otro día con el que comparar.", "dim"))
        return
    if diff.get("status") != "ok":
        return
    am = _d(diff.get("amenazas"))
    a_medias = _l(am.get("no_ejecutadas")) + _l(am.get("parciales"))
    for c in _dd(am.get("cambios")):
        sev = _s(c.get("severidad")).upper()
        (_aviso if sev in ("CRITICA", "ALTA")
         else _linea)(f"Cambio {sev}: {_s(c.get('titulo'))} (frente al {_s(c.get('base'))})")
    filas = [[_C(f"{t} ({len(_l(diff.get(k)))})", e), _recorta(diff.get(k), 30)] for t, k, e in (
        ("🆕 Subdominios nuevos", "subdominios_nuevos", "bold green"),
        ("➖ Subdominios desaparecidos", "subdominios_eliminados", "yellow"),
        ("🔴 CVE nuevos", "cves_nuevos", "bold red"), ("🔌 Puertos nuevos", "puertos_nuevos", "bold magenta"))
             if _l(diff.get(k))]
    _tabla(f"🔁 Cambios desde el último escaneo ({_s(diff.get('previo_timestamp'))})",
           [("Cambio", {}), ("Elementos", {})], filas)
    if not diff.get("hay_cambios"):
        _linea(_C("📋 Sin cambios respecto al escaneo anterior" + (" en lo que se ha podido comparar." if a_medias
                                                                  else "."), "dim"))
    if a_medias:
        _linea(_C("  Sin comparar del todo: " + _recorta(a_medias, 20), "dim"))


def table_technologies(fp: Dict):
    if _sin_datos("Detección de tecnologías", fp):
        return
    c = Informe({}, {"fingerprinting": fp}, None, None, None).c_fp
    if c["estado"] != estado.OK:
        _aviso(f"Detección de tecnologías: {en_texto(c)}")
    copias = {str(g.get("representante")): len(_l(g.get("hosts"))) for g in _dd(fp.get("grupos"))}
    por_url: Dict[str, set] = {}
    for x in _dd(fp.get("results")):
        if not x.get("igual_que"):      # misma aplicación que otro nombre: se cuenta en su fila
            por_url.setdefault(_s(x.get("url")), set()).add(_s(x.get("technology")) + (f" {_s(x['version'])}"
                    if x.get("version") not in (None, "", "N/A") else ""))

    def fila(url: str) -> str:
        n = copias.get(url.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0], 0)
        return url + (f" (+{n} nombres con la misma aplicación)" if n else "")
    _tabla(f"🧬 Tecnologías detectadas ({cifra(fp.get('total_technologies') or len(_dd(fp.get('results'))), c)})",
           [("Dirección", {"style": "blue"}), ("Tecnologías", {})],
           [[fila(u), ", ".join(sorted(t))] for u, t in por_url.items()], 30)


def _sev_cell(severity: str) -> _C:
    severity = (_s(severity) or "UNKNOWN").upper()
    return _C(f"{SEV_ICON.get(severity, '⚪')} {severity}", SEV_STYLE.get(severity, "dim"))


def table_cves(vuln: Dict):
    if _sin_datos("Búsqueda de vulnerabilidades", vuln):
        return
    c = consulta_de(vuln)
    if c["estado"] != estado.OK:
        _aviso(f"Búsqueda de vulnerabilidades: {en_texto(c)}")
    ce = Informe({}, {"vulnerabilities": vuln}, None, None, None).c_exploit()
    planas = sorted(((t, x) for t in _dd(vuln.get("results")) for x in _dd(t.get("cves"))),
                    key=lambda p: orden_cve(p[1]))

    def incibe(x: Dict) -> _C:
        i = _d(x.get("incibe"))
        if not i.get("disponible"):
            return _C("-", "dim")
        return _C("⚠ alerta", "bold yellow") if i.get("en_alerta_temprana") else _C("ficha", "green")
    _tabla(f"🚨 Vulnerabilidades (CVE): {cifra(len(planas), c)}, con exploit público: {cifra(vuln.get('total_exploits'), ce)}",
           [("CVE", {"style": "bold"}), ("Gravedad", {"justify": "center"}), ("EPSS", {"justify": "right"}),
            ("Tecnología", {"style": "cyan"}),
            ("Exploit", {"justify": "center"}), ("INCIBE-CERT", {"justify": "center"})],
           [[_C(_s(x.get("id")) + (" EXPLOTACIÓN ACTIVA" if x.get("explotada_activamente") else ""), "bold red"
                if x.get("explotada_activamente") else "bold"),
             _sev_cell(x.get("severity")), "-" if x.get("epss") is None else f"{float(x['epss']):.1%}",
             f"{_s(t.get('technology'))} {_s(t.get('version'))}",
             _C("sí", "bold red") if x.get("exploit_available")
             else _C("no" if ce["estado"] == estado.OK else "sin comprobar", "dim"), incibe(x)] for t, x in planas],
           40, "bold red")
    if not planas and c["estado"] == estado.OK:
        _linea(_C("Sin CVE asociados a las tecnologías con versión detectada.", "green"))
    posibles = sum(len(_l(t.get("cves_posibles"))) for t in _dd(vuln.get("results")))
    if posibles:
        _linea(_C(f"  {posibles} CVE posibles más, sin contar: solo se conoce la rama de la versión (en el informe).",
                  "dim"))
    if _l(vuln.get("incibe_early_warning")):
        _linea(_C("INCIBE-CERT, alerta temprana: ", "bold yellow"),
               f"{len(vuln['incibe_early_warning'])} aviso(s) recientes mencionan tecnologías detectadas.")


_NIVEL_STYLE = {"CRITICAL": "bold white on red", "HIGH": "bold red", "MEDIUM": "yellow", "LOW": "green"}
_NIVEL_TXT = {"CRITICAL": "CRÍTICO", "HIGH": "ALTO", "MEDIUM": "MEDIO", "LOW": "BAJO"}


def table_exposure(dw: Dict):
    """Resumen de la monitorización de exposición y filtraciones (Fase 4)."""
    if _sin_datos("Exposición y filtraciones", dw):
        return
    inf = Informe({}, {"darkweb": dw}, None, None, None)
    res, br, ah, pa, rw, ds = (_d(dw.get(k)) for k in ("summary", "breaches", "ahmia", "pastes", "ransomware",
                                                       "dark_sources"))
    nivel = str(res.get("nivel_exposicion") or "")
    _linea(_C("🛡️  Exposición: nivel ", "bold"), _C(_NIVEL_TXT.get(nivel, "sin dato"), _NIVEL_STYLE.get(nivel,
            "dim")),
           _C(" (incompleto: faltan fuentes que podrían subirlo)", "yellow") if inf.nivel_incompleto else "")
    for x in _l(res.get("sin_comprobar")):
        _aviso("Sin comprobar del todo: ", ocultar_secretos(_s(x)))

    def capa(n: Any, c: Dict, que: str, cero: str) -> _C:
        return _C(frase(n, c, que, cero), "bold red" if _n(n) else "green" if c["estado"] == estado.OK else "yellow")
    comprometidos = [x for x in _dd(br.get("results")) if x.get("found")]
    lc = [x for x in _dd(br.get("leakcheck")) if not x.get("error")]
    dh, db = _dd(br.get("dehashed")), _d(br.get("domain_breaches"))
    c_br = inf.con("brechas", br)
    filas = [["Correos en filtraciones", capa(len(comprometidos), c_br, "correo(s) en filtraciones",
                                              f"ninguno de {_n(br.get('checked_emails'))} revisados")]]
    filas += [[t, _C(f"{n} {que}", "bold red")] for t, n, que in (("Filtraciones del dominio", _n(db.get("count")),
                                                                   "filtración(es)"),
                                                                  ("LeakCheck", len(lc), "credencial(es)"),
                                                                  ("Dehashed", len(dh), "registro(s)")) if n]
    if ah:
        filas.append(["Buscadores de la dark web", capa(ah.get("total"), inf.capa("ahmia"), "mención(es) en .onion",
                                                        "sin menciones")])
    if pa:
        c = inf.capa("pastes")
        filas.append(["Fuentes abiertas", ", ".join(f"{t}: {cifra(pa.get(k), c)}" for t, k in (
            ("urlscan", "urlscan_count"), ("GitHub", "github_total"), ("Pastebin", "pastebin_count"),
            ("IntelX", "intelx_count")) if k in pa) or en_texto(c)])
        if _n(pa.get("github_credenciales")):
            filas.append(["GitHub",
                          _C(f"{pa['github_credenciales']} mención(es) junto a algo con forma de credencial",
                             "bold red")])
    if rw:
        filas.append(["Ransomware y ciberataques", capa(rw.get("total_incidents"), inf.capa("ransomware"),
                                                        "referencia(s)", "sin presencia en los listados")])
    if ds:
        hr, c = _d(ds.get("infostealer")), inf.fuente_dw("hudson_rock", "infostealer")
        emp, usr, ud = _n(hr.get("employees")), _n(hr.get("users")), _d(hr.get("ultimo_dato"))
        txt = capa(emp + usr, c, f"equipos infectados ({emp} de empleados, {usr} de usuarios)",
                   "sin credenciales robadas")
        if not emp + usr and c["estado"] != estado.OK and ud:
            txt = _C(f"Hudson Rock sin respuesta hoy; último dato del {_s(ud.get('fecha'))}: {_n(ud.get('employees'))} empleados, {_n(ud.get('users'))} usuarios", "yellow")
        filas.append(["Infostealers", txt])
        for t, k, claves in (("Sitios de los grupos de ransomware", "leaksites_hits", ("leaksites",)),
                             ("RansomLook", "ransomlook_hits", ("ransomlook",)),
                             ("Foros", "forum_hits", ("foros", "forum_registry")),
                             ("Buscadores .onion", "tor_search_hits", ("tor_engines",)),
                             ("Telegram", "telegram_hits", ("telegram",)),
                             ("Pastes", "paste_hits", ("paste_sites",))):
            celda = capa(len(_l(ds.get(k))), inf.fuente_dw(*claves), "resultado(s)", "sin menciones")
            if k == "leaksites_hits" and _n(ds.get("leaksites_scanned")):
                celda = _C(f"{celda.texto}; {_n(ds['leaksites_scanned'])}" + (f" de {ds['leaksites_total']}"
                        if ds.get("leaksites_total") else "") + " sitios consultados", celda.estilo)
            filas.append([t, celda])
        revisar = _dd(dw.get("a_revisar")) or _dd(ds.get("a_revisar"))
        if revisar:
            filas.append(["Menciones a revisar",
                          f"{len(revisar)} posibles homónimos (solo coincide la marca): en el informe"])
    _tabla("Exposición y filtraciones", [("Capa", {"style": "cyan"}), ("Hallazgos", {})], filas, 60, "bold magenta")
    if ah.get("status") == "requires_tor_or_intelx" and ah.get("message"):
        _linea(_C(f"  {_s(ah['message'])[:180]}", "dim"))

    rojo = "bold red"
    _tabla("🦠 Infostealers (Hudson Rock)", [("Dirección afectada", {"style": "yellow"}), ("Tipo", {}), ("Equipos",
            {"justify": "right"})],
           [[u.get("url"), u.get("tipo"), u.get("ocurrencias")] for u in _dd(_d(ds.get("infostealer")).get("urls"))],
           15, rojo)
    _tabla("⚠️ Ransomware y ciberataques", [("Fuente", {"style": "yellow"}), ("Grupo", {"style": "red"}), ("Detalle",
            {}), ("Fecha", {"style": "dim"})],
           [["ransomware.live", v.get("grupo"), _s(v.get("victima"))[:60], v.get("publicado")]
            for v in _dd(rw.get("victims"))]
           + [["noticia", "", f"{_s(a.get('titulo'))[:60]} ({_s(a.get('dominio'))})", a.get("fecha")]
              for a in _dd(rw.get("cyberattacks"))]
           + [["ransomlook.io", x.get("grupo"), _s(x.get("victima"))[:60], x.get("fecha")]
              for x in _dd(rw.get("ransomlook"))], 15, rojo)
    _tabla("🔍 Menciones en repositorios públicos (GitHub)", [("Repositorio", {"style": "cyan"}), ("Fichero", {})],
           [[x.get("repo"), x.get("file")] for x in _dd(pa.get("github_sample"))], 8, "bold yellow")
    _tabla("📧 Correos en filtraciones", [("Correo", {"style": "yellow"}), ("Filtraciones", {})],
           [[x.get("email"), _recorta(x.get("breaches"), 6)] for x in comprometidos], 15, rojo)
    _tabla("🌐 Filtraciones a nivel de dominio (XposedOrNot)", [("Filtración", {"style": "yellow"})],
           [[_s(b)[:100]] for b in _l(db.get("breaches"))], 20, rojo)
    _tabla(f"🔑 Credenciales filtradas, LeakCheck ({len(lc)})",
           [("Correo o usuario", {"style": "yellow"}), ("Fuentes", {})],
           [[x.get("email") or x.get("username"), _recorta(x.get("source"), 3)] for x in lc], 20, rojo)
    err = _d(br.get("leakcheck_error"))
    if not lc and err.get("error"):
        _linea(_C(f"  LeakCheck: sin comprobar ({ocultar_secretos(_s(err.get('message') or err['error']))})", "dim"))
    _tabla(f"💀 Credenciales, Dehashed ({len(dh)})", [("Correo", {"style": "yellow"}), ("Usuario", {}),
                                                     ("Base de datos", {"style": "dim"})],
           [[x.get("email"), x.get("username"), x.get("database")] for x in dh], 20, rojo)


def table_darkweb(dw: Dict):
    if _sin_datos("Dark web", dw):
        return
    inf = Informe({}, {"darkweb": dw}, None, None, None)
    _linea(_C("🌑 Dark web: ", "bold"), frase(dw.get("total_links_found"), inf.capa("ahmia"),
                                             "enlaces .onion encontrados", "ningún enlace .onion"))
    _tabla("Páginas .onion leídas", [("Dirección", {"style": "blue"}), ("Título", {}), ("Riesgo",
            {"justify": "center"})],
           [[_s(a.get("url"))[:50], _s(a.get("title"))[:40], _C("sin leer", "dim") if a.get("error") else
             _C(_NIVEL_TXT.get(a.get("threat_level"), "sin dato"), _NIVEL_STYLE.get(a.get("threat_level"), "dim"))]
            for a in _dd(dw.get("analyzed_threats"))], 40, "bold magenta")


def table_socradar(sr: Dict):
    """Resumen de la inteligencia de SOCRadar (ASM, dark web, vulns, créditos)."""
    if _sin_datos("SOCRadar", sr):
        return
    ov, asm, inc = _d(sr.get("overview")), _d(sr.get("asm")), _d(sr.get("incidents"))
    _linea(_C("🛰️  SOCRadar: ", "bold"),
           f"plan {_s(ov.get('plan')) or 'sin dato'} (caduca {_s(ov.get('expire_date')) or 'sin dato'}), "
                                          f"créditos gastados: {_n(sr.get('credits_spent'))}")

    def modulo(t: str, r: Dict, n: Any, que: str, cero: str) -> List[str]:
        return [t, frase(n, consulta_de(r), que, cero)]
    filas = [modulo("Superficie externa (ASM)", asm, asm.get("total"), "activos", "ningún activo")]
    if _l(asm.get("domains")):
        filas.append(["Dominios de la superficie", _recorta(asm["domains"], 6)])
    for t, k, que, cero in (("Vulnerabilidades", "vulnerabilities", "vulnerabilidad(es)", "ninguna"),
                            ("Dark web de la empresa", "dark_web", "hallazgo(s)", "sin hallazgos"),
                            ("Web abierta", "surface_web", "mención(es)", "ninguna"),
                            ("Directivos", "vip_protection", "hallazgo(s)", "sin hallazgos")):
        filas.append(modulo(t, _d(sr.get(k)), _d(sr.get(k)).get("total"), que, cero))
    filas.append(modulo("Incidentes abiertos" if "abiertos" in inc else "Incidentes (abiertos y cerrados)", inc,
                        inc.get("abiertos", inc.get("total")), "incidente(s)", "ninguno"))
    ident = _d(sr.get("identity_intelligence"))
    if ident:
        filas.append(modulo("Identidades filtradas (créditos)", ident,
                            sum(_n(_d(x.get("resumen")).get("registros")) for x in _dd(ident.get("results"))),
                            "registro(s)", "ninguno"))
    _tabla("SOCRadar: inteligencia externa (cuenta de la empresa)",
           [("Módulo", {"style": "cyan"}), ("Resultado", {})], filas, 40, "bold magenta")
    if _d(ov.get("credits")):
        _linea(_C("  Saldo de créditos: " + ", ".join(f"{k} {v}" for k, v in ov["credits"].items()), "dim"))


def table_bevigil(bv: Dict):
    """Lo que las apps móviles publicadas cuentan del dominio (BeVigil)."""
    if _sin_datos("BeVigil", bv):
        return
    c = consulta_de(bv)
    if c["estado"] == estado.OK and bv.get("sin_creditos"):
        c = estado.consulta(estado.PARCIAL, "sin créditos este mes")
    apps = _dd(bv.get("apps"))

    def app(a: Dict) -> str:
        partes = [f"{len(_l(a.get(k)))} {t}" for t, k in (("nombres", "hosts"), ("API", "rest_api"), ("S3", "s3"),
                                                          ("IP", "ips"), ("Firebase", "firebase")) if _l(a.get(k))]
        return f"{_s(a.get('package_id'))} {_s(a.get('app_version'))}: " + (", ".join(partes)
                or "sin detalle de lo que lleva dentro")
    filas = [[f"App {_s(a.get('app_name') or a.get('package_id'))}", app(a)] for a in apps]
    if not apps:
        filas.append(["Apps", frase(0, c, "", "ninguna app publicada habla del dominio")])
    filas += [[t, _recorta(bv.get(k), n)] for t, k, n in (("Nombres propios", "hosts_propios", 8),
                                                          ("Nombres de terceros", "hosts_terceros", 8),
                                                          ("Buckets S3", "s3_buckets", 4),
                                                          ("IP en la app", "ips", 6), ("Correos", "emails", 5))
              if _l(bv.get(k))]
    _tabla(f"📱 BeVigil: apps móviles que hablan de {_s(bv.get('domain'))} (créditos gastados: {_n(bv.get('creditos_gastados'))}, desde caché: {_n(bv.get('desde_cache'))})",
           [("Dato", {"style": "cyan", "no_wrap": True}), ("Hallazgos", {})], filas, 40, "bold magenta")
    if bv.get("mensaje"):
        _aviso(f"BeVigil: {ocultar_secretos(_s(bv['mensaje']))}")
    if _l(bv.get("recortes")):
        _linea(_C("  Recortado: " + _recorta(bv["recortes"], 10, "; "), "dim"))


def table_netlas(nl: Dict):
    """Servicios que Netlas asocia al dominio por nombre o por certificado."""
    if _sin_datos("Netlas", nl):
        return
    srv, pc, c = _dd(nl.get("servicios")), _d(nl.get("por_consulta")), consulta_de(nl)
    if nl.get("parado") and c["estado"] == estado.OK:
        c = estado.consulta(estado.PARCIAL, _s(nl["parado"]))
    _tabla(f"🔭 Netlas: servicios de {_s(nl.get('domain'))} vistos desde Internet (por nombre: {cifra(pc.get('por_nombre'), c)}, "
           f"por certificado: {cifra(pc.get('por_certificado'), c)}, peticiones: {_n(nl.get('peticiones'))})",
           [("IP y puerto", {"style": "cyan", "no_wrap": True}), ("Nombre", {"no_wrap": True}),
            ("Título y certificado", {}), ("Tecnologías", {"style": "dim"})],
           [[f"{_s(s.get('ip'))}:{_s(s.get('port'))}", s.get("host") or _C("por IP", "dim"),
             _s(s.get("titulo")) + (f" (cert. {_s(s['cert_cn'])})" if s.get("cert_cn") else ""),
             _recorta(s.get("tags"), 4)] for s in srv], 14, "bold magenta")
    if not srv:
        _linea("🔭 Netlas: ", frase(0, c, "", "ningún servicio asociado al dominio"))
    elif c["estado"] != estado.OK:
        _aviso(f"Netlas: {en_texto(c)}")
    ch = _d(nl.get("consulta_hosts"))
    if ch.get("estado") in (estado.NO_COMPROBADO, estado.PARCIAL):
        _linea(_C(f"  Fichas de las IP: {en_texto(ch)}", "dim"))
    sin_nombre = _dd(nl.get("servicios_sin_nombre"))
    if sin_nombre:
        _linea(_C(f"  ↳ {len(sin_nombre)} servicio(s) con nuestro certificado sin nombre propio (máquinas fuera del DNS): ", "yellow"),
               _recorta(sorted({_s(x.get("ip")) for x in sin_nombre}), 8))


def table_shodan_domain(sh: Dict):
    """Resumen de la inteligencia Shodan a nivel de dominio (Search API premium)."""
    if _d(sh).get("status") == "locked":
        _aviso("Shodan (dominio): ", _s(sh.get("message") or "la búsqueda no está disponible con esta clave."))
        return
    if _sin_datos("Shodan (dominio)", sh):
        return
    plan, res, c = _d(sh.get("plan")), _d(sh.get("resumen")), consulta_de(sh)
    _linea(_C("🛰️  Shodan (dominio): ", "bold"),
           f"plan {_s(plan.get('plan')) or '?'}, créditos {_s(plan.get('query_credits')) or '?'} "
                                                  f"(consumidos ahora: {_n(_d(sh.get('credits')).get('consumidos'))})")
    if c["estado"] != estado.OK:
        _aviso(f"Shodan (dominio): {en_texto(c)}")
    filas = [["IP inspeccionadas", cifra(res.get("ips_inspeccionadas"), c)],
             ["IP descubiertas en la búsqueda", cifra(res.get("ips_descubiertas_por_search"), c)],
             ["Puertos abiertos", _recorta(res.get("puertos"), 25) if _l(res.get("puertos"))
              else frase(0, c, "", "ninguno")]]
    if _l(res.get("productos")):
        filas.append(["Productos y versiones", _recorta(res["productos"], 12)])
    # Shodan deduce casi todos los CVE de la versión: en rojo solo los que ha comprobado.
    verif = _l(res.get("vulnerabilidades_verificadas"))
    sin = _l(res.get("vulnerabilidades_sin_verificar", res.get("vulnerabilidades")))
    if verif:
        filas.append([_C("CVE verificados", "bold red"), _C(_recorta(verif, 15), "bold red")])
    if sin:
        filas.append([_C(f"CVE asociados por Shodan sin verificar ({len(sin)})", "yellow"), _recorta(sin, 15)])
    if _l(res.get("hostnames")):
        filas.append(["Nombres", _recorta(res["hostnames"], 10)])
    _tabla(f"Shodan: activos expuestos de {_s(sh.get('domain'))}", [("Métrica", {"style": "cyan"}), ("Valor", {})],
           filas, 40, "bold magenta")


# ============================================================
# Resumen final por dominio
# ============================================================
def summary(domain: str, discovery: Dict, threat: Dict, elapsed: float):
    """Las mismas cifras que las tarjetas del informe: un cero solo sale si se comprobó."""
    discovery, threat = _d(discovery), _d(threat)
    inf = Informe(discovery, threat, None, None, None)
    rows = [("IP resuelta", _s(threat.get("ip_address") or "sin dato"))]
    act = _d(_d(discovery.get("activos")).get("resumen"))
    if act:
        rows.append(("Nombres que responden", f"{_n(act.get('activos'))} de {_n(act.get('total_hosts'))}"))
    for t, v, _a, _nota in inf.tarjetas():
        rows.append((t, v))
    inv, hig = inf.inv, inf.hig
    if inf.inv_ok:
        rows.append(("Riesgo de los activos",
                     f"{len(_l(inv.get('criticos')))} críticos, {len(_l(inv.get('altos')))} altos"
                     + (f", {len(_l(inv.get('sin_evaluar')))} sin evaluar" if _l(inv.get("sin_evaluar"))
                        else "") + ("" if inf.con_puertos else " (sin barrer puertos)")))
        provs = [p for p in _d(inv.get("por_proveedor")) if p not in ("no resuelve", "desconocido")]
        if provs:
            rows.append(("Proveedores", ", ".join(provs[:4])))
        n = len(_l(inv.get("huerfanos_balanceador")))
        if n:
            rows.append(("DNS sin servicio en el balanceador (incluye nombres en uso que no son web)", str(n)))
    if inf.hig_ok:
        r, c = _d(hig.get("resumen")), consulta_de(hig)
        rows.append(("Higiene DNS",
                     f"borrar {_n(r.get('borrar'))}, arreglar {_n(r.get('arreglar'))}, revisar {_n(r.get('revisar'))}"
                     + ("" if c["estado"] == estado.OK else f" ({estado.TEXTO[c['estado']]})")))
    if inf.correo:
        c = consulta_de(inf.correo)
        if c["estado"] != estado.OMITIDO:
            rows.append(("Protección del correo", _s(inf.correo.get("veredicto")) or en_texto(c)))
    rows.append(("Tiempo", f"{elapsed:.1f} s"))
    if _RICH:
        t = Table(box=box.ROUNDED, show_header=False, border_style="green", padding=(0, 1))
        t.add_column("Indicador", style="bold")
        t.add_column("Valor", style="bold cyan", justify="right")
        for k, v in rows:
            t.add_row(Text(k), Text(_s(v)))
        console.print(Panel(t, title=Text(f"📊 RESUMEN: {_s(domain)}", style="bold green"), border_style="green"))
    else:
        _plain(f"\n----- RESUMEN {_s(domain)} -----")
        for k, v in rows:
            _plain(f"  {k}: {_s(v)}")


_API_STATUS_STYLE = {
    "ok": ("green", "✓ OK"),
    "no_api_key": ("dim", "○ sin clave"),
    "invalid_key": ("bold red", "✗ inválida o caducada"),
    "quota_exceeded": ("bold yellow", "⏳ cuota agotada"),
    "parcial": ("yellow", "◐ respuesta incompleta"),
    "plan": ("dim", "○ el plan no lo permite"),
    "timeout": ("yellow", "✗ sin respuesta a tiempo"),
    "error": ("red", "✗ error"),
    "skipped": ("dim", "○ no se pidió"),
}


def diagnostics(diag: Dict):
    """Renderiza el estado de las APIs y herramientas, con avisos accionables."""
    diag = _d(diag)

    def accion(a: Dict) -> str:
        return ocultar_secretos(_s(a.get("action"))) or "-"
    filas = []
    for a in _dd(diag.get("apis")):
        estilo, rotulo = _API_STATUS_STYLE.get(a.get("status"), ("dim", _s(a.get("label") or a.get("status"))))
        filas.append([a.get("name"), _C(rotulo, estilo), accion(a)])
    _tabla(f"🛰️ Estado de las API ({_n(diag.get('apis_ok'))} de {_n(diag.get('apis_total'))} correctas)",
           [("API", {}), ("Estado", {}), ("Acción recomendada", {"style": "dim"})], filas)
    _tabla("🧰 Herramientas externas", [("Herramienta", {}), ("Estado", {}), ("Aporta", {"style": "dim"}),
                                       ("Cómo solucionarlo", {"style": "dim"})],
           [[t.get("tool"), _C("● disponible", "green") if t.get("ok") else _C("○ no disponible", "yellow"),
             t.get("impact"), "" if t.get("ok") else t.get("fix")]
            for t in _dd(diag.get("tools"))])
    arreglar = _dd(diag.get("keys_to_fix"))
    if arreglar and _RICH:
        console.print(Panel(Text("\n".join(f"• {_s(a.get('name'))}: {accion(a)}" for a in arreglar)),
                            title="[bold red]🔑 ACCIÓN REQUERIDA: claves a renovar[/]",
                            subtitle="[dim]actualiza tu archivo .env y vuelve a ejecutar[/]", border_style="red",
                            box=box.HEAVY))
    elif arreglar:
        _plain("\n!!! CLAVES A RENOVAR:")
        for a in arreglar:
            _plain(f"  - {_s(a.get('name'))}: {accion(a)}")


def progress_status(message: str):
    """Devuelve un context manager de estado (spinner) o uno nulo si no hay rich."""
    if _RICH:
        return console.status(f"[cyan]{message}[/]", spinner="dots")

    class _Null:
        def __enter__(self):
            _plain(f"... {message}")
            return self

        def __exit__(self, *a):
            return False

    return _Null()
