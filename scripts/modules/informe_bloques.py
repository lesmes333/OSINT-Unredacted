#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Piezas con las que report.py monta el informe.

Cada sección se describe UNA vez con estas piezas y de ahí salen el HTML y el
Markdown. Así los dos dicen lo mismo y el texto ajeno (títulos de webs, nombres de
grupos, extractos de foros) se escapa siempre en el mismo sitio: quien escribe una
sección no puede olvidarse.

Texto dentro de una frase o de una celda:
    "texto"        se escapa            Cod("x")       en letra de código
    Neg("x")       negrita              Gris("x")      secundario
    Eti("x", "crit")  etiqueta de color Enl(url, "x")  enlace, solo http o https
    Jun(a, b)      uno detrás de otro   Lin(a, b)      uno por línea
Bloques:
    P, H, Puntos, Tabla, Nota, Aviso, Pleg (plegable), Crudo (HTML de otro módulo)
"""

import json
import os
import re
from html import escape
from typing import Any, Iterable, List, Sequence
from urllib.parse import urlsplit

_VIS_NETWORK_PATH = os.path.join(os.path.dirname(__file__), "..", "assets", "vis-network.min.js")


# ============================================================
# Escapado
# ============================================================
def texto_plano(v: Any) -> str:
    """Texto de cualquier valor: las APIs devuelven listas donde uno espera texto."""
    if v is None:
        return ""
    if isinstance(v, (list, tuple, set)):
        return ", ".join(texto_plano(x) for x in list(v)[:5])
    if isinstance(v, dict):
        return ", ".join(f"{k}={texto_plano(x)}" for k, x in list(v.items())[:5])
    return str(v)


def md(v: Any) -> str:
    """Texto ajeno en Markdown: en una línea, sin colar HTML, enlaces ni formato.
    Las barras verticales las escapa la tabla, que es donde estorban."""
    t = re.sub(r"\s+", " ", texto_plano(v)).strip()
    t = t.replace("&", "&amp;") if re.search(r"&[#\w]+;", t) else t
    t = re.sub(r"([\\`*\[\]]|(?<!\w)_|_(?!\w))", r"\\\1", t)
    return t.replace("<", "&lt;")


def url_segura(u: Any) -> str:
    """La dirección si se puede poner en un enlace (http o https con servidor); si no, ""."""
    u = str(u or "").strip()
    if re.search(r"[\s\x00-\x1f\\]", u):
        return ""
    try:
        p = urlsplit(u)
    except ValueError:
        return ""
    return u if p.scheme.lower() in ("http", "https") and p.netloc else ""


# ============================================================
# Texto
# ============================================================
class Texto:
    def __init__(self, v: Any):
        self.v = v

    def html(self) -> str:
        return escape(texto_plano(self.v))

    def md(self) -> str:
        return md(self.v)


class Cod(Texto):
    def html(self) -> str:
        return f"<code>{super().html()}</code>"

    def md(self) -> str:
        t = re.sub(r"\s+", " ", texto_plano(self.v)).strip().replace("`", "'")
        # Una barra vertical tras otra invertida partiría la tabla aun dentro del código.
        return md(t) if not t or "\\" in t else f"`{t}`"


class Neg(Texto):
    def html(self) -> str:
        return f"<b>{h(self.v)}</b>"

    def md(self) -> str:
        t = m(self.v)       # «**hola **» no se ve en negrita: el espacio va fuera
        n = t.strip()
        return f"{t[:len(t) - len(t.lstrip())]}**{n}**{t[len(t.rstrip()):]}" if n else ""


class Gris(Texto):
    def html(self) -> str:
        return f"<span class='muted'>{h(self.v)}</span>"

    def md(self) -> str:
        return m(self.v)


class Eti(Texto):
    """Etiqueta de color. `clase`: crit, high, med, low (verde) o unk (gris)."""

    def __init__(self, v: Any, clase: str = "unk"):
        super().__init__(v)
        self.clase = clase if clase in ("crit", "high", "med", "low", "unk") else "unk"

    def html(self) -> str:
        return f"<span class='badge {self.clase}'>{super().html()}</span>"

    def md(self) -> str:
        t = super().md()
        return f"**{t}**" if t and self.clase in ("crit", "high") else t


class Enl(Texto):
    def __init__(self, url: Any, v: Any = None):
        super().__init__(url if v is None else v)
        self.url = str(url or "")

    def html(self) -> str:
        u = url_segura(self.url)
        if not u:
            return super().html() if self.v != self.url else Cod(self.url).html()
        return f"<a href='{escape(u)}' target='_blank' rel='noopener noreferrer'>{super().html()}</a>"

    def md(self) -> str:
        u = url_segura(self.url)
        if not u:
            return super().md() if self.v != self.url else Cod(self.url).md()
        u = re.sub(r"[()<>\[\]`|\"']", lambda x: f"%{ord(x.group()):02X}", u)
        return f"[{super().md()}]({u})"


class Ir(Texto):
    """Enlace a otra sección del mismo informe. En Markdown no se pone: cada visor
    numera las anclas a su manera."""

    def __init__(self, ancla: str, v: Any):
        super().__init__(v)
        self.ancla = ancla

    def html(self) -> str:
        return f"<a href='#{escape(self.ancla)}'>{super().html()}</a>"

    def md(self) -> str:
        return ""


class Jun(Texto):
    sep_html = sep_md = ""

    def __init__(self, *partes: Any):
        super().__init__(partes)

    def html(self) -> str:
        return self.sep_html.join(x for x in map(h, self.v) if x)

    def md(self) -> str:
        return self.sep_md.join(x for x in map(m, self.v) if x)


class Lin(Jun):
    sep_html = sep_md = "<br>"


def h(x: Any) -> str:
    return x.html() if hasattr(x, "html") else Texto(x).html()


def m(x: Any) -> str:
    return x.md() if hasattr(x, "md") else (" " if x == " " else _con_bordes(x))


def _con_bordes(x: Any) -> str:
    """`md` recorta los espacios de los extremos, que en una frase por trozos importan."""
    t = texto_plano(x)
    return (" " if t[:1].isspace() else "") + md(t) + (" " if t[-1:].isspace() and t.strip() else "")


# ============================================================
# Bloques
# ============================================================
class P(Jun):
    def __init__(self, *partes: Any, clase: str = ""):
        partes = tuple(x for x in partes if x != "")
        if partes and isinstance(partes[0], str):       # las frases de estado empiezan en minúscula
            partes = (partes[0][:1].upper() + partes[0][1:], *partes[1:])
        super().__init__(*partes)
        self.clase = clase

    def html(self) -> str:
        return f"<p{f' class={self.clase!r}' if self.clase else ''}>{super().html()}</p>"

    def md(self) -> str:
        t = super().md().strip()
        # Un texto ajeno no puede abrir un título, una lista ni una cita.
        return re.sub(r"^(\d*)([#>+.-])", r"\1\\\2", t)


class H(Texto):
    def html(self) -> str:
        return f"<h3>{h(self.v)}</h3>"

    def md(self) -> str:
        return f"### {m(self.v).strip()}"


class Puntos:
    """Lista. Cada elemento es un texto o (clase, texto): crit, high, warn u ok."""

    def __init__(self, items: Iterable[Any], tope_md: int = 60):
        self.items, self.tope_md = list(items), tope_md

    def html(self) -> str:
        out = ""
        for it in self.items:
            clase, v = it if isinstance(it, tuple) else ("", it)
            out += f"<li class='{escape(str(clase))}'>{h(v)}</li>"
        return f"<ul class='puntos'>{out}</ul>" if out else ""

    def md(self) -> str:
        filas = [it[1] if isinstance(it, tuple) else it for it in self.items]
        out = ["- " + m(v).strip().replace("<br>", "<br>\n  ") for v in filas[:self.tope_md]]
        if len(filas) > self.tope_md:
            out.append(f"- y {len(filas) - self.tope_md} más (en el HTML y en el JSON)")
        return "\n".join(out)


class Tabla:
    """Los topes recortan lo que se enseña y lo dicen: el JSON lleva todo."""

    def __init__(self, cabeceras: Sequence[Any], filas: Iterable[Sequence[Any]], tope: int = 1000, tope_md: int = 60):
        self.cabeceras, self.filas = list(cabeceras), [list(f) for f in filas]
        self.tope, self.tope_md = tope, tope_md

    def _resto(self, tope: int) -> str:
        return f"Se muestran {tope} de {len(self.filas)}; el resto está en el JSON." if len(self.filas) > tope else ""

    def html(self) -> str:
        cab = "".join(f"<th>{h(c)}</th>" for c in self.cabeceras)
        cuerpo = "".join("<tr>" + "".join(f"<td>{h(c)}</td>" for c in f) + "</tr>" for f in self.filas[:self.tope])
        resto = self._resto(self.tope)
        return (f"<div class='tablewrap'><table>{f'<thead><tr>{cab}</tr></thead>' if any(self.cabeceras) else ''}"
                f"<tbody>{cuerpo}</tbody></table></div>" + (f"<p class='muted'>{resto}</p>" if resto else ""))

    def md(self) -> str:
        def fila(celdas: Sequence[Any]) -> str:
            return "| " + " | ".join((m(c).strip().replace("|", "\\|") or "-") for c in celdas) + " |"
        cab = "| " + " | ".join(m(c).strip() or " " for c in self.cabeceras) + " |"
        out = [cab, "|" + "---|" * len(self.cabeceras)] + [fila(f) for f in self.filas[:self.tope_md]]
        resto = self._resto(self.tope_md)
        return "\n".join(out) + (f"\n\n{resto}" if resto else "")


class Nota(Jun):
    """Explicación para quien no conoce la fuente."""

    def html(self) -> str:
        return f"<div class='help'>{super().html()}</div>"

    def md(self) -> str:
        return "> " + super().md().strip()


class Aviso(Jun):
    def html(self) -> str:
        return f"<div class='aviso'><b>Atención.</b> {super().html()}</div>"

    def md(self) -> str:
        return "> **Atención.** " + super().md().strip()


class Pleg:
    def __init__(self, titulo: Any, *bloques: Any):
        self.titulo, self.bloques = titulo, [b for b in bloques if b is not None]

    def html(self) -> str:
        return f"<details><summary>{h(self.titulo)}</summary>{''.join(b.html() for b in self.bloques)}</details>"

    def md(self) -> str:
        return "\n\n".join([f"#### {m(self.titulo).strip()}"] + [t for t in (b.md() for b in self.bloques) if t])


class Crudo:
    """Trozo ya montado (y escapado) por otro módulo."""

    def __init__(self, html: str = "", md: str = ""):
        self._html, self._md = html, md

    def html(self) -> str:
        return self._html

    def md(self) -> str:
        return self._md


class Seccion:
    """`cifra`: lo que se lee sin desplegarla. `abierta`: no se pliega (la portada)."""

    def __init__(self, ancla: str, titulo: str, bloques: Iterable[Any], cifra: Any = "", abierta: bool = False,
                 clase: str = ""):
        self.ancla, self.titulo, self.cifra = ancla, titulo, cifra
        self.bloques = [b for b in bloques if b is not None]
        self.abierta, self.clase = abierta, clase

    def html(self) -> str:
        cuerpo = "".join(b.html() for b in self.bloques)
        if self.abierta:
            return f"<section id='{self.ancla}' class='{self.clase}'><h2>{escape(self.titulo)}</h2>{cuerpo}</section>"
        cifra = f"<span class='cifra'>{h(self.cifra)}</span>" if h(self.cifra) else ""
        # Lo que viene de otro módulo trae su propio ancla: repetirla rompería el salto.
        ancla = "" if f"id='{self.ancla}'" in cuerpo else f" id='{self.ancla}'"
        return (f"<details class='sec'{ancla}><summary><h2>{escape(self.titulo)}</h2>{cifra}</summary>"
                f"<div class='cuerpo'>{cuerpo}</div></details>")

    def md(self) -> str:
        return "\n\n".join([f"## {self.titulo}"] + [t for t in (b.md().strip() for b in self.bloques) if t])


# ============================================================
# Grafo de entidades (vis-network)
# ============================================================
_GRAFO_JS = """
(function(){var hecho=false,c=document.getElementById('entgraph');
function montar(){if(hecho)return;hecho=true;
if(!window.vis){c.innerHTML='<p class="muted">No se pudo cargar la librería del grafo. La tabla de abajo tiene los mismos datos.</p>';return;}
c.innerHTML='';
var txt=getComputedStyle(document.documentElement).getPropertyValue('--txt').trim()||'#8b949e';
var nodes=new vis.DataSet(__NODOS__),edges=new vis.DataSet(__ARISTAS__);
var baseNodes=nodes.get(),baseEdges=edges.get(),EDGE_ON={color:'#8b949e55',highlight:'#58a6ff'};
var net=new vis.Network(c,{nodes:nodes,edges:edges},{nodes:{shape:'dot',size:12,font:{color:txt,size:12}},
edges:{color:EDGE_ON,font:{color:'#8b949e',size:10,strokeWidth:0},smooth:false},
physics:{stabilization:true,barnesHut:{gravitationalConstant:-8000,springLength:120}},
interaction:{hover:true,tooltipDelay:120,dragNodes:true,dragView:true,zoomView:false}});
net.once('stabilizationIterationsDone',function(){net.fit();});
// Zoom anclado al cursor: lo que está bajo el puntero no se mueve.
function zoomAt(p,f){var b=net.DOMtoCanvas(p),s=Math.min(Math.max(net.getScale()*f,0.15),5);net.moveTo({scale:s});
var a=net.DOMtoCanvas(p),v=net.getViewPosition();net.moveTo({scale:s,position:{x:v.x+(b.x-a.x),y:v.y+(b.y-a.y)}});}
// El pellizco del trackpad llega como rueda con Ctrl; la rueda sola sigue moviendo la página.
c.addEventListener('wheel',function(e){if(e.ctrlKey||e.metaKey){e.preventDefault();var r=c.getBoundingClientRect();
zoomAt({x:e.clientX-r.left,y:e.clientY-r.top},e.deltaY<0?1.12:0.892);}},{passive:false});
function restore(){nodes.update(baseNodes.map(function(n){return{id:n.id,color:n.color};}));
edges.update(baseEdges.map(function(ed){return{id:ed.id,color:EDGE_ON};}));}
net.on('selectNode',function(p){var sel=p.nodes[0],keep=net.getConnectedNodes(sel);keep.push(sel);var ke=net.getConnectedEdges(sel);
nodes.update(baseNodes.map(function(n){return{id:n.id,color:keep.indexOf(n.id)>=0?n.color:'rgba(139,148,158,0.12)'};}));
edges.update(baseEdges.map(function(ed){return{id:ed.id,color:ke.indexOf(ed.id)>=0?{color:'#58a6ff'}:{color:'rgba(139,148,158,0.10)'}};}));});
net.on('deselectNode',restore);
window.entgraphSearch=function(q){q=(q||'').trim().toLowerCase();if(!q){restore();return;}
var on={},hit=[];baseNodes.forEach(function(n){if((n.search||String(n.label).toLowerCase()).indexOf(q)>=0){on[n.id]=1;hit.push(n.id);}});
nodes.update(baseNodes.map(function(n){return{id:n.id,color:on[n.id]?n.color:'rgba(139,148,158,0.10)'};}));
edges.update(baseEdges.map(function(ed){return{id:ed.id,color:(on[ed.from]&&on[ed.to])?{color:'#58a6ff'}:{color:'rgba(139,148,158,0.08)'}};}));
if(hit.length){net.selectNodes(hit);net.fit({nodes:hit,animation:true});}};
window.entgraphZoom=function(f){var r=c.getBoundingClientRect();zoomAt({x:r.width/2,y:r.height/2},f);};
window.entgraphFit=function(){var q=document.getElementById('entgraph_q');if(q)q.value='';restore();net.unselectAll();net.fit({animation:true});};}
// Dentro de una sección plegada el hueco mide cero: se dibuja al abrirla.
var d=c.closest('details');if(d&&!d.open){d.addEventListener('toggle',function(){if(d.open)montar();});}else{montar();}
})();
"""


def _json_en_script(v: Any) -> str:
    """JSON que puede ir dentro de <script>: ningún valor puede cerrar la etiqueta."""
    return json.dumps(v, ensure_ascii=False).replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029",
            "\\u2029")


def _libreria_grafo() -> str:
    """vis-network dentro del propio informe. Sin el fichero no se descarga de
    Internet (el informe no debe llamar a nadie): queda la tabla."""
    try:
        with open(_VIS_NETWORK_PATH, "r", encoding="utf-8") as fh:
            return "<script>" + fh.read().replace("</script>", "<\\/script>") + "</script>"
    except OSError:
        return ""


def grafo(nodos: List[dict], aristas: List[dict]) -> Crudo:
    js = _GRAFO_JS.replace("__ARISTAS__", _json_en_script(aristas), 1).replace("__NODOS__", _json_en_script(nodos), 1)
    return Crudo(html=(
        "<input id='entgraph_q' class='gsearch' type='search' autocomplete='off' aria-label='Buscar en el grafo' "
        "placeholder='Buscar (subdominio, IP, correo, tecnología)' oninput='entgraphSearch(this.value)'>"
        "<div class='gtoolbar'><button type='button' onclick='entgraphZoom(1.3)'>+ Acercar</button>"
        "<button type='button' onclick='entgraphZoom(0.77)'>- Alejar</button>"
        "<button type='button' onclick='entgraphFit()'>Ajustar todo</button></div>"
        "<div id='entgraph'></div>" + _libreria_grafo() + f"<script>{js}</script>"))


# ============================================================
# Página
# ============================================================
_CSS = """
:root{--bg:#0d1117;--panel:#161b22;--panel2:#1c2330;--border:#2d3543;--txt:#e6edf3;--muted:#9aa4af;--accent:#58a6ff;
--crit:#ff7b72;--high:#e3914b;--med:#e3c14b;--low:#56d364;--unk:#b1bac4;--cod:#0b0f14;--codtxt:#79c0ff;color-scheme:dark}
@media (prefers-color-scheme:light){:root{--bg:#f6f8fa;--panel:#fff;--panel2:#f6f8fa;--border:#d0d7de;--txt:#1f2328;--muted:#59636e;
--accent:#0969da;--crit:#b3261e;--high:#9a4b00;--med:#7a5b00;--low:#1a7f37;--unk:#59636e;--cod:#eef1f4;--codtxt:#0550ae;color-scheme:light}}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--txt);font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;line-height:1.5}
.wrap{max-width:1150px;margin:0 auto;padding:24px}
header{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:18px 22px;margin-bottom:18px}
header h1{margin:0 0 4px;font-size:24px;overflow-wrap:anywhere}
header .meta{font-size:13.5px;color:var(--muted)}header .meta b{color:var(--txt)}
section,details.sec{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:16px 20px;margin-bottom:16px;scroll-margin-top:12px}
section h2,details.sec>summary h2{margin:0;font-size:19px}
section h2{margin-bottom:10px}
section h3,.cuerpo h3{font-size:15px;margin:20px 0 8px}
details.sec>summary{display:flex;flex-wrap:wrap;gap:4px 14px;align-items:baseline;cursor:pointer;list-style:none}
details.sec>summary::-webkit-details-marker{display:none}
details.sec>summary::before{content:"\\25B8";color:var(--muted)}details.sec[open]>summary::before{content:"\\25BE"}
details.sec>summary h2{flex:0 1 auto}.cifra{margin-left:auto;color:var(--muted);font-size:13.5px}
.cuerpo{margin-top:12px}.cuerpo>section{border:0;padding:0;margin:0;background:none}
details:not(.sec){margin:10px 0}details:not(.sec)>summary{cursor:pointer;color:var(--accent)}
#recomendaciones{border-top:4px solid var(--crit)}#cambios{border-top:4px solid var(--accent)}#sin-comprobar{border-top:4px solid var(--med)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(135px,1fr));gap:10px;margin-bottom:18px}
a.card{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:12px;text-align:center;color:inherit;text-decoration:none}
a.card:hover{border-color:var(--accent);text-decoration:none}
.card .num{font-size:24px;font-weight:700;overflow-wrap:anywhere}.card .num.txt{font-size:14px;line-height:2.2;color:var(--med)}
.card .lbl{color:var(--muted);font-size:12px}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--border);vertical-align:top;overflow-wrap:break-word}
td:has(code),td:has(a){min-width:176px}td a{overflow-wrap:anywhere}
th{color:var(--muted);font-weight:600;font-size:12px}
tbody tr:hover{background:var(--panel2)}
.tablewrap{overflow-x:auto;-webkit-overflow-scrolling:touch}
code{background:var(--cod);padding:1px 5px;border-radius:5px;font-size:12.5px;color:var(--codtxt);overflow-wrap:anywhere}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.muted{color:var(--muted)}
.badge{display:inline-block;padding:1px 8px;border-radius:20px;font-size:11.5px;font-weight:600;color:var(--unk);border:1px solid currentColor;overflow-wrap:normal}
.badge.crit{color:var(--crit)}.badge.high{color:var(--high)}.badge.med{color:var(--med)}.badge.low{color:var(--low)}
.puntos{list-style:none;margin:10px 0;padding:0;display:grid;gap:8px}
.puntos li{background:var(--panel2);border:1px solid var(--border);border-left:4px solid var(--muted);border-radius:8px;padding:9px 13px;font-size:14px;overflow-wrap:anywhere}
.puntos li.crit,.puntos li.critica{border-left-color:var(--crit)}.puntos li.high,.puntos li.alta{border-left-color:var(--high)}
.puntos li.warn,.puntos li.media{border-left-color:var(--med)}.puntos li.ok,.puntos li.mejora{border-left-color:var(--low)}
.help{background:var(--panel2);border-left:3px solid var(--accent);border-radius:8px;padding:9px 13px;margin:10px 0;font-size:13px;color:var(--muted)}
.aviso{background:var(--panel2);border:1px solid var(--med);border-radius:8px;padding:9px 13px;margin:10px 0;font-size:14px}
.gtoolbar{display:flex;gap:6px;margin:10px 0 4px;flex-wrap:wrap}
.gtoolbar button,.gsearch{background:var(--panel2);color:var(--txt);border:1px solid var(--border);border-radius:7px;padding:6px 11px;font:inherit;font-size:13px}
.gtoolbar button{cursor:pointer}.gsearch{width:100%;max-width:360px}
#entgraph{height:520px;border:1px solid var(--border);border-radius:8px;background:var(--panel2);margin:8px 0}
footer{text-align:center;color:var(--muted);font-size:12.5px;padding:16px 0}
@media (max-width:640px){.wrap{padding:12px}section,details.sec{padding:13px 13px}.cifra{margin-left:0;flex-basis:100%}
.tablewrap table{min-width:520px}.cards{grid-template-columns:repeat(2,1fr)}#entgraph{height:380px}}
@media print{body{background:#fff;color:#000}a.card,section,details.sec{break-inside:avoid-page}}
"""

# Un enlace a una sección plegada no se vería: se abre ella y lo que la contiene.
_JS = """
(function(){function abrir(){var id=decodeURIComponent(location.hash.slice(1)),e=id&&document.getElementById(id);if(!e)return;
for(var p=e;p;p=p.parentElement)if(p.tagName==='DETAILS')p.open=true;e.scrollIntoView();}
window.addEventListener('hashchange',abrir);
document.addEventListener('click',function(ev){var a=ev.target.closest&&ev.target.closest('a[href^="#"]');
if(a&&a.getAttribute('href')===location.hash)setTimeout(abrir,0);});
window.addEventListener('beforeprint',function(){document.querySelectorAll('details').forEach(function(d){d.open=true;});});
abrir();})();
"""


def pagina(titulo: str, meta: Any, portada: Iterable[Seccion], tarjetas: Iterable[tuple],
           detalle: Iterable[Seccion]) -> str:
    """Página completa. `tarjetas`: (rótulo, valor, ancla, aclaración)."""
    cards = "".join(
        f"<a class='card' href='#{escape(a)}' title='{escape(str(nota))}'><div class='num{'' if str(v)[:1].isdigit() else ' txt'}'>"
        f"{escape(str(v))}</div><div class='lbl'>{escape(t)}</div></a>" for t, v, a, nota in tarjetas)
    return ("<!DOCTYPE html>\n<html lang='es'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'><meta name='referrer' content='no-referrer'>"
            f"<title>{escape(titulo)}</title><style>{_CSS}</style></head><body><div class='wrap'>"
            f"<header><h1>{escape(titulo)}</h1><div class='meta'>{h(meta)}</div></header>"
            + "".join(s.html() for s in portada)
            + (f"<div class='cards'>{cards}</div>" if cards else "")
            + "".join(s.html() for s in detalle)
            + "<footer>OSINT-Unredacted. Inventario y exposición de activos.</footer></div>"
            f"<script>{_JS}</script></body></html>")
