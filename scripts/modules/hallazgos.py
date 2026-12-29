#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Seguimiento de los hallazgos entre escaneos.

Las recomendaciones se recalculan enteras en cada escaneo: sin memoria, la misma
lista llega cada semana como si fuera nueva y no se sabe qué se ha cerrado, cuánto
lleva abierto lo demás ni qué se decidió no arreglar. Aquí se guarda, por cada
recomendación (su «clave»), un estado:

    abierto         hay que hacer algo
    en curso        alguien está en ello: sigue en la lista, con su plazo
    aceptado        se ha decidido convivir con ello: exige MOTIVO y fecha de CADUCIDAD;
                    al vencer, o si empeora respecto a como estaba al aceptarlo, vuelve a abierto.
                    Que un día no se vea no gasta la aceptación
    falso positivo  se comprobó que no es un problema: exige MOTIVO. No caduca, y que el
                    escaneo deje de verlo no lo cierra: si vuelve igual, sigue descartado.
                    Si aparece algo distinto, vuelve a abierto
    resuelto        ya no está (lo dice el escaneo) o lo cerró una persona

Regla principal: el escaneo solo da algo por resuelto si HOY SE COMPROBÓ la fuente
que lo vio y ya no aparece. Si la fuente falló, agotó la cuota o no se lanzó, el
hallazgo sigue abierto con «sin comprobar desde <fecha>» y sigue en la lista. Si lo
vieron varias fuentes o está en varios dominios, se sigue cada parte por separado
(`partes`): solo se cierra cuando todas se han vuelto a mirar.

Todo vive en `outputs/hallazgos.json` (permisos 600), pensado para editarse a mano:
`estado`, `motivo`, `caduca`, `responsable`, `nota` y `tique` son de las personas y el
escaneo los respeta; el resto lo escribe la herramienta. `evolucion` guarda las cifras de
cada fecha (abiertas, nuevas, resueltas…). También por consola:

    python3 -m scripts.modules.hallazgos listar
    python3 -m scripts.modules.hallazgos evolucion
    python3 -m scripts.modules.hallazgos asignar  "puerto:203.0.113.5" --a "Ana"
    python3 -m scripts.modules.hallazgos en-curso "puerto:203.0.113.5" --a "Ana"
    python3 -m scripts.modules.hallazgos anotar   "puerto:203.0.113.5" --nota "cambio pedido para el jueves"
    python3 -m scripts.modules.hallazgos aceptar  "puerto:203.0.113.5" --motivo "..." --hasta 31-03-2027
    python3 -m scripts.modules.hallazgos falso-positivo "puerto:203.0.113.5" --motivo "..."
    python3 -m scripts.modules.hallazgos cerrar   "puerto:203.0.113.5" --motivo "..."
    python3 -m scripts.modules.hallazgos reabrir  "puerto:203.0.113.5"
"""

import argparse
import contextlib
import copy
import datetime as _dt
import json
import os
import re
import sys
from typing import Callable, Dict, List, Optional, Tuple

from .recomendaciones import _DE_PIEZA, componer, partes
from .utils import escribir_atomico, get_logger

log = get_logger()

FICHERO = "hallazgos.json"
ABIERTO, EN_CURSO, ACEPTADO, FALSO, RESUELTO = "abierto", "en curso", "aceptado", "falso positivo", "resuelto"
ESTADOS = (ABIERTO, EN_CURSO, ACEPTADO, FALSO, RESUELTO)
PENDIENTES = (ABIERTO, EN_CURSO)          # los que salen en la lista de tareas
APARTADOS = (ACEPTADO, FALSO)             # los que alguien decidió sacar de ella
_OTROS_NOMBRES = {"abierta": ABIERTO, "aceptada": ACEPTADO, "resuelta": RESUELTO, "cerrado": RESUELTO, "cerrada": RESUELTO,
                  "encurso": EN_CURSO, "en progreso": EN_CURSO, "en marcha": EN_CURSO, "falsopositivo": FALSO,
                  "falsos positivos": FALSO}
# Días que da cada plazo antes de llamarlo «vencido».
# Cosas que pasaron un día y no dejan de haber pasado: la alarma de una contraseña publicada sigue
# en su fuente aunque la persona ya la haya cambiado. Cerradas a mano, solo vuelven si sale otra.
YA_PASADOS = ("credencial_empleado",)
DIAS_PLAZO = {"HOY": 1, "ESTA SEMANA": 7, "ESTE MES": 31}
_AYUDA = ("Se puede editar a mano: estado (abierto, en curso, aceptado, falso positivo, resuelto), motivo (obligatorio con "
          "aceptado y con falso positivo), caduca (AAAA-MM-DD, obligatoria con "
          "aceptado), responsable, nota y tique. Lo demás lo escribe la herramienta.")
# De la recomendación al hallazgo: lo que hace falta para volver a enseñarlo el día
# que su fuente no responda.
_CAMPOS_REC = ("tipo", "titulo", *(k for k in _DE_PIEZA if k != "visto"), "partes")
# Tipo de cada campo, para no romperse con un fichero editado a mano.
_LISTAS = ("evidencia", "dominios", "origen", "elementos", "marcas", "hosts", "lugares", "entornos", "aparte", "partes")
_DICTS = ("niveles", "maquinas", "puertos", "lineas", "certificado", "fuentes_mal", "vivas", "aceptado_con")
_DE_DICTS = ("origen", "partes")          # listas cuyos elementos son diccionarios
_NIVEL = {0: "bajo", 1: "medio", 2: "alto", 3: "crítico"}


# ============================================================
# Lectura y escritura
# ============================================================
class EstadoIlegible(ValueError):
    """hallazgos.json existe pero no se entiende (una coma de más al editarlo)."""


def ruta(output_dir: str) -> str:
    return os.path.join(output_dir, FICHERO)


def vacio() -> Dict:
    return {"version": 1, "ayuda": _AYUDA, "escaneos": [], "ultimo": "", "evolucion": {}, "hallazgos": {}}


def cargar(output_dir: str) -> Dict:
    """Lee el estado. Sin fichero, uno vacío. Ilegible: lanza EstadoIlegible, para que
    nadie escriba encima de lo que una persona estaba editando."""
    try:
        with open(ruta(output_dir), encoding="utf-8") as fh:
            est = json.load(fh)
    except FileNotFoundError:
        return vacio()
    except (OSError, ValueError) as e:
        raise EstadoIlegible(f"{ruta(output_dir)} no se puede leer: {e}") from e
    if not isinstance(est, dict) or not isinstance(est.get("hallazgos"), dict):
        raise EstadoIlegible(f"{ruta(output_dir)} no tiene el formato esperado")
    return {**vacio(), **est, "ayuda": _AYUDA}


def guardar(output_dir: str, est: Dict) -> None:
    escribir_atomico(ruta(output_dir), json.dumps(est, ensure_ascii=False, indent=1) + "\n")


@contextlib.contextmanager
def bloqueo(output_dir: str):
    """Evita que dos procesos lean y escriban el estado a la vez."""
    os.makedirs(output_dir, exist_ok=True)
    try:
        import fcntl
    except ImportError:      # Windows: sin bloqueo, la escritura sigue siendo atómica
        yield
        return
    fd = os.open(os.path.join(output_dir, "." + FICHERO + ".lock"), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


# ============================================================
# Fechas
# ============================================================
def a_fecha(texto) -> Optional[_dt.date]:
    """Fecha de un texto AAAA-MM-DD (con o sin hora) o DD-MM-AAAA / DD/MM/AAAA."""
    t = str(texto or "").strip()
    m = re.match(r"^(\d{4})-(\d{1,2})-(\d{1,2})", t)
    partes = m.groups() if m else None
    if not partes:
        m = re.match(r"^(\d{1,2})[-/](\d{1,2})[-/](\d{4})", t)
        partes = m.groups()[::-1] if m else None
    try:
        return _dt.date(*(int(x) for x in partes)) if partes else None
    except ValueError:
        return None


def _dias(desde, hasta) -> int:
    a, b = a_fecha(desde), a_fecha(hasta)
    return max(0, (b - a).days) if a and b else 0


def _bonita(texto) -> str:
    f = a_fecha(texto)
    return f.strftime("%d-%m-%Y") if f else str(texto or "?")


# ============================================================
# Actualización con un escaneo
# ============================================================
def _entrada_valida(clave: str, h: Dict, avisos: List[str]) -> None:
    """Deja una entrada en condiciones de usarse: tipos correctos y sin huecos. Lo que no
    se entiende se quita (con aviso) y lo que falta se toma de la guía de su tipo."""
    from .recomendaciones import GUIAS, PLAZOS
    malos = [k for k in _LISTAS if k in h and not isinstance(h[k], list)]
    malos += [k for k in _DICTS if k in h and not isinstance(h[k], dict)]
    malos += [k for k in _DE_DICTS if isinstance(h.get(k), list) and not all(isinstance(x, dict) for x in h[k])]
    for p in h["partes"] if isinstance(h.get("partes"), list) and "partes" not in malos else []:
        if not all(isinstance(p.get(k), list) for k in ("evidencia", "dominios", "origen", "elementos")) \
                or not all(isinstance(o, dict) for o in p["origen"]) or p.get("plazo") not in PLAZOS:
            malos.append("partes")
            break
    if "veces_reabierto" in h and not isinstance(h["veces_reabierto"], int):
        malos.append("veces_reabierto")
    for k in malos:
        h.pop(k, None)
    if malos:
        avisos.append(f"{clave}: no se entiende lo escrito en {', '.join(dict.fromkeys(malos))}; no se tiene en cuenta.")
    for k in ("evidencia", "elementos", "dominios"):
        h[k] = [str(x) for x in h.get(k) or []]
    h["origen"] = h.get("origen") or []
    guia = GUIAS.get(str(h.get("tipo") or ""))
    if guia:
        if h.get("plazo") not in PLAZOS:
            if h.get("plazo"):
                avisos.append(f"{clave}: el plazo «{h['plazo']}» no existe (valen: {', '.join(PLAZOS)}); se usa {guia['plazo']}.")
            h["plazo"] = guia["plazo"]
        for k in ("titulo", "equipo", "apoyo"):
            h[k] = str(h.get(k) or guia.get(k) or "")
        h["resumen"] = str(h.get("resumen") or h["titulo"])


def _normalizar(h: Dict, avisos: List[str]) -> None:
    """Deja en su sitio lo que una persona haya escrito a mano."""
    e = " ".join(re.sub(r"[_-]+", " ", str(h.get("estado") or ABIERTO)).lower().split())
    e = _OTROS_NOMBRES.get(e, e)
    if e not in ESTADOS:
        avisos.append(f"{h['clave']}: el estado «{h.get('estado')}» no existe; se trata como abierto "
                      f"(valen: {', '.join(ESTADOS)}).")
        h["nota"] = " · ".join(x for x in (str(h.get("nota") or ""), f"estado escrito: {h.get('estado')}") if x)
        e = ABIERTO
    h["estado"] = e
    if e != RESUELTO:
        h.pop("estado_antes", None)
    if e not in APARTADOS and h.get("estado_antes") != ACEPTADO:
        h.pop("aceptado_con", None)       # si se vuelve a aceptar, cuenta lo que haya entonces
    elif e == ACEPTADO and str(h.get("caduca") or "").strip() and not a_fecha(h["caduca"]):
        avisos.append(f"{h['clave']}: no se entiende la fecha «{h['caduca']}»; usa DD-MM-AAAA. "
                      f"Mientras tanto, el hallazgo vuelve a la lista.")


def sanear(est: Dict) -> List[str]:
    """Revisa entrada por entrada un estado leído del disco y devuelve los avisos. Un
    despiste al editar una no puede dejar sin recomendaciones a las demás: la que no se
    puede leer se guarda en «apartados», y vuelve sola a la lista cuando se corrija."""
    avisos: List[str] = []
    est["escaneos"] = [e for e in est["escaneos"] if isinstance(e, str)] if isinstance(est.get("escaneos"), list) else []
    est["evolucion"] = {f: c for f, c in est["evolucion"].items() if isinstance(c, dict)} \
        if isinstance(est.get("evolucion"), dict) else {}
    fuera = est.get("apartados") if isinstance(est.get("apartados"), dict) else {}
    todos = est["hallazgos"] = {**{k: v for k, v in fuera.items() if isinstance(v, dict)}, **est["hallazgos"]}
    fuera = {k: v for k, v in {**fuera, **todos}.items() if not isinstance(v, dict)}
    for clave in fuera:
        todos.pop(clave, None)
        avisos.append(f"{clave}: esa entrada de {FICHERO} no se puede leer. Está en «apartados»; corrígela ahí.")
    est.pop("apartados", None)
    if fuera:
        est["apartados"] = fuera
    for clave, h in todos.items():
        h["clave"] = clave
        _entrada_valida(clave, h, avisos)
        _normalizar(h, avisos)
    _juntar_antiguas(todos)
    return avisos


# Fichas que antes eran varias y ahora son una: (clave antigua, clave de hoy).
_AHORA_JUNTAS = ((re.compile(r"^correo_dns(?:_mejoras)?:([^:]+)(?::.*)?$"), r"correo_dns:\1"),
                 (re.compile(r"^ip_sin_declarar:.+$"), "ip_sin_declarar"))


def _juntar_antiguas(todos: Dict[str, Dict]) -> None:
    """Pasa las entradas de antes a su ficha de hoy, con su antigüedad y lo que escribió una
    persona. Sin esto saldrían como resueltas sin estarlo y la nueva empezaría de cero."""
    for vieja in list(todos):
        nueva = next((patron.sub(por, vieja) for patron, por in _AHORA_JUNTAS if patron.match(vieja)), vieja)
        if nueva == vieja:
            continue
        h = todos.pop(vieja)
        if h.get("tipo") == "correo_dns":        # sus elementos son ahora los controles
            h["elementos"] = sorted({str(c) for o in h["origen"] for c in o.get("controles") or []})
            for k in ("niveles", "marcas", "aceptado_con"):
                h.pop(k, None)
        ya = todos.get(nueva)
        if ya is None:
            todos[nueva] = {**h, "clave": nueva}
            continue
        # Manda la que siga abierta; entre iguales, la más urgente.
        a, b = sorted((ya, h), key=lambda x: (ESTADOS.index(x["estado"]), list(DIAS_PLAZO).index(x["plazo"])
                                              if x.get("plazo") in DIAS_PLAZO else 9))
        viva = {k: copy.deepcopy(v) for k, v in a.items() if k not in ("aceptado_con", "partes")}
        for k in ("alta", "primera_vez"):
            viva[k] = min(x for x in (str(a.get(k) or ""), str(b.get(k) or ""), "9") if x)
        for k in ("responsable", "tique"):
            viva[k] = a.get(k) or b.get(k) or ""
        notas = [a.get("nota"), b.get("nota"), f"parte estaba como {b['estado']}: {b['motivo']}"
                 if b["estado"] in APARTADOS and b["estado"] != a["estado"] and b.get("motivo") else ""]
        viva["nota"] = " · ".join(dict.fromkeys(str(n) for n in notas if n))
        if b["estado"] == a["estado"] or {a["estado"], b["estado"]} <= set(PENDIENTES):
            piezas = [*partes({**a, "partes": a.get("partes") or []}).values(), *partes({**b, "partes": b.get("partes") or []}).values()]
            viva.update({k: v for k, v in _sumar(nueva, a, piezas).items() if k in _CAMPOS_REC})
        todos[nueva] = {**viva, "clave": nueva}


def _sumar(clave: str, h: Dict, piezas: List[Dict]) -> Dict:
    """Una entrada con las piezas de varias, sin repetir las del mismo origen."""
    from .recomendaciones import _identidad, _unir
    por: Dict[Tuple, Dict] = {}
    for p in piezas:
        por[_identidad(p)] = _unir(por.get(_identidad(p)), p)
    return componer({"clave": clave, "tipo": h.get("tipo", ""), "titulo": h.get("titulo", "")}, list(por.values()))


def _abrir(h: Dict, momento: str, porque: str) -> None:
    h.update({"estado": ABIERTO, "reabierto_el": momento, "reabierto_por": porque,
              "veces_reabierto": int(h.get("veces_reabierto") or 0) + 1})
    for k in ("resuelto_el", "resuelto_por", "aceptado_con", "cerrado_con", "estado_antes", "limite"):
        h.pop(k, None)


def _reaparece(h: Dict, r: Dict, momento: str) -> None:
    """Vuelve a verse algo resuelto. Lo que cerró el escaneo recupera su sitio si seguía aceptado o si
    lo cerró una pasada de hoy mismo; en los demás casos, y si lo cerró una persona, se reabre."""
    cuando = h.get("resuelto_el") or h.get("ultima_vez")
    antes = h.get("estado_antes")
    if antes == ACEPTADO or antes in PENDIENTES and str(cuando)[:10] == momento[:10]:
        h["estado"] = antes
        porque = _aceptacion(h, r, momento[:10]) if antes == ACEPTADO else ""
        if porque:
            _abrir(h, momento, porque)
        for k in ("resuelto_el", "resuelto_por", "estado_antes"):
            h.pop(k, None)
        return
    _abrir(h, momento, f"se dio por resuelto el {_bonita(cuando)} y vuelve a aparecer")


def _otro_aviso(h: Dict, r: Dict) -> bool:
    """¿Es un aviso de una sola vez (nombres nuevos, pistas) que hoy trae cosas distintas?"""
    puntual = bool(r.get("origen")) and all(o.get("fuente") == "puntual" for o in r["origen"])
    return puntual and h["estado"] not in APARTADOS and not set(r.get("elementos") or []) <= set(h.get("elementos") or [])


def _aceptacion(h: Dict, r: Optional[Dict], fecha: str) -> str:
    """Por qué lo que alguien apartó de la lista (aceptado o falso positivo) vuelve a ella,
    o "" si sigue fuera."""
    if not str(h.get("motivo") or "").strip():
        return f"estaba como {h['estado']} sin motivo"
    if h["estado"] == FALSO:
        return _empeora(h.setdefault("aceptado_con", _foto(h)), _foto(r), "se marcó como falso positivo") if r is not None else ""
    caduca = a_fecha(h.get("caduca"))
    if not caduca:
        return f"no se entiende la fecha de caducidad «{h['caduca']}»: usa DD-MM-AAAA" if str(h.get("caduca") or "").strip() \
            else "estaba aceptado sin fecha de caducidad"
    if caduca < a_fecha(fecha):
        return f"la aceptación caducó el {_bonita(h['caduca'])}"
    if r is None:
        return ""
    antes, ahora = h.setdefault("aceptado_con", _foto(h)), _foto(r)
    if h.get("tipo") == r.get("tipo") == "cert_caducado":     # ya estaba caducado al aceptarlo
        ahora["plazo"] = antes.get("plazo") or ahora["plazo"]
    return _empeora(antes, ahora)


def _foto(h: Dict) -> Dict:
    """Lo que hace grave a un hallazgo, tal como está: es lo que se acepta."""
    return {"plazo": h.get("plazo", ""), "elementos": list(h.get("elementos") or []),
            "niveles": dict(h.get("niveles") or {}), "marcas": list(h.get("marcas") or [])}


def _empeora(antes: Dict, ahora: Dict, cuando: str = "se aceptó") -> str:
    """En qué es peor `ahora` que lo que se aceptó, o "" si es igual o mejor."""
    conocidos, niveles = antes.get("elementos") or [], antes.get("niveles") or {}
    peor = []
    nuevos = [e for e in ahora["elementos"] if e not in conocidos]
    if nuevos:
        peor.append(f"ha aparecido algo que no estaba cuando {cuando}: " + ", ".join(nuevos[:5])
                    + (f" y {len(nuevos) - 5} más" if len(nuevos) > 5 else ""))
    plazos = list(DIAS_PLAZO)
    if ahora["plazo"] in plazos and (antes.get("plazo") not in plazos
                                     or plazos.index(ahora["plazo"]) < plazos.index(antes["plazo"])):
        peor.append(f"el plazo pasa de {antes.get('plazo') or '?'} a {ahora['plazo']}")
    # Un elemento nuevo ya se ha dicho arriba: aquí, los que estaban y se agravan.
    peor += [f"{k} pasa de gravedad {_NIVEL.get(niveles[k], '?')} a {_NIVEL.get(n, '?')}"
             for k, n in ahora["niveles"].items() if isinstance(niveles.get(k), int) and n > niveles[k]]
    marcas = [m for m in ahora["marcas"] if m not in (antes.get("marcas") or [])]
    peor += marcas[:5] + ([f"y {len(marcas) - 5} cambio(s) más"] if len(marcas) > 5 else [])
    return f"ha empeorado desde que {cuando}: " + "; ".join(peor) if peor else ""


# ============================================================
# Partes de un hallazgo: cada fuente y dominio que lo vio
# ============================================================
def _lista_de(origen: Dict) -> str:
    """La lista del origen (nombres, puertos, capas…) cuyos elementos se comprueban uno a uno."""
    return next((k for k, v in origen.items() if isinstance(v, list) and v), "")


def _recortar(parte: Dict, campo: str, quedan: List, solo_suyo: bool) -> Dict:
    """La parte reducida a los elementos `quedan` de su lista. Con `solo_suyo`, de la
    evidencia se deja solo la que nombra a uno de ellos: el resto lo dice ya la de hoy."""
    o = parte["origen"][0]
    fuera = {str(x) for x in o[campo] if x not in quedan}
    dentro = {str(x) for x in quedan}
    p = copy.deepcopy(parte)
    p["origen"] = [{**o, campo: list(quedan)}]
    for k in ("hosts", "elementos"):
        if k in p:
            p[k] = [x for x in p[k] if str(x) not in fuera]
    for k in ("certificado", "puertos"):
        if k in p:
            p[k] = {x: v for x, v in p[k].items() if x not in fuera}
    if "maquinas" in p and campo == "hosts":
        p["maquinas"] = {ip: hs for ip, hs in ((ip, [x for x in hs if x not in fuera]) for ip, hs in p["maquinas"].items()) if hs}
    p["marcas"] = [m for m in p.get("marcas") or [] if m not in {f"afecta a {x}" for x in fuera}]

    def _de(linea: str) -> str:
        return (linea.split() or [""])[0].rstrip(":")
    p["evidencia"] = [e for e in p.get("evidencia") or [] if (_de(e) in dentro if solo_suyo else _de(e) not in fuera)]
    return p


def _pendientes(h: Dict, de_hoy: Dict, comprobar: Callable, momento: str) -> Tuple[List[Tuple[Dict, bool, str]], str]:
    """Qué partes de un hallazgo no se pueden dar por resueltas hoy: ([(parte, ¿se ha
    mirado y sigue?, motivo)], por qué se cierra lo demás). `de_hoy`: las que sí han salido."""
    quedan, cerrado = [], ""
    for ident, parte in partes(h).items():
        parte.setdefault("visto", str(h.get("ultima_vez") or ""))
        origen = (parte.get("origen") or [{}])[0]
        campo, hoy = _lista_de(origen), de_hoy.get(ident)
        if hoy is not None:
            ya = (hoy["origen"][0].get(campo) or []) if campo else None
            if ya is None or set(map(str, origen[campo])) <= set(map(str, ya)):
                continue
        else:
            ya = []
        # Uno a uno: que falte por mirar un nombre no deja abiertos los que sí se arreglaron.
        items = [[x] for x in origen[campo] if str(x) not in set(map(str, ya))] if campo else [None]
        malos, motivos, siguen = [], [], []
        for item in items:
            ok, motivo = comprobar({**h, "origen": [{**origen, campo: item}] if item else parte.get("origen") or []})
            if ok:
                cerrado = cerrado or motivo
                continue
            malos += item or []
            motivos.append(motivo)
            siguen.append(ok is None)
        if not motivos:
            continue
        sigue = all(siguen)
        if campo:
            parte = _recortar(parte, campo, malos, solo_suyo=hoy is not None)
        if sigue:
            parte = {**parte, "visto": momento}
        elif not _es_de(parte.get("visto"), momento):
            parte = _sin_cuenta_atras(parte)
        quedan.append((parte, sigue, "; ".join(list(dict.fromkeys(motivos))[:2])))
    return quedan, cerrado


def _es_de(visto, momento: str) -> bool:
    return str(visto or "")[:10] == momento[:10]


_CUENTAS_ATRAS = ((re.compile(r"caduca en -?\d+ día\(s\) \((\d{4}-\d{2}-\d{2})\)"), r"caducaba el \1; no se sabe si se ha renovado"),
                  (re.compile(r"(Caduca el \d{4}-\d{2}-\d{2}): quedan -?\d+ día\(s\)"), r"\1"))


def _sin_cuenta_atras(parte: Dict) -> Dict:
    """«Caduca en 2 días» solo vale el día que se vio: después se dice la fecha."""
    def cambia(t: str) -> str:
        for patron, por in _CUENTAS_ATRAS:
            t = patron.sub(por, t)
        return t
    return {**parte, **{k: cambia(parte[k]) for k in ("resumen", "plantilla") if isinstance(parte.get(k), str)},
            "evidencia": [cambia(e) for e in parte.get("evidencia") or []]}


def _otra_pasada(motivo: str, visto, que: str = "") -> str:
    """Lo que se vio hoy y una pasada posterior del mismo día no ha vuelto a mirar."""
    hora = str(visto)[11:16]
    return (f"En la última pasada de hoy no se ha vuelto a comprobar{f': {que}' if que else ''} ({motivo}). "
            f"Se vio hoy{f' a las {hora}' if hora else ''}.")


def _nota_pendiente(parte: Dict, sigue: bool, motivo: str, momento: str) -> str:
    """Línea que avisa de una parte que hoy no se ha visto pero no está cerrada."""
    o = (parte.get("origen") or [{}])[0]
    campo = _lista_de(o)
    que = ", ".join(map(str, o[campo][:6])) + (f" y {len(o[campo]) - 6} más" if len(o[campo]) > 6 else "") if campo \
        else (o.get("dominio") or o.get("fuente") or "una de las fuentes")
    if sigue:
        return f"SIGUE SIN RESOLVER: {que} ({motivo})."
    motivo = motivo or "la fuente no respondió"
    if _es_de(parte.get("visto"), momento):
        return _otra_pasada(motivo, parte["visto"], que)
    return f"HOY NO SE HA COMPROBADO: {que} ({motivo}). Se vio el {_bonita(parte.get('visto'))}."


def _recien(h: Dict, referencia: str) -> bool:
    """¿Ha entrado en la lista después del último escaneo de otro día?"""
    return bool(referencia) and str(h.get("alta", ""))[:10] > referencia and not h.get("reabierto_el")


def _poner_limite(h: Dict, plazo_antes: str, fecha: str) -> None:
    """Fija la fecha límite. El plazo corre desde que se encargó, no desde que el puerto se abrió, y uno
    que se acorta hoy corre desde hoy: si no, la tarea nacería vencida con una fecha ya pasada."""
    desde, hoy = a_fecha(h.get("reabierto_el") or h.get("alta")), a_fecha(fecha)
    tope, tope_antes = DIAS_PLAZO.get(h.get("plazo", "")), DIAS_PLAZO.get(plazo_antes or "")
    limite = a_fecha(h.pop("limite", ""))
    if tope is None or not desde or not hoy:
        return
    de_hoy, de_siempre = hoy + _dt.timedelta(days=tope), desde + _dt.timedelta(days=tope)
    if desde == hoy or tope_antes is None:
        limite = de_hoy if plazo_antes else de_siempre      # sin plazo anotado no consta que se haya acortado
    else:
        # Los estados de antes no guardaban la fecha: es la del plazo que tenían.
        limite = limite or desde + _dt.timedelta(days=tope_antes)
        if tope < tope_antes:
            limite = min(limite, de_hoy)
        elif tope > tope_antes and limite >= hoy:       # lo que ya iba tarde lo sigue estando
            limite = max(limite, de_siempre)
    h["limite"] = limite.isoformat()


def _etiqueta(h: Dict, fecha: str, referencia: str) -> Dict:
    """Lo que la ficha enseña del seguimiento."""
    inicio = h.get("reabierto_el") or h.get("primera_vez")
    dias = _dias(inicio, fecha)
    limite = h.get("limite", "")
    vencida = bool(limite) and limite < fecha
    sin, en_parte = h.get("sin_comprobar_desde", ""), h.get("en_parte_sin_comprobar_desde", "")
    recien = _recien(h, referencia)
    sin_constar = str(h.get("no_consta_nueva") or "") if recien else ""
    nueva = recien and not sin_constar
    if sin:
        texto = f"sin comprobar desde {_bonita(sin)}"
    elif h.get("reabierto_el") and str(h["reabierto_el"])[:10] > referencia:
        texto = "REABIERTA"
    elif sin_constar:
        texto = "primera vez que se ve; no consta que sea nueva"
    elif nueva:
        texto = "NUEVA" + (f" (visto desde el {_bonita(inicio)})" if dias else "")
    else:
        texto = f"abierta desde hace {dias} día(s)" if dias else "abierta hoy"
    texto = f"EN CURSO · {texto}" if h["estado"] == EN_CURSO else texto
    texto += f" · en parte sin comprobar desde {_bonita(en_parte)}" if en_parte else ""
    return {"texto": texto + (" · VENCIDA" if vencida else ""), "limite": limite, "nueva": nueva, "no_consta_nueva": sin_constar, "vencida": vencida, "dias": dias,
            "primera_vez": h.get("primera_vez", ""), "ultima_vez": h.get("ultima_vez", ""),
            "estado": h["estado"], "sin_comprobar_desde": sin, "en_parte_sin_comprobar_desde": en_parte, "motivo_sin_comprobar": h.get("motivo_sin_comprobar", ""),
            "responsable": str(h.get("responsable") or ""), "nota": str(h.get("nota") or ""),
            "tique": str(h.get("tique") or ""), "reabierto_por": h.get("reabierto_por", ""),
            "reabierta": bool(h.get("reabierto_el")) and str(h["reabierto_el"])[:10] > referencia}


def _arrastrar(h: Dict, de_hoy: bool) -> Dict:
    """Recomendación de un hallazgo que hoy no ha salido pero no se puede cerrar, con lo
    último que se supo de él. `de_hoy`: lo vio otra pasada de hoy y esta no lo ha mirado."""
    r = {k: copy.deepcopy(h[k]) for k in _CAMPOS_REC if k in h}
    r["clave"], r["arrastrada"] = h["clave"], True
    motivo = h.get("motivo_sin_comprobar") or "la fuente no respondió"
    sin = h.get("sin_comprobar_desde")
    nota = _otra_pasada(motivo, h.get("ultima_vez")) if de_hoy else \
        (f"HOY NO SE HA COMPROBADO ({motivo}). " if sin else f"SIGUE SIN RESOLVER ({motivo}). ") \
        + f"Lo que sigue es del {_bonita(h.get('ultima_vez'))}."
    r["evidencia"] = [nota] + list(r.get("evidencia") or [])
    r["resumen"] = f"{r.get('resumen', '')} " + (f"[sin comprobar desde {_bonita(sin)}]" if sin else
                                                 "[visto hoy, pero no en la última pasada]" if de_hoy else f"[{motivo}]")
    return r


def _anotar_partes(h: Dict, quedan: List[Tuple[Dict, bool, str]], hoy: bool, momento: str) -> None:
    """Deja en el hallazgo desde cuándo falta por comprobar: entero, o en parte si hoy se
    ha visto lo demás. Lo que ya vio otra pasada de hoy no cuenta como sin comprobar."""
    for k in ("sin_comprobar_desde", "motivo_sin_comprobar", "en_parte_sin_comprobar_desde"):
        h.pop(k, None)
    sin = [str(p.get("visto") or "")[:10] for p, sigue, _ in quedan if not sigue and not _es_de(p.get("visto"), momento)]
    if hoy or len(sin) < len(quedan):
        if sin:
            h["en_parte_sin_comprobar_desde"] = min(sin)
    elif sin:
        h["sin_comprobar_desde"] = min(sin)
    if quedan and not hoy:
        h["motivo_sin_comprobar"] = "; ".join(dict.fromkeys(m for _, _, m in quedan if m))


def para_tarea(h: Dict) -> Tuple[str, str, str]:
    """(estado, responsable, comentario) de una entrada, para una lista de trabajo. Lo aceptado
    que ha vencido y lo resuelto que vuelve a verse son «abierto»: el próximo escaneo lo reabre."""
    estado, notas = h["estado"], [h.get("nota")]
    if estado == RESUELTO or estado in APARTADOS and _aceptacion(copy.deepcopy(h), None, _dt.date.today().isoformat()):
        estado = ABIERTO
    if estado in APARTADOS:
        notas.append(h.get("motivo"))
    if h.get("tique"):
        notas.append(f"tique {h['tique']}")
    return (f"{estado} hasta el {_bonita(h['caduca'])}" if estado == ACEPTADO else estado, str(h.get("responsable") or ""),
            " · ".join(str(x) for x in notas if x))


def _ya_seguido(r: Dict, todos: Dict[str, Dict], comprobar: Callable, momento: str) -> bool:
    """¿Es un puerto que se vio otro día, hoy no se ha mirado y ya está apuntado? Entonces no
    hay nada que añadir: sigue su curso como cualquier hallazgo sin comprobar. Puede estar
    con otra IP, la que el nombre tenía entonces; pero si hoy aquella IP sí se ha mirado y
    está cerrada, ese hallazgo se cierra y el puerto tiene que seguir en alguna parte."""
    puertos, hosts = set(r.get("elementos") or []), set(r.get("hosts") or [])

    def _sigue(h: Dict) -> bool:
        if h["clave"] == r["clave"] or h["estado"] == FALSO:
            return True
        quedan, _ = _pendientes(h, {}, comprobar, momento)
        return puertos <= {str(e) for parte, _, _ in quedan for e in parte.get("elementos") or []}
    return any(h["estado"] != RESUELTO and h.get("tipo") == r["tipo"] and puertos <= set(h.get("elementos") or [])
               and (h["clave"] == r["clave"] or hosts & set(h.get("hosts") or [])) and _sigue(h)
               for h in list(todos.values()) if "clave" in h)


def _copiar(h: Dict, r: Dict) -> None:
    """Guarda en el hallazgo lo que dice la recomendación (sin restos de la anterior)."""
    for k in _CAMPOS_REC:
        h.pop(k, None)
    h.update({k: copy.deepcopy(r[k]) for k in _CAMPOS_REC if r.get(k) is not None})


def actualizar(est: Dict, recs: List[Dict], comprobar: Callable[[Dict], Tuple[Optional[bool], str]],
               momento: str, novedad: Callable[[Dict], str] = None) -> Tuple[Dict, List[Dict], Dict]:
    """Aplica un escaneo al estado. NO escribe en disco ni toca lo que recibe.

    `recs`: recomendaciones de hoy (ya fusionadas). `comprobar(hallazgo)` dice si hoy
    se miró la fuente de un hallazgo que no ha salido (True), si falta por mirar (False) o
    si se ha mirado y sigue (None), y por qué. `momento`: fecha y hora del informe
    (AAAA-MM-DD HH:MM:SS). `novedad(rec)`: "" si consta que lo que entra hoy en la lista ha
    aparecido desde el escaneo anterior, o por qué no se puede afirmar.

    Devuelve (estado nuevo, recomendaciones activas con su `seguimiento`, resumen).
    """
    est = copy.deepcopy(est)
    avisos = sanear(est)
    todos: Dict[str, Dict] = est["hallazgos"]
    fecha = momento[:10]
    referencia = max((e for e in est.get("escaneos") or [] if e < fecha), default="")
    activas: List[Dict] = []
    hoy = set()

    for r in recs:
        clave = r["clave"]
        if r.get("historica") and _ya_seguido(r, todos, comprobar, momento):
            continue
        hoy.add(clave)
        h = todos.get(clave)
        # De cuándo son los datos: el día junta escaneos de horas (y dominios) distintos.
        visto = min(str(r.get("visto") or momento), momento)
        quedan: List[Tuple[Dict, bool, str]] = []
        if h is not None and _otro_aviso(h, r):
            # «Nombres nuevos» de esta semana no son los de la anterior: empieza de cero,
            # y solo se conserva lo que puso una persona.
            h = None
            todos[clave] = {k: todos[clave][k] for k in ("responsable", "tique") if todos[clave].get(k)}
        if h is None:
            desde = str(r.get("conocido_desde") or "")
            h = todos[clave] = {"clave": clave, "estado": ABIERTO, "motivo": "", "caduca": "", "responsable": "",
                                "nota": "", "tique": "", "alta": momento,
                                "primera_vez": min(desde, momento) if desde else momento, **todos.get(clave, {})}
        elif h["estado"] == RESUELTO and h.get("cerrado_con") and h.get("tipo") in YA_PASADOS:
            porque = _empeora(h["cerrado_con"], _foto(r), "se cerró")
            if not porque:
                h["ultima_comprobacion"] = visto
                continue
            _abrir(h, momento, porque)
        elif h["estado"] == RESUELTO:
            # Si se cerró a mano DESPUÉS de este escaneo, los datos son anteriores al
            # arreglo y no lo desmienten.
            if visto > str(h.get("resuelto_el") or h.get("ultima_vez") or ""):
                _reaparece(h, r, momento)
        else:
            # Lo que se vio otro día en un nombre, dominio o fuente que hoy no se ha mirado
            # sigue contando: sin esto se olvidaría, y después se cerraría en falso.
            de_hoy = partes(r)
            quedan, _ = _pendientes(h, de_hoy, comprobar, momento)
            if quedan:
                r = {**r, **componer({k: r.get(k) for k in ("clave", "tipo", "titulo")},
                                     list(de_hoy.values()) + [p for p, _, _ in quedan])}
            if h["estado"] in APARTADOS:
                porque = _aceptacion(h, r, fecha)
                if porque:
                    _abrir(h, momento, porque)
        plazo_antes = h.get("plazo", "")
        _copiar(h, r)
        _poner_limite(h, plazo_antes, fecha)
        if str(h.get("alta") or "")[:10] == fecha:        # también al repetir el mismo día
            h.pop("no_consta_nueva", None)
            motivo = r.get("no_nueva") or (novedad(r) if novedad and referencia else "")
            if motivo:
                h["no_consta_nueva"] = motivo
        h["ultima_vez"] = h["ultima_comprobacion"] = visto
        _anotar_partes(h, quedan, hoy=True, momento=momento)
        if r.get("historica") and h["estado"] != RESUELTO:
            h["sin_comprobar_desde"], h["motivo_sin_comprobar"] = visto[:10], "hoy no se han mirado sus puertos"
        if h["estado"] in PENDIENTES:
            seg = _etiqueta(h, fecha, referencia)
            activas.append({**r, "evidencia": [_nota_pendiente(*q, momento) for q in quedan] + list(r["evidencia"])
                            + ([f"No se marca como nueva: {seg['no_consta_nueva']}."] if seg["no_consta_nueva"] else []),
                            "seguimiento": seg})

    for clave, h in todos.items():
        if clave in hoy or h["estado"] == RESUELTO:
            continue
        if h["estado"] == FALSO and not _aceptacion(h, None, fecha):
            continue          # descartado a conciencia: que hoy no salga no cambia nada
        quedan, motivo = _pendientes(h, {}, comprobar, momento)
        _anotar_partes(h, quedan, hoy=False, momento=momento)
        if not quedan:
            h.update({"estado_antes": h["estado"], "estado": RESUELTO, "resuelto_el": momento, "ultima_comprobacion": momento,
                      "resuelto_por": motivo or "el escaneo lo comprobó y ya no aparece"})
            continue
        plazo_antes = h.get("plazo", "")
        _copiar(h, componer({k: h.get(k, "") for k in ("clave", "tipo", "titulo")}, [p for p, _, _ in quedan]))
        if h["estado"] in APARTADOS:
            porque = _aceptacion(h, None, fecha)
            if porque:
                _abrir(h, momento, porque)
        _poner_limite(h, plazo_antes, fecha)
        if h["estado"] in PENDIENTES:
            de_hoy = any(not sigue and _es_de(p.get("visto"), momento) for p, sigue, _ in quedan)
            activas.append({**_arrastrar(h, de_hoy and not h.get("sin_comprobar_desde")), "seguimiento": _etiqueta(h, fecha, referencia)})

    est["escaneos"] = sorted(set(est.get("escaneos") or []) | {fecha})[-104:]
    est["ultimo"] = max(str(est.get("ultimo") or ""), momento)
    res = resumen(est, fecha, referencia, avisos)
    # Las cifras de hoy: repetir el escaneo las sustituye. De antes de existir esto no hay
    # nada apuntado, y no se inventa.
    est["evolucion"][fecha] = {k: len(res[k]) if isinstance(res[k], list) else res[k] for k in _CIFRAS}
    est["evolucion"] = dict(sorted(est["evolucion"].items())[-104:])
    res["evolucion"] = [{**c, "fecha": f} for f, c in est["evolucion"].items()]
    return est, activas, res


_CIFRAS = ("abiertas", "nuevas", "primera_vista", "resueltas", "en_curso", "sin_comprobar", "aceptadas", "falsos_positivos")


def resumen(est: Dict, fecha: str, referencia: str, avisos: List[str] = None) -> Dict:
    """Cifras y listas para el informe: qué se ha cerrado, qué está aceptado."""
    hs = list(est["hallazgos"].values())
    abiertos = [h for h in hs if h["estado"] in PENDIENTES]
    corto = ("clave", "titulo", "resumen", "motivo", "caduca", "responsable", "resuelto_el", "resuelto_por", "primera_vez")
    resueltos = [{k: h.get(k, "") for k in corto} for h in hs
                 if h["estado"] == RESUELTO and str(h.get("resuelto_el") or "")[:10] > (referencia or "")
                 and not str(h.get("resuelto_por", "")).startswith("aviso puntual")
                 # A quien ya se avisó no se le vuelve a nombrar, ni siquiera entre lo cerrado.
                 and not (h.get("cerrado_con") and h.get("tipo") in YA_PASADOS)]
    dias = [_dias(h.get("reabierto_el") or h.get("primera_vez"), fecha) for h in abiertos]
    return {"referencia": referencia, "abiertas": len(abiertos),
            "nuevas": sum(1 for h in abiertos if _recien(h, referencia) and not h.get("no_consta_nueva")),
            "primera_vista": sum(1 for h in abiertos if _recien(h, referencia) and h.get("no_consta_nueva")),
            "en_curso": sum(1 for h in abiertos if h["estado"] == EN_CURSO),
            "sin_comprobar": sum(1 for h in abiertos if h.get("sin_comprobar_desde")),
            "dias_medios": round(sum(dias) / len(dias)) if dias else 0,
            "resueltas": sorted(resueltos, key=lambda h: h["clave"]),
            "aceptadas": sorted(({**{k: h.get(k, "") for k in corto}, "caduca": str(a_fecha(h.get("caduca")) or "")}
                                 for h in hs if h["estado"] == ACEPTADO), key=lambda h: h["caduca"]),
            "falsos_positivos": sorted(({k: h.get(k, "") for k in corto} for h in hs if h["estado"] == FALSO),
                                       key=lambda h: h["clave"]),
            "avisos": list(avisos or [])}


def para_informe(recs: List[Dict], output_dir: str, comprobar: Callable[[Dict], Tuple[bool, str]], momento: str,
                 dominio: str) -> List[Dict]:
    """Recomendaciones del informe de UN dominio con su antigüedad, sin grabar nada.

    Añade las que hoy no se han podido comprobar si son solo de ese dominio (las de
    los demás las lleva la carpeta conjunta) y quita las aceptadas vigentes.
    """
    if not os.path.isfile(ruta(output_dir)):
        return recs          # aún no hay historial: la carpeta conjunta lo crea al final

    def _aqui(h: Dict) -> Tuple[Optional[bool], str]:
        # Lo que se vio en otro dominio no se arrastra: lo cuenta su propio informe.
        otros = [o for o in h.get("origen") or [] if o.get("dominio") not in (None, "", dominio)]
        return (True, "") if otros else comprobar(h)
    try:
        from .recomendaciones import comparador, con_su_clave
        est = cargar(output_dir)
        _, activas, _ = actualizar(est, con_su_clave(recs, est), _aqui, momento, comparador(output_dir, momento, [dominio]))
    except EstadoIlegible as e:
        log.warning("   [!] Sin seguimiento de hallazgos: %s", e)
        return recs
    return [{k: v for k, v in r.items() if k != "partes"} for r in activas
            if not r.get("arrastrada") or r.get("dominios") == [dominio]]


def sin_atendidas(personas: List[Dict], output_dir: str = "", est: Dict = None) -> List[Dict]:
    """La lista de personas a avisar sin los avisos que alguien ya cerró a mano. Una alarma
    nueva de la misma persona, o un equipo suyo infectado, sí sale."""
    if est is None:
        try:
            est = cargar(output_dir)
        except EstadoIlegible:
            return personas
    out = []
    for p in personas:
        h = est["hallazgos"].get(f"credencial:{p.get('correo')}") or {}
        cerradas = set((h.get("cerrado_con") or {}).get("elementos") or []) if h.get("estado") == RESUELTO else set()
        quedan = [m for m in p.get("motivos") or [] if m.get("tipo") != "credencial_publicada"
                  or " ".join(str(m.get("detalle") or "").split()[:2]) not in cerradas]
        if quedan or not p.get("motivos"):
            out.append({**p, "motivos": quedan})
    return out


# ============================================================
# Consola
# ============================================================
def _buscar(est: Dict, clave: str) -> Dict:
    todos = est["hallazgos"]
    if clave in todos:
        return todos[clave]
    parecidas = [c for c in todos if clave.lower() in c.lower()]
    if len(parecidas) == 1:
        return todos[parecidas[0]]
    raise SystemExit(f"[!] «{clave}» " + ("no está en la lista." if not parecidas else
                                          "vale para varios: " + ", ".join(sorted(parecidas)[:10])))


def main(argv: List[str] = None) -> int:
    raiz = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap = argparse.ArgumentParser(prog="hallazgos", description="Estado de los hallazgos (outputs/hallazgos.json)")
    ap.add_argument("--outputs", default=os.path.join(raiz, "outputs"))
    sub = ap.add_subparsers(dest="orden", required=True)
    sub.add_parser("listar", help="todo menos lo resuelto").add_argument("--todos", action="store_true",
                                                                      help="incluye los resueltos")
    p = sub.add_parser("aceptar", help="convivir con un hallazgo hasta una fecha")
    p.add_argument("clave")
    p.add_argument("--motivo", required=True)
    p.add_argument("--hasta", required=True, help="DD-MM-AAAA")
    p = sub.add_parser("asignar", help="poner responsable")
    p.add_argument("clave")
    p.add_argument("--a", required=True, dest="responsable")
    p.add_argument("--tique", default=None)
    p = sub.add_parser("en-curso", help="alguien está en ello: sigue en la lista")
    p.add_argument("clave")
    p.add_argument("--a", default=None, dest="responsable", help="quién lo lleva")
    p = sub.add_parser("anotar", help="dejar un comentario")
    p.add_argument("clave")
    p.add_argument("--nota", required=True)
    p = sub.add_parser("falso-positivo", help="no es un problema: sale de la lista mientras no cambie")
    p.add_argument("clave")
    p.add_argument("--motivo", required=True)
    sub.add_parser("evolucion", help="abiertos, nuevos y resueltos por fecha")
    p = sub.add_parser("cerrar", help="darlo por resuelto a mano")
    p.add_argument("clave")
    p.add_argument("--motivo", required=True)
    sub.add_parser("reabrir").add_argument("clave")
    args = ap.parse_args(argv)
    ahora = _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        with bloqueo(args.outputs):
            est = cargar(args.outputs)
            for a in sanear(est):
                print(f"[!] {a}")
            if args.orden == "listar":
                orden = {e: i for i, e in enumerate(ESTADOS)}
                filas = [dict(h, clave=c) for c, h in est["hallazgos"].items()
                         if args.todos or h.get("estado") != RESUELTO]
                for h in sorted(filas, key=lambda h: (orden.get(h.get("estado"), 0), str(h.get("primera_vez")))):
                    dias = _dias(h.get("reabierto_el") or h.get("primera_vez"), ahora)
                    print(f"[{h.get('estado')}] {h['clave']} · {h.get('plazo', '')} · {dias} día(s)"
                          + (f" · {h['responsable']}" if h.get("responsable") else "")
                          + (f" · sin comprobar desde {_bonita(h['sin_comprobar_desde'])}" if h.get("sin_comprobar_desde") else "")
                          + (f" · hasta {_bonita(h.get('caduca'))}: {h.get('motivo')}" if h.get("estado") == ACEPTADO else "")
                          + (f" · {h.get('motivo')}" if h.get("estado") == FALSO else "")
                          + f"\n      {h.get('resumen', '')}")
                print(f"{len(filas)} hallazgo(s)")
                return 0
            if args.orden == "evolucion":
                for f, c in sorted(est["evolucion"].items()):
                    print(f"{_bonita(f)} · " + " · ".join(f"{c.get(k, '?')} {k.replace('_', ' ')}" for k in _CIFRAS))
                print(f"{len(est['evolucion'])} fecha(s) apuntada(s)")
                return 0
            h = _buscar(est, args.clave)
            if args.orden == "aceptar":
                hasta = a_fecha(args.hasta)
                if not hasta or hasta < _dt.date.today():
                    raise SystemExit("[!] --hasta tiene que ser una fecha futura, DD-MM-AAAA")
                h.update({"estado": ACEPTADO, "motivo": args.motivo, "caduca": hasta.isoformat(),
                          "aceptado_con": _foto(h)})
            elif args.orden == "falso-positivo":
                h.update({"estado": FALSO, "motivo": args.motivo, "caduca": "", "aceptado_con": _foto(h)})
            elif args.orden == "en-curso":
                if h["estado"] == RESUELTO:
                    _abrir(h, ahora, "reabierto a mano")
                h["estado"] = EN_CURSO
                h.pop("aceptado_con", None)
                h["responsable"] = args.responsable if args.responsable is not None else h.get("responsable", "")
            elif args.orden == "anotar":
                h["nota"] = args.nota
            elif args.orden == "asignar":
                h["responsable"] = args.responsable
                if args.tique is not None:
                    h["tique"] = args.tique
            elif args.orden == "cerrar":
                h.update({"estado": RESUELTO, "motivo": args.motivo, "resuelto_el": ahora,
                          "resuelto_por": f"cerrado a mano: {args.motivo}", "cerrado_con": _foto(h)})
                h.pop("estado_antes", None)
            else:
                _abrir(h, ahora, "reabierto a mano")
            guardar(args.outputs, est)
            print(f"[+] {args.orden}: hecho")
    except EstadoIlegible as e:
        print(f"[!] {e}. No se ha tocado.")
        return 1
    return 0


if __name__ == "__main__":
    from .arranque import preparar
    preparar()
    sys.exit(main())
