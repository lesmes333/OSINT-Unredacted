#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Cronómetro de fases: cuánto tarda cada parte y cuál agota su presupuesto.

    from scripts.modules import tiempos
    tiempos.iniciar()                                   # al arrancar main()
    with tiempos.fase("inventario", dominio, presupuesto=300) as f:
        ...
        f.agotada("quedaron 12 hosts sin sondear")      # si se cortó por tiempo
    print(tiempos.cerrar(output_dir))                   # tiempos.json y tabla

Las fases pueden solaparse, anidarse y abrirse desde varios hilos, así que sumarlas
no da el total: el total es siempre el reloj desde `iniciar()`. Lo que ninguna fase
cubre se enseña aparte («sin medir»), para que no vuelva a pasar que el programa
imprima 23 minutos habiendo tardado 34.

Medir nunca puede romper un escaneo: una excepción dentro de la fase sale igual que
sin cronómetro y solo queda anotada por su tipo (el mensaje puede llevar claves).
"""

import contextlib
import json
import os
import threading
import time
from typing import Dict, Iterator, List, Optional

from .utils import escribir_atomico, get_logger

log = get_logger()


class Fase:
    """Una medida. La crea `Cronometro.fase`; quien la usa solo llama a `agotada`."""

    def __init__(self, nombre: str, dominio: str, presupuesto: Optional[float], inicio: float):
        self.nombre, self.dominio, self.presupuesto = nombre, dominio, presupuesto
        self.inicio, self.fin = inicio, None
        self.agotado, self.nota, self.error = False, "", ""

    def agotada(self, nota: str = "") -> None:
        """La fase se cortó por tiempo: su resultado no está completo."""
        self.agotado, self.nota = True, str(nota)[:200]


class Cronometro:
    def __init__(self, reloj=time.monotonic):
        self._reloj = reloj                 # monotonic: un ajuste de hora no falsea la medida
        self._cierre = threading.Lock()
        self.iniciar()

    def iniciar(self) -> None:
        with self._cierre:
            self._t0 = self._reloj()
            self._hora = time.strftime("%Y-%m-%d %H:%M:%S")
            self._fases: List[Fase] = []

    @contextlib.contextmanager
    def fase(self, nombre: str, dominio: str = "", presupuesto: Optional[float] = None) -> Iterator[Fase]:
        f = Fase(nombre, dominio, presupuesto, self._reloj())
        with self._cierre:
            self._fases.append(f)
        try:
            yield f
        except BaseException as e:
            f.error = type(e).__name__
            raise
        finally:
            f.fin = self._reloj()
            if presupuesto and f.fin - f.inicio >= presupuesto:
                f.agotado = True

    def total(self) -> float:
        """Segundos de reloj desde `iniciar()`."""
        return self._reloj() - self._t0

    def resumen(self) -> Dict:
        """Foto en forma de diccionario; se puede pedir con fases aún abiertas."""
        ahora = self._reloj()
        with self._cierre:
            fases, t0, hora = list(self._fases), self._t0, self._hora
        filas, tramos = [], []
        for f in fases:
            fin = f.fin
            hasta = ahora if fin is None else min(fin, ahora)
            tramos.append((f.inicio, hasta))
            fila = {"fase": f.nombre, "dominio": f.dominio, "inicio_s": round(f.inicio - t0, 1),
                    "segundos": round(hasta - f.inicio, 1)}
            if f.presupuesto:
                fila["presupuesto_s"] = f.presupuesto
            if f.agotado or (fin is None and f.presupuesto and hasta - f.inicio >= f.presupuesto):
                fila["agotado"] = True
            if f.nota:
                fila["nota"] = f.nota
            if f.error:
                fila["error"] = f.error
            if fin is None:
                fila["sin_terminar"] = True      # hilo abandonado o foto a mitad del escaneo
            filas.append(fila)
        cubierto, limite = 0.0, t0
        for ini, fin in sorted(tramos):          # unión de tramos: los solapes cuentan una vez
            if fin > limite:
                cubierto += fin - max(ini, limite)
                limite = fin
        total = ahora - t0
        return {"inicio": hora, "total_s": round(total, 1), "sin_medir_s": round(max(0.0, total - cubierto), 1),
                "fases": filas}


# ============================================================
# Presentación y guardado
# ============================================================
def duracion(segundos: float) -> str:
    """«8,4 s», «3 min 05 s», «1 h 02 min»."""
    if segundos < 60:
        return f"{segundos:.1f} s".replace(".", ",")
    s = int(round(segundos))
    if s < 3600:
        return f"{s // 60} min {s % 60:02d} s"
    m = int(round(s / 60))
    return f"{m // 60} h {m % 60:02d} min"


def tabla(res: Dict, anterior: Optional[Dict] = None, maximo: int = 10) -> str:
    """Las fases más lentas en texto plano. Las que agotaron su tiempo o fallaron
    salen siempre, aunque no estén entre las más lentas."""
    fases = sorted(res.get("fases") or [], key=lambda f: -f["segundos"])
    antes: Dict = {}
    for f in (anterior or {}).get("fases") or []:
        k = (f.get("fase"), f.get("dominio"))
        antes[k] = antes.get(k, 0) + (f.get("segundos") or 0)
    # Una fase puede repetirse en el mismo dominio: se compara la suma con la suma.
    ahora: Dict = {}
    for f in fases:
        k = (f["fase"], f["dominio"])
        ahora[k] = ahora.get(k, 0) + f["segundos"]
    raras = ("agotado", "error", "sin_terminar")
    filas = fases[:maximo] + [f for f in fases[maximo:] if any(f.get(k) for k in raras)]
    out = [f"Tiempo total: {duracion(res.get('total_s') or 0)}"
           + (f" (escaneo anterior: {duracion(anterior['total_s'])})" if (anterior or {}).get("total_s") else "")
           + (f". Sin asignar a ninguna fase: {duracion(res['sin_medir_s'])}" if res.get("sin_medir_s") else "")]
    if not filas:
        return out[0]
    ancho = min(44, max(len(_etiqueta(f)) for f in filas))
    for f in filas:
        notas = []
        k = (f["fase"], f["dominio"])
        previo, hoy = antes.get(k), ahora.pop(k, None)       # se comenta una vez, en la fila más larga
        # Solo se comenta un cambio que se note: el doble o la mitad, y más de 20 s.
        if previo and hoy is not None and abs(hoy - previo) > 20 and not 0.5 < hoy / previo < 2:
            notas.append(f"antes {duracion(previo)}"
                         + (f"; hoy, entre todas sus veces, {duracion(hoy)}" if hoy > f["segundos"] else ""))
        if f.get("agotado"):
            notas.append("AGOTÓ SU TIEMPO" + (f": {f['nota']}" if f.get("nota") else ""))
        if f.get("error"):
            notas.append(f"falló ({f['error']})")
        if f.get("sin_terminar"):
            notas.append("no había terminado")
        out.append(f"  {_etiqueta(f)[:ancho]:<{ancho}}  {duracion(f['segundos']):>13}"
                   + (f"  {' · '.join(notas)}" if notas else ""))
    if len(fases) > len(filas):
        out.append(f"  … y {len(fases) - len(filas)} fase(s) más cortas en el JSON de tiempos")
    if len(fases) > 1:
        out.append("  (las fases se solapan: su suma no es el total)")
    return "\n".join(out)


def _etiqueta(f: Dict) -> str:
    return f["fase"] + (f" · {f['dominio']}" if f.get("dominio") else "")


def leer(ruta: str) -> Optional[Dict]:
    try:
        with open(ruta, encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) and isinstance(d.get("fases"), list) else None
    except (OSError, ValueError):
        return None


# ============================================================
# Cronómetro común a todo el proceso
# ============================================================
_COMUN = Cronometro()
iniciar = _COMUN.iniciar
fase = _COMUN.fase
total = _COMUN.total
resumen = _COMUN.resumen


def cerrar(output_dir: str, tipo: str = "") -> str:
    """Guarda `tiempos.json` y devuelve la tabla comparada con la vez anterior.

    `tipo` separa las pasadas que no son comparables: con tipo="diario" se usa
    `tiempos_diario.json`. El previo queda como `…_anterior.json`. No lanza nada:
    sin disco, se sigue teniendo la tabla.
    """
    res = resumen()
    base = "tiempos" + (f"_{tipo}" if tipo else "")
    ruta = os.path.join(output_dir, f"{base}.json")
    anterior = leer(ruta)
    try:
        if anterior:
            escribir_atomico(os.path.join(output_dir, f"{base}_anterior.json"),
                             json.dumps(anterior, ensure_ascii=False, indent=1))
        escribir_atomico(ruta, json.dumps(res, ensure_ascii=False, indent=1))
    except OSError as e:
        log.warning(f"[!] No se han podido guardar los tiempos: {type(e).__name__}")
    return tabla(res, anterior)
