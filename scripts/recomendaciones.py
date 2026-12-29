#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Genera la carpeta de recomendaciones del día a partir de los informes ya hechos.

    venv/bin/python3 scripts/recomendaciones.py                 # escaneos de hoy
    venv/bin/python3 scripts/recomendaciones.py --fecha 01-01-2026

Lee el JSON de la ejecución más reciente de cada dominio en esa fecha y escribe
`outputs/recomendaciones_<fecha>/`: una página HTML que es la portada del día (qué
hacer hoy, qué ha cambiado, qué no se pudo comprobar) con todas las acciones debajo,
un fichero por equipo (Seguridad, Sistemas, Desarrollo…) y la carpeta `guias/` con el
procedimiento general de cada tipo de hallazgo. `main.py` la llama sola al
terminar; este script sirve para regenerarla sin reescanear.

El estado de cada hallazgo (abierto, aceptado, resuelto, desde cuándo y quién lo
lleva) se guarda en `outputs/hallazgos.json`, y solo DESPUÉS de haber escrito la
carpeta. Con `--destino` se escribe en otro sitio y ese fichero no se toca: sirve para
probar. Tampoco se toca al regenerar una fecha anterior a la última procesada.
"""

import argparse
import datetime as dt
import glob
import json
import os
import re
import sys
from typing import Dict, List, Optional
from urllib.parse import quote

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)

if __name__ == "__main__":       # antes de importar lo demás: varios módulos leen el entorno al cargarse
    from scripts.modules.arranque import preparar
    preparar()
from scripts.modules import excel_tareas, hallazgos as hz, informe_unico, recomendaciones as rec, versiones  # noqa: E402
from scripts.modules.utils import motivo_de_red  # noqa: E402

_RE_CARPETA = re.compile(r"^(?P<dom>.+)_(?P<fecha>\d{2}-\d{2}-\d{4})_(?P<hora>\d{2}h\d{2})$")
# Días anteriores que se leen la primera vez, para que lo que ya se sabía no salga como nuevo.
DIAS_SEMBRAR = 12


def _pasadas(outputs: str) -> Dict[str, Dict[str, List[str]]]:
    """{fecha: {dominio: [rutas de JSON, de la pasada más reciente a la más antigua]}}."""
    out: Dict[str, Dict[str, List[str]]] = {}
    for nombre in sorted(os.listdir(outputs), reverse=True):
        m = _RE_CARPETA.match(nombre)
        if not m:
            continue
        jsons = sorted(j for j in glob.glob(os.path.join(outputs, nombre, "*_activos_*.json"))
                       if "_inventario_activos_" not in os.path.basename(j))
        if jsons:
            out.setdefault(m.group("fecha"), {}).setdefault(m.group("dom"), []).append((m.group("hora"), jsons[-1]))
    return {f: {d: [r for _, r in sorted(rs, reverse=True)] for d, rs in doms.items()} for f, doms in out.items()}


def informes_del_dia(outputs: str, fecha: str) -> Dict[str, str]:
    """{dominio: ruta del JSON} de la ejecución más reciente de cada dominio ese día."""
    return {d: rs[0] for d, rs in _pasadas(outputs).get(fecha, {}).items()}


def _leer(rutas: List[str], avisos: List[str]) -> Optional[Dict]:
    """El informe más reciente que se pueda leer. Uno a medio escribir no puede dejar
    sin recomendaciones a los demás dominios, pero tampoco puede pasar en silencio."""
    for ruta in rutas:
        try:
            with open(ruta, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                return data
            raise ValueError("no es un informe")
        except (OSError, ValueError) as e:
            avisos.append(f"No se puede leer {os.path.basename(ruta)}: {e}. "
                          + ("Se usa una pasada anterior del mismo día." if ruta != rutas[-1]
                             else "Ese dominio queda SIN recomendaciones nuevas."))
    return None


def _informes(outputs: str, pasadas: Dict[str, List[str]], fecha: str, avisos: List[str]) -> Dict[str, Dict]:
    """{dominio: informe} de un día, con la última pasada de la lista de vigilancia."""
    from scripts.modules import vigilancia as mod_vig
    # Si después del escaneo se repitió la lista de vigilancia (--solo-vigilancia,
    # --reintentar), vale la última pasada del día y no la copia del informe.
    vig_dia = mod_vig.ultimo_resultado(outputs, fecha)
    out: Dict[str, Dict] = {}
    for dom, rutas in sorted(pasadas.items()):
        data = _leer(rutas, avisos)
        if data is None:
            continue
        en_informe = (data.get("threat_intel") or {}).get("vigilancia") or {}
        if vig_dia and str(vig_dia.get("fecha", "")) >= str(en_informe.get("fecha", "")):
            data["threat_intel"] = {**(data.get("threat_intel") or {}), "vigilancia": vig_dia}
        out[data.get("dominio_analizado") or dom] = data
    return out


def _momento(informes: Dict[str, Dict], fecha: str) -> str:
    dia = hz.a_fecha(fecha).isoformat()
    return max([str(d["timestamp"])[:19].replace("T", " ") for d in informes.values()
                if str(d.get("timestamp") or "").startswith(dia)] or [f"{dia} 00:00:00"])


def _codigo_en(codigo: Dict, momento: str) -> Dict:
    """La lectura del código, solo si ya existía en esa fecha."""
    return codigo if str((codigo or {}).get("fecha") or "")[:10] <= momento[:10] else {}


def _sembrar(outputs: str, pasadas: Dict, hasta: str, codigo: Dict, historico: Dict) -> Dict:
    """Estado inicial a partir de los escaneos que ya había: sin esto, el primer día
    todo saldría como nuevo aunque lleve un mes abierto."""
    est = hz.vacio()
    dias = sorted((f for f in pasadas if hz.a_fecha(f) and hz.a_fecha(f) < hz.a_fecha(hasta)), key=hz.a_fecha)
    for f in dias[-DIAS_SEMBRAR:]:
        informes = _informes(outputs, pasadas[f], f, [])
        if not informes:
            continue
        momento = _momento(informes, f)
        cod = _codigo_en(codigo, momento)
        recs = rec.fusionar([rec.desde_informe(d, codigo=cod, historico_puertos=historico) for d in informes.values()])
        est, _, _ = hz.actualizar(est, rec.con_su_clave(recs, est), lambda h, i=informes, c=cod: rec.comprobado_hoy(h, i, c), momento)
    return est


def _sumar_persona(personas: Dict[str, Dict], p: Dict) -> None:
    """Una fila por persona con los motivos de TODOS los dominios: quedarse con la del
    primero perdía, por ejemplo, que en el segundo su equipo figura infectado."""
    ya = personas.get(p["correo"])
    if ya is None:
        personas[p["correo"]] = {**p, "motivos": list(p.get("motivos") or [])}
        return
    ya["motivos"] += [m for m in p.get("motivos") or [] if m not in ya["motivos"]]
    ya["gravedad"] = min(ya.get("gravedad", 9), p.get("gravedad", 9))
    ya["nombre"] = ya.get("nombre") or p.get("nombre", "")


def _poner_sin_vigilar(informes: Dict[str, Dict], pasadas: Dict, codigo: Dict) -> None:
    """Deja en los informes (en memoria) las propuestas de dominios sin vigilar. El
    escaneo de UN dominio no sabe cuáles se vigilan aparte: aquí se descartan todos los
    que se han escaneado alguna vez. Si ningún informe las trae, se calculan del código."""
    from scripts.modules.codigo_org import dominios_sin_vigilar
    vigilados = {d.replace("_", ".") for doms in pasadas.values() for d in doms} | set(informes)
    con = [d for d in informes.values() if rec.sin_vigilar(d) is not None]
    if con:
        for data in con:
            quedan = [f for f in rec.sin_vigilar(data)
                      if not any(f.get("dominio") == v or str(f.get("dominio")).endswith("." + v) for v in vigilados)]
            data["threat_intel"] = {**(data.get("threat_intel") or {}), "dominios_sin_vigilar": quedan}
    elif codigo:
        data = next(iter(informes.values()))
        data["threat_intel"] = {**(data.get("threat_intel") or {}), "dominios_sin_vigilar": dominios_sin_vigilar(
            codigo, sorted(vigilados), [(d.get("discovery") or {}).get("inventario") or {} for d in informes.values()])}


def _enlaces(rutas: Dict[str, List[str]], destino: str) -> List:
    """(dominio, enlace) al informe HTML más reciente de cada dominio, si existe."""
    out = []
    for lista in rutas.values():
        for ruta in lista[:1]:
            htmls = sorted(glob.glob(os.path.join(os.path.dirname(ruta), "*.html")))
            if htmls:
                nombre = _RE_CARPETA.match(os.path.basename(os.path.dirname(ruta))).group("dom")
                out.append((nombre.replace("_", "."), quote(os.path.relpath(htmls[-1], destino))))
    return sorted(out)


def _es_el_ultimo(pasadas: Dict, fecha: str) -> bool:
    """Regenerar un día viejo no puede cambiar a dónde lleva ULTIMO_INFORME.html."""
    return hz.a_fecha(fecha) >= max(filter(None, map(hz.a_fecha, pasadas)), default=hz.a_fecha(fecha))


def generar(outputs: str, fecha: str, destino: str = None, red: bool = False) -> Dict:
    """Escribe la carpeta del día y después confirma el estado de los hallazgos. Con
    `destino` no escribe nada en `outputs`."""
    if not hz.a_fecha(fecha):
        return {"status": "sin_informes", "fecha": fecha}
    if destino:
        return _generar(outputs, fecha, destino, confirmar=False, red=red)
    with hz.bloqueo(outputs):
        return _generar(outputs, fecha, os.path.join(outputs, f"recomendaciones_{fecha}"), confirmar=True, red=red)


def _generar(outputs: str, fecha: str, destino: str, confirmar: bool, red: bool = False) -> Dict:
    pasadas = _pasadas(outputs)
    avisos: List[str] = []
    informes = _informes(outputs, pasadas.get(fecha, {}), fecha, avisos)
    if not informes:
        return {"status": "sin_informes", "fecha": fecha, "avisos": avisos}
    from scripts.modules.codigo_org import CodigoOrg
    from scripts.modules import intel_store, personas as mod_personas
    codigo = CodigoOrg().cargar()
    try:
        _poner_sin_vigilar(informes, pasadas, _codigo_en(codigo, _momento(informes, fecha)))
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        avisos.append(f"No se han podido buscar dominios sin vigilar ({motivo_de_red(e, 120)}).")
    historico = intel_store.primera_vez_puertos(outputs)
    listas: List[List[Dict]] = []
    personas: Dict[str, Dict] = {}
    clientes: List[Dict] = []
    comprobacion: Dict = {}
    for dominio, data in informes.items():
        listas.append(rec.desde_informe(data, codigo=codigo, historico_puertos=historico))
        threat = data.get("threat_intel") or {}
        # La misma persona sale en el informe de cada dominio: una sola fila.
        for p in threat.get("personas_a_avisar") or mod_personas.personas_a_avisar(threat):
            _sumar_persona(personas, p)
        cli = threat.get("clientes_sin_identificar") or mod_personas.clientes_sin_identificar(threat)
        if cli:
            clientes.append({**cli, "dominio": dominio})
        ic = threat.get("infostealer_correos") or {}
        if ic.get("consultados", 0) >= comprobacion.get("consultados", 0):
            comprobacion = ic or comprobacion
    # Comprobación de correos del mismo día (`--emails-file`), si se hizo: da una
    # recomendación propia y la lista de clientes a avisar.
    de_lista: List[Dict] = []
    cc: Dict = {}
    ruta_cc = os.path.join(outputs, f"correos_{fecha}", "comprobacion_correos.json")
    if os.path.isfile(ruta_cc):
        try:
            from scripts.modules import comprobar_correos as mod_cc
            with open(ruta_cc, encoding="utf-8") as fh:
                cc = json.load(fh)
            listas.append(rec.desde_comprobacion(cc))
            de_lista = mod_cc.personas_de_lista(cc)
        except (OSError, ValueError, KeyError, TypeError) as e:
            avisos.append(f"La comprobación de correos del día existe pero no se puede leer ({motivo_de_red(e, 120)}): "
                          f"faltan sus clientes a avisar.")
    recs = sin_seguimiento = rec.fusionar(listas)

    # Estado de cada hallazgo: se calcula ahora y se graba al final.
    momento = _momento(informes, fecha)
    est, seg, previo = None, {}, None
    try:
        previo = hz.cargar(outputs) if os.path.isfile(hz.ruta(outputs)) \
            else _sembrar(outputs, pasadas, fecha, codigo, historico)
        if str(previo.get("ultimo") or "")[:10] > momento[:10]:
            avisos.append("Es un informe de una fecha ya superada: se genera sin tocar el estado de los hallazgos.")
        else:
            est, recs, seg = hz.actualizar(previo, rec.con_su_clave(recs, previo), lambda h: rec.comprobado_hoy(h, informes, codigo), momento,
                                           rec.comparador(outputs, momento, list(informes), codigo, historico))
            raras = [r for r in recs if r.get("tipo") not in rec.GUIAS or r.get("plazo") not in rec.PLAZOS]
            if raras:
                avisos.append("Hallazgos con un tipo o plazo que la herramienta no conoce, no se muestran: "
                              + ", ".join(r["clave"] for r in raras))
            recs = rec.ordenar([r for r in recs if r not in raras])
    except hz.EstadoIlegible as e:
        avisos.append(f"Sin seguimiento de hallazgos, el fichero no se ha tocado: {e}")
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as e:
        # Un fallo del seguimiento no puede dejar a todos los dominios sin lista de tareas.
        est, recs, seg = None, rec.ordenar(sin_seguimiento), {}
        avisos.append(f"Sin seguimiento de hallazgos, el fichero no se ha tocado: algo de hallazgos.json no se puede "
                      f"usar ({type(e).__name__}: {motivo_de_red(e, 120)}).")
    seg = {**seg, "avisos": avisos + list(seg.get("avisos") or [])}

    if not codigo:
        # Sin la lectura no hay fichas de claves en el código: que no parezca que está limpio.
        falta = "Código de la organización: sin lectura; no se sabe si hay claves o certificados en los repositorios"
        if os.getenv("GITHUB_ORG", "").strip():
            seg["avisos"].append(falta + " (scripts/leer_codigo_org.py).")
    portada = rec.portada(recs, informes, seg)
    if not codigo and not os.getenv("GITHUB_ORG", "").strip():
        portada["no_pedido"].append(falta)
    propuestas = [v for v in map(rec.sin_vigilar, informes.values()) if v is not None]
    sin_vigilar = list({f["dominio"]: f for v in propuestas for f in v}.values()) if propuestas else None
    lista_personas = sorted(hz.sin_atendidas(list(personas.values()), est=est or previo or hz.vacio()), key=lambda p: (p.get("gravedad", 9), p["correo"]))
    if len(lista_personas) < len(personas):
        comprobacion = {**comprobacion, "ya_avisadas": len(personas) - len(lista_personas)}
    mod, excel = None, os.path.join(destino, excel_tareas.nombre(fecha))
    try:
        mod = informe_unico.construir(recs, informes, fecha, rec.GUIAS, rec.PLAZOS, rec.cobertura, portada=portada, seguimiento=seg,
                                      personas=lista_personas, clientes=clientes, nota_personas=rec.sin_personas(comprobacion), correos=cc)
        programas = [a["objeto"].rpartition(" ")[0] for a in mod["acciones"] if a["tipo"] == "software_vulnerable"]
        cache = versiones.refrescar(programas, outputs) if red and programas else versiones.leer(outputs)
        os.makedirs(destino, mode=0o700, exist_ok=True)
        excel_tareas.escribir(excel, excel_tareas.construir(mod, recs, informes, codigo, cache, apartados={
            n: f"{h['estado']}: {h.get('motivo') or 'sin motivo'}" for h in (est or previo or hz.vacio())["hallazgos"].values()
            if h["estado"] in hz.APARTADOS and h.get("tipo") in ("dns_borrar", "servicio_abandonado", "ip_privada_dns") for n in h.get("elementos") or []}))
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as e:
        seg["avisos"].append(f"No se ha podido escribir el Excel de tareas ({type(e).__name__}: {motivo_de_red(e, 120)}).")
        if os.path.isfile(excel):       # el de una pasada anterior del día ya no vale
            os.remove(excel)
    rutas = rec.escribir_carpeta(recs, destino, fecha, list(informes), personas=lista_personas,
                                 clientes=clientes, comprobacion=comprobacion, codigo=codigo, de_lista=de_lista,
                                 seguimiento=seg, portada=portada,
                                 informes=([("todos los dominios juntos", f"../informe_{fecha}/INFORME.html")] if confirmar else [])
                                 + _enlaces(pasadas.get(fecha, {}), destino), sin_vigilar=sin_vigilar)
    try:
        # Con --destino es una prueba: va dentro de esa carpeta y no se toca el enlace al último.
        rutas += informe_unico.escribir(
            mod or informe_unico.construir(recs, informes, fecha, rec.GUIAS, rec.PLAZOS, rec.cobertura, portada=portada, seguimiento=seg,
                                           personas=lista_personas, clientes=clientes, nota_personas=rec.sin_personas(comprobacion), correos=cc),
            outputs, os.path.join(outputs, f"informe_{fecha}") if confirmar else os.path.join(destino, "informe"),
            ultimo=confirmar and _es_el_ultimo(pasadas, fecha))
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as e:
        seg["avisos"].append(f"No se ha podido escribir el informe único ({type(e).__name__}: {motivo_de_red(e, 120)}).")
    if confirmar and est is not None:
        hz.guardar(outputs, est)
    return {"status": "ok", "destino": destino, "total": len(recs), "rutas": rutas,
            "por_plazo": {p: sum(1 for r in recs if r["plazo"] == p) for p in rec.PLAZOS},
            "recomendaciones": recs, "seguimiento": seg, "avisos": seg["avisos"], "portada": portada}


def main() -> int:
    ap = argparse.ArgumentParser(description="Carpeta de recomendaciones del día")
    ap.add_argument("--fecha", default=dt.date.today().strftime("%d-%m-%Y"), help="DD-MM-AAAA (def: hoy)")
    ap.add_argument("--outputs", default=os.path.join(RAIZ, "outputs"))
    ap.add_argument("--destino", help="escribir en esta carpeta y no tocar hallazgos.json (para probar)")
    args = ap.parse_args()
    r = generar(args.outputs, args.fecha, args.destino, red=True)
    for a in r.get("avisos") or []:
        print(f"[!] {a}")
    if r["status"] != "ok":
        print(f"[!] No hay informes del {args.fecha} en {args.outputs}")
        return 1
    print(f"[+] {r['total']} recomendaciones → {r['destino']}/")
    print("    " + " · ".join(f"{n} {p}" for p, n in r["por_plazo"].items() if n))
    for rec_ in r["recomendaciones"]:
        estado = (rec_.get("seguimiento") or {}).get("texto", "")
        print(f"    {rec_['n']:>2}. [{rec_['plazo']}] {rec_['equipo']}: {rec_['resumen']}" + (f" ({estado})" if estado else ""))
    seg = r["seguimiento"]
    if seg.get("resueltas") or seg.get("aceptadas"):
        print(f"    {len(seg.get('resueltas') or [])} resuelta(s) desde el último escaneo · "
              f"{len(seg.get('aceptadas') or [])} aceptada(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
