#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Persistencia del grafo de inteligencia en SQLite (memoria entre escaneos).

Por qué: hasta ahora el grafo de entidades (entities.py) vivía SOLO en memoria;
al terminar el proceso se perdía y cada escaneo empezaba de cero. Sin memoria no
hay timeline, ni decay de confianza, ni "esto ya lo vi antes", ni monitorización
real. Este módulo guarda el grafo en un único fichero `intel.db` que SOBREVIVE
entre ejecuciones.

Importante:
  · SQLite viene incluido en Python (módulo `sqlite3` de la stdlib). NO es un
    servidor ni hay que instalar nada: es un fichero, igual que los JSON de
    outputs/. Cero dependencias nuevas.
  · Es ADITIVO y tolerante a fallos: si algo del .db falla, el escaneo sigue y
    se devuelve el grafo sin enriquecer (nunca rompe la generación de informes).

Modelo (mínimo y normalizado, base para timeline/decay/monitorización):
  entities      → un nodo por (tipo,valor), con first_seen/last_seen y nº de runs
  observations  → cada (entidad, fuente) con su primera/última vez vista
  relations     → aristas (origen)--rel-->(destino) con first_seen/last_seen

La clave estable de una entidad es sha1("tipo:valor"), así la misma entidad
vista en escaneos distintos (o en dominios distintos) se reconoce y fusiona.
"""

import datetime
import hashlib
import os
import sqlite3
from typing import Dict, Iterable, List, Optional

from .utils import get_logger, motivo_de_red

log = get_logger()

DB_FILENAME = "intel.db"


def entity_id(etype: str, value: str) -> str:
    """Clave estable de una entidad: sha1('tipo:valor'). Idempotente entre runs."""
    raw = f"{etype}:{value}".encode("utf-8", "replace")
    return hashlib.sha1(raw).hexdigest()


_SCHEMA = """
CREATE TABLE IF NOT EXISTS entities (
    id          TEXT PRIMARY KEY,
    type        TEXT NOT NULL,
    value       TEXT NOT NULL,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    best_grade  TEXT,
    runs        INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS observations (
    entity_id   TEXT NOT NULL,
    source      TEXT NOT NULL,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    count       INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (entity_id, source)
);
CREATE TABLE IF NOT EXISTS relations (
    from_id     TEXT NOT NULL,
    rel         TEXT NOT NULL,
    to_id       TEXT NOT NULL,
    source      TEXT,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    PRIMARY KEY (from_id, rel, to_id)
);
CREATE INDEX IF NOT EXISTS idx_entities_type  ON entities(type);
CREATE INDEX IF NOT EXISTS idx_entities_value ON entities(value);
CREATE INDEX IF NOT EXISTS idx_obs_entity     ON observations(entity_id);
"""

# Orden de grados para quedarnos con el "mejor" visto a lo largo del tiempo.
_GRADE_RANK = {"A": 0, "B": 1, "C": 2, "D": 3}


def _best_grade(a: Optional[str], b: Optional[str]) -> Optional[str]:
    """Devuelve el grado más alto (A>B>C>D) entre dos, tolerando None."""
    if not a:
        return b
    if not b:
        return a
    return a if _GRADE_RANK.get(a, 9) <= _GRADE_RANK.get(b, 9) else b


def _abrir(output_dir: str) -> sqlite3.Connection:
    """Abre intel.db para escribir. Espera hasta 30 s si otra pasada (la comprobación
    diaria, por ejemplo) la tiene ocupada, en vez de perder lo de hoy; y la deja
    legible solo por su dueño, porque lleva correos y activos."""
    os.makedirs(output_dir, exist_ok=True)
    ruta = os.path.join(output_dir, DB_FILENAME)
    conn = sqlite3.connect(ruta, timeout=30)
    try:
        os.chmod(ruta, 0o600)
    except OSError:
        pass
    return conn


def recuperar(output_dir: str) -> None:
    """Deshace la escritura que un corte dejó a medias en intel.db.

    SQLite lo hace solo (tiene el `-journal` con lo que había), pero necesita abrirla
    para escribir: hasta entonces, quien la abre en solo lectura recibe un error y
    parece dañada. Si otro proceso está escribiendo, su cerrojo lo protege."""
    ruta = os.path.join(output_dir, DB_FILENAME)
    if not (os.path.isfile(ruta) and os.path.isfile(ruta + "-journal")):
        return
    try:
        conn = _abrir(output_dir)
        try:
            conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.warning("   [!] intel.db: no se ha podido deshacer la escritura que quedó a medias: %s", e)


class IntelStore:
    """Almacén persistente del grafo. Úsese como context manager."""

    def __init__(self, output_dir: str):
        self.path = os.path.join(output_dir, DB_FILENAME)
        self.conn = _abrir(output_dir)
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    # -- context manager -----------------------------------------------------
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def close(self):
        try:
            self.conn.close()
        except Exception:  # noqa: BLE001
            pass

    # -- núcleo: fusión + enriquecimiento ------------------------------------
    def merge_and_enrich(self, graph: dict, run_ts: str, grabar: bool = True) -> dict:
        """
        Vuelca el grafo del escaneo actual al .db y ANOTA cada entidad con su
        histórico temporal. Devuelve el MISMO grafo enriquecido in-place con:

            entidad["first_seen"]  → primera vez que se vio (en cualquier escaneo)
            entidad["last_seen"]   → ahora (run_ts)
            entidad["is_new"]      → True si se vio por primera vez HOY (el día de
                                     run_ts): repetir la pasada el mismo día no
                                     hace que lo nuevo deje de serlo
            entidad["runs"]        → en cuántos escaneos ha aparecido

        Y en graph["stats"] añade:
            new_entities  → cuántas son nuevas en este escaneo
            seen_before   → cuántas ya se conocían

        `grabar=False` anota igual pero no deja nada en la base: sirve para montar el
        informe y confirmar después, cuando ya está escrito.

        Tolerante a fallos: ante cualquier error, devuelve el grafo sin tocar.
        """
        entidades = graph.get("entities") if isinstance(graph, dict) else None
        if not isinstance(entidades, list):
            return graph

        cur = self.conn.cursor()
        nuevas = recurrentes = 0
        coincidencias = None         # «#huella» → fila, para las de la lista de vigilancia

        for e in entidades:
            etype = str(e.get("type", ""))
            value = str(e.get("value", ""))
            if not etype or not value:
                continue
            eid = entity_id(etype, value)
            grade = e.get("grade")

            row = cur.execute(
                "SELECT first_seen, best_grade, runs FROM entities WHERE id=?",
                (eid,),
            ).fetchone()

            if row is None and etype == "coincidencia":
                if coincidencias is None:
                    coincidencias = {v.rsplit("#", 1)[-1]: r for v, *r in cur.execute(
                        "SELECT value, id, first_seen, last_seen, best_grade, runs FROM entities WHERE type=?", (etype,))}
                eid, row = self._coincidencia_conocida(cur, e, eid, coincidencias)

            if row is None:  # primera vez que vemos esta entidad
                cur.execute(
                    "INSERT INTO entities (id, type, value, first_seen, last_seen, "
                    "best_grade, runs) VALUES (?,?,?,?,?,?,1)",
                    (eid, etype, value, run_ts, run_ts, grade),
                )
                e["first_seen"] = run_ts
                e["is_new"] = True
                e["runs"] = 1
                nuevas += 1
            else:  # ya conocida → conserva first_seen, suma un run
                first_seen, prev_grade, prev_runs = row
                merged_grade = _best_grade(prev_grade, grade)
                cur.execute(
                    "UPDATE entities SET last_seen=?, best_grade=?, runs=runs+1 "
                    "WHERE id=?",
                    (run_ts, merged_grade, eid),
                )
                e["first_seen"] = first_seen
                e["is_new"] = str(first_seen)[:10] == str(run_ts)[:10]
                e["runs"] = (prev_runs or 1) + 1
                if e["is_new"]:
                    nuevas += 1
                else:
                    recurrentes += 1

            e["last_seen"] = run_ts

            # Observaciones por fuente (para timeline/decay futuros).
            for src in e.get("sources", []) or []:
                self._upsert_observation(cur, eid, str(src), run_ts)

        # Relaciones (aristas) con su procedencia temporal.
        for r in graph.get("relations", []) or []:
            self._upsert_relation(cur, r, run_ts)

        (self.conn.commit if grabar else self.conn.rollback)()

        st = graph.setdefault("stats", {})
        st["new_entities"] = nuevas
        st["seen_before"] = recurrentes
        return graph

    @staticmethod
    def _coincidencia_conocida(cur, e: dict, eid: str, guardadas: Dict[str, list]) -> tuple:
        """(clave, fila) de una coincidencia ya guardada con otro texto o con su huella anterior.

        Lo que la identifica es la huella del final: corregir las mayúsculas de un término en la
        lista no la hace nueva. Y un registro de IntelX que ya estaba cuando la huella no contaba
        la fecha hereda la antigüedad de aquella; uno posterior a la última vez que se vio, no:
        entonces se juntaba con el antiguo y nadie avisó de él."""
        fila = guardadas.get(e["value"].rsplit("#", 1)[-1])
        if fila:
            return fila[0], (fila[1], fila[3], fila[4])
        attrs = e.get("attrs") or {}
        fila = guardadas.get(attrs.get("id_previo") or "-")
        if not fila or str(attrs.get("fecha") or "") >= str(fila[2])[:10]:
            return eid, None
        cur.execute("INSERT INTO entities (id, type, value, first_seen, last_seen, best_grade, runs) VALUES (?,?,?,?,?,?,?)",
                    (eid, "coincidencia", e["value"], *fila[1:]))
        return eid, (fila[1], fila[3], fila[4])

    def _upsert_observation(self, cur, eid: str, source: str, run_ts: str) -> None:
        existing = cur.execute(
            "SELECT 1 FROM observations WHERE entity_id=? AND source=?",
            (eid, source),
        ).fetchone()
        if existing is None:
            cur.execute(
                "INSERT INTO observations (entity_id, source, first_seen, last_seen, "
                "count) VALUES (?,?,?,?,1)",
                (eid, source, run_ts, run_ts),
            )
        else:
            cur.execute(
                "UPDATE observations SET last_seen=?, count=count+1 "
                "WHERE entity_id=? AND source=?",
                (run_ts, eid, source),
            )

    def _upsert_relation(self, cur, rel: dict, run_ts: str) -> None:
        try:
            frm = rel.get("from", {})
            to = rel.get("to", {})
            from_id = entity_id(str(frm.get("type", "")), str(frm.get("value", "")))
            to_id = entity_id(str(to.get("type", "")), str(to.get("value", "")))
            relname = str(rel.get("rel", ""))
            if not relname:
                return
            existing = cur.execute(
                "SELECT 1 FROM relations WHERE from_id=? AND rel=? AND to_id=?",
                (from_id, relname, to_id),
            ).fetchone()
            if existing is None:
                cur.execute(
                    "INSERT INTO relations (from_id, rel, to_id, source, first_seen, "
                    "last_seen) VALUES (?,?,?,?,?,?)",
                    (from_id, relname, to_id, str(rel.get("source", "")), run_ts, run_ts),
                )
            else:
                cur.execute(
                    "UPDATE relations SET last_seen=? WHERE from_id=? AND rel=? AND to_id=?",
                    (run_ts, from_id, relname, to_id),
                )
        except Exception:  # noqa: BLE001 — una relación mal formada no debe abortar el volcado
            return


def persist_and_enrich(graph: dict, output_dir: str, run_ts: str, grabar: bool = True) -> dict:
    """
    Punto de entrada cómodo para main.py. Abre el almacén, fusiona/enriquece y
    cierra. Si SQLite no estuviera disponible o fallara, registra un aviso y
    devuelve el grafo SIN enriquecer (el escaneo continúa con normalidad).

    Se llama dos veces: con `grabar=False` para saber qué es nuevo antes de escribir el
    informe, y otra vez al final para dejarlo en la base. Si el informe no llega a
    escribirse, lo de hoy sigue siendo nuevo en la pasada siguiente.
    """
    if not isinstance(graph, dict) or not graph.get("entities"):
        return graph
    try:
        with IntelStore(output_dir) as store:
            enriched = store.merge_and_enrich(graph, run_ts, grabar)
        st = enriched.get("stats", {})
        (log.debug if grabar else log.info)(
            "   [*] Memoria de inteligencia: %d nuevas / %d ya conocidas (intel.db)",
            st.get("new_entities", 0), st.get("seen_before", 0),
        )
        return enriched
    except Exception as e:  # noqa: BLE001
        log.warning("   [!] No se pudo persistir en intel.db (se continúa sin memoria): %s", e)
        return graph


# ============================================================
# Inventario de activos: histórico y comparación entre escaneos
# ============================================================
# Por qué va aquí y no en un .db aparte: el inventario es otra vista de la misma
# realidad que ya guarda intel.db (activos, IPs, exposición). Compartir fichero
# evita duplicar estado y permite cruzar ambas cosas más adelante.
#
# UNA SOLA DEFINICIÓN DE «NUEVO», para el inventario, los cambios y las
# recomendaciones: visto por primera vez después del último escaneo COMPLETO de
# OTRO DÍA. De ahí salen tres reglas:
#
#   · Repetir el escaneo el mismo día no borra lo nuevo de la mañana: la
#     referencia sigue siendo la de otro día.
#   · Un escaneo que muere a mitad no cuenta como referencia: por eso calcular
#     (`calcular_cambios_activos`, solo lee) y grabar (`confirmar_activos`, cuando
#     el informe YA está escrito) son dos pasos.
#   · Un nombre que falta un día porque su fuente estaba caída y vuelve al
#     siguiente no es nuevo: consta en el histórico desde antes.
#
# Tablas: `assets` y `asset_ports` son el acumulado de siempre (primera y última
# vez); `scan_runs` y `run_assets`/`run_ports` son la foto de cada pasada completa,
# que es contra lo que se compara. `nombres_vistos` son nombres del dominio que
# aparecieron cuando el inventario ya estaba hecho (en los certificados que sirven
# nuestros equipos, en VirusTotal, Shodan o SOCRadar): no son activos todavía, pero la
# pasada siguiente tiene que mirarlos aunque ninguna fuente vuelva a citarlos.
_ASSET_SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    host        TEXT PRIMARY KEY,
    domain      TEXT NOT NULL,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    runs        INTEGER NOT NULL DEFAULT 1,
    ips         TEXT,
    cnames      TEXT,
    provider    TEXT,
    asn         TEXT,
    country     TEXT,
    environment TEXT,
    risk        TEXT
);
CREATE TABLE IF NOT EXISTS asset_ports (
    host        TEXT NOT NULL,
    port        INTEGER NOT NULL,
    service     TEXT,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    PRIMARY KEY (host, port)
);
CREATE TABLE IF NOT EXISTS scan_meta (
    domain      TEXT PRIMARY KEY,
    last_ports  TEXT,
    last_run    TEXT
);
CREATE TABLE IF NOT EXISTS scan_runs (
    domain      TEXT NOT NULL,
    run_ts      TEXT NOT NULL,
    ports       TEXT NOT NULL DEFAULT '',
    ligera      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (domain, run_ts)
);
CREATE TABLE IF NOT EXISTS run_assets (
    domain      TEXT NOT NULL,
    run_ts      TEXT NOT NULL,
    host        TEXT NOT NULL,
    ips         TEXT,
    provider    TEXT,
    asn         TEXT,
    resolves    INTEGER NOT NULL DEFAULT 0,
    sources     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (domain, run_ts, host)
);
CREATE TABLE IF NOT EXISTS run_ports (
    domain      TEXT NOT NULL,
    run_ts      TEXT NOT NULL,
    host        TEXT NOT NULL,
    port        INTEGER NOT NULL,
    service     TEXT,
    PRIMARY KEY (domain, run_ts, host, port)
);
CREATE TABLE IF NOT EXISTS nombres_vistos (
    host        TEXT PRIMARY KEY,
    domain      TEXT NOT NULL,
    last_seen   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_assets_domain ON assets(domain);
CREATE INDEX IF NOT EXISTS idx_ports_host    ON asset_ports(host);
"""

# Fotos completas que se conservan por dominio (unos tres meses de pasadas semanales).
MAX_FOTOS = 14
# Pasadas en las que un nombre conocido tuvo que NO resolver para que, el día que
# resuelva, cuente como nuevo. Con menos, bien puede ser un fallo suelto del DNS.
MIN_SIN_RESOLVER = 3

# Lo que sale en la tabla de cambios. Lo demás va a «informativos»: se conserva en
# el JSON, pero no pide atención.
_LISTAS_CAMBIOS = ("activos_nuevos", "activos_desaparecidos", "puertos_nuevos",
                   "puertos_cerrados", "cambios_proveedor", "cambios_ip")
_SIN_PROVEEDOR = ("", "desconocido", "no resuelve")


def _direcciones(a: Dict) -> List[str]:
    """IPs del activo, ordenadas: el DNS las devuelve en orden distinto cada vez."""
    return sorted(set((a.get("ips") or []) + (a.get("ipv6") or [])))


def _resuelve(a: Dict) -> bool:
    """¿El nombre existe de verdad en el DNS? Con IP, o con un CNAME (aunque cuelgue:
    ese registro existe y alguien lo creó)."""
    return bool(a.get("ips") or a.get("ipv6") or a.get("cnames"))


def _mudo(a: Dict) -> bool:
    """El DNS no ha contestado por este nombre: hoy no se sabe nada de él."""
    return not _resuelve(a) and a.get("estado_dns") == "sin_respuesta"


def _puertos_mirados(a: dict, barridos: set) -> set:
    """Puertos que hoy se han comprobado EN ESTE activo.

    La lista del barrido vale para el conjunto; un activo que quedó fuera (CDN, tercero,
    solo IPv6, se agotó el tiempo) no tiene ninguno mirado, y dar sus puertos por
    cerrados anunciaría una mejora que nadie ha visto."""
    if a.get("puertos_comprobados") is False or not (a.get("ips") or a.get("ipv6")):
        return set()
    return set(barridos) | {int(p) for p in a.get("puertos_extra_mirados") or []} if barridos else set()


class AssetStore:
    """Histórico del inventario de activos. Úsese como context manager."""

    def __init__(self, output_dir: str, solo_lectura: bool = False):
        self.path = os.path.join(output_dir, DB_FILENAME)
        if solo_lectura:
            # Se trabaja sobre una copia en memoria: así la migración de una base
            # antigua también se puede consultar sin escribir nada en el disco.
            self.conn = sqlite3.connect(":memory:")
            if os.path.isfile(self.path):
                origen = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=30)
                try:
                    self._copiar_tablas(origen)
                finally:
                    origen.close()
        else:
            self.conn = _abrir(output_dir)
        self.conn.executescript(_ASSET_SCHEMA)
        self._migrar()
        self.conn.commit()

    def _copiar_tablas(self, origen: sqlite3.Connection) -> None:
        """Copia a memoria solo las tablas del inventario (el grafo no hace falta)."""
        self.conn.executescript(_ASSET_SCHEMA)
        existen = {r[0] for r in origen.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for tabla in ("assets", "asset_ports", "scan_meta", "scan_runs", "run_assets", "run_ports"):
            if tabla not in existen:
                continue
            cols = [r[1] for r in origen.execute(f"PRAGMA table_info({tabla})")]
            propias = [r[1] for r in self.conn.execute(f"PRAGMA table_info({tabla})")]
            cols = [c for c in cols if c in propias]
            lista = ", ".join(cols)
            self.conn.executemany(
                f"INSERT OR REPLACE INTO {tabla} ({lista}) VALUES ({', '.join('?' * len(cols))})",
                origen.execute(f"SELECT {lista} FROM {tabla}"))

    def _migrar(self) -> None:
        """Bases anteriores a las fotos por pasada: reconstruye la última foto de cada
        dominio con el acumulado, para que el primer escaneo con el código nuevo
        tenga con qué comparar en vez de empezar de cero."""
        cur = self.conn.cursor()
        if "ligera" not in {r[1] for r in cur.execute("PRAGMA table_info(scan_runs)")}:
            cur.execute("ALTER TABLE scan_runs ADD COLUMN ligera INTEGER NOT NULL DEFAULT 0")
        dominios = [r[0] for r in cur.execute(
            "SELECT DISTINCT domain FROM assets WHERE domain NOT IN (SELECT domain FROM scan_runs)").fetchall()]
        for dominio in dominios:
            ultima = cur.execute("SELECT MAX(last_seen) FROM assets WHERE domain=?", (dominio,)).fetchone()[0]
            meta = cur.execute("SELECT last_ports, last_run FROM scan_meta WHERE domain=?", (dominio,)).fetchone()
            # La foto de los puertos y la de los nombres pueden ser de días distintos
            # (un escaneo con --no-portscan no toca los puertos): dos pasadas.
            pasadas = {ultima: ""}
            if meta and meta[0] and meta[1]:
                pasadas[meta[1]] = meta[0]
            for ts, puertos in pasadas.items():
                cur.execute("INSERT OR IGNORE INTO scan_runs (domain, run_ts, ports) VALUES (?,?,?)",
                            (dominio, ts, puertos))
                cur.execute(
                    "INSERT OR IGNORE INTO run_assets (domain, run_ts, host, ips, provider, asn, resolves) "
                    "SELECT domain, ?, host, ips, provider, asn, "
                    "CASE WHEN COALESCE(ips,'')<>'' OR COALESCE(cnames,'')<>'' THEN 1 ELSE 0 END "
                    "FROM assets WHERE domain=? AND first_seen<=? AND last_seen>=?", (ts, dominio, ts, ts))
                if puertos:
                    cur.execute(
                        "INSERT OR IGNORE INTO run_ports (domain, run_ts, host, port, service) "
                        "SELECT a.domain, ?, p.host, p.port, p.service FROM asset_ports p "
                        "JOIN assets a ON a.host=p.host WHERE a.domain=? AND p.first_seen<=? AND p.last_seen>=?",
                        (ts, dominio, ts, ts))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def close(self):
        try:
            self.conn.close()
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------
    def referencia(self, domain: str, run_ts: str, con_puertos: bool = False) -> Optional[str]:
        """Sello de la última pasada completa de OTRO DÍA (anterior a run_ts), o None."""
        fila = self.conn.execute(
            "SELECT MAX(run_ts) FROM scan_runs WHERE domain=? AND substr(run_ts,1,10) < ?"
            + (" AND ports<>''" if con_puertos else ""), (domain, str(run_ts)[:10])).fetchone()
        return fila[0] if fila and fila[0] else None

    def _foto(self, domain: str, run_ts: str) -> Dict[str, Dict]:
        return {h: {"ips": (ips or "").split(), "provider": prov or "", "asn": asn or "",
                    "resuelve": bool(res), "fuentes": (src or "").split()}
                for h, ips, prov, asn, res, src in self.conn.execute(
                    "SELECT host, ips, provider, asn, resolves, sources FROM run_assets "
                    "WHERE domain=? AND run_ts=?", (domain, run_ts))}

    def calcular(self, inventario: dict, run_ts: str, fuentes_caidas: Iterable[str] = (),
                 sin_respuesta: Iterable[str] = ()) -> dict:
        """Compara el inventario con la última pasada completa de otro día y ANOTA cada
        activo (`primera_vez`, `ultima_vez`, `escaneos`, `es_nuevo`) y cada puerto
        (`es_nuevo`, `primera_vez`). No graba nada: eso lo hace `confirmar`.

        `fuentes_caidas`: fuentes de descubrimiento que hoy no respondieron; un nombre
        que solo conocían ellas no se da por desaparecido. `sin_respuesta`: nombres ya
        conocidos que no están en el inventario porque el DNS no contestó por ellos.
        """
        domain = inventario.get("dominio", "")
        activos = inventario.get("activos", []) or []
        caidas, mudos = {str(f) for f in fuentes_caidas or ()}, set(sin_respuesta or ())
        ref = self.referencia(domain, run_ts)
        ref_p = self.referencia(domain, run_ts, con_puertos=True)
        antes = self._foto(domain, ref) if ref else {}
        antes_p = self._foto(domain, ref_p) if ref_p else {}
        # Una pasada ligera no busca nombres. Si no ha habido otra cosa, lo que encuentre la
        # primera búsqueda de verdad no es nuevo: es que nadie lo había buscado.
        sin_buscar = bool(ref) and not inventario.get("ligero") and not self.conn.execute(
            "SELECT 1 FROM scan_runs WHERE domain=? AND substr(run_ts,1,10) < ? AND ligera=0",
            (domain, str(run_ts)[:10])).fetchone()
        historico = {r[0]: {"first_seen": r[1], "runs": r[2] or 0} for r in self.conn.execute(
            "SELECT host, first_seen, runs FROM assets WHERE domain=?", (domain,))}
        puertos_hist = {(r[0], r[1]): r[2] for r in self.conn.execute(
            "SELECT p.host, p.port, p.first_seen FROM asset_ports p JOIN assets a ON a.host=p.host "
            "WHERE a.domain=?", (domain,))}
        # Nombres que en ninguna foto anterior a hoy han llegado a resolver, y en cuántas.
        nunca_resueltos = dict(self.conn.execute(
            "SELECT host, COUNT(*) FROM run_assets WHERE domain=? AND substr(run_ts,1,10) < ? "
            "GROUP BY host HAVING MAX(resolves)=0", (domain, str(run_ts)[:10])))
        puertos_ref: Dict = {}
        barridos_antes: set = set()
        if ref_p:
            puertos_ref = {(r[0], r[1]): r[2] or "" for r in self.conn.execute(
                "SELECT host, port, service FROM run_ports WHERE domain=? AND run_ts=?", (domain, ref_p))}
            fila = self.conn.execute("SELECT ports FROM scan_runs WHERE domain=? AND run_ts=?",
                                     (domain, ref_p)).fetchone()
            barridos_antes = {int(x) for x in fila[0].split(",") if x.strip().isdigit()}
        barridos_ahora = set(inventario.get("puertos_lista", []) or [])

        cambios: Dict = {k: [] for k in _LISTAS_CAMBIOS}
        info: Dict[str, list] = {"nuevos_sin_resolver": [], "reaparecidos": [], "cambios_ip_rutinarios": [],
                                 "no_vistos": [], "dns_sin_respuesta": [], "sin_buscar_antes": []}
        actuales = {}
        for a in activos:
            host = a["host"]
            actuales[host] = a
            hist = historico.get(host)
            primera = (hist or {}).get("first_seen") or run_ts
            prev = antes.get(host)
            resuelve = _resuelve(a)
            prov = a.get("proveedor", "")
            ficha = {"host": host, "proveedor": prov, "ips": a.get("ips", []),
                     "entorno": a.get("entorno_info", {}).get("entorno", ""),
                     "riesgo": a.get("riesgo", {}).get("nivel", "")}
            a["primera_vez"], a["ultima_vez"] = primera, run_ts
            a["escaneos"] = (hist or {}).get("runs", 0) + 1
            a["es_nuevo"] = False
            visto_despues = not ref or primera > ref
            if visto_despues:
                a["es_nuevo"] = resuelve and not sin_buscar
                if resuelve and sin_buscar:
                    info["sin_buscar_antes"].append(host)
                elif resuelve:
                    cambios["activos_nuevos"].append(ficha)
                else:
                    # Un nombre que solo cita una fuente pasiva y que no existe en el
                    # DNS no es un activo: nadie lo ha creado.
                    info["nuevos_sin_resolver"].append(host)
            elif resuelve and (prev is None or not prev["resuelve"]):
                veces = nunca_resueltos.get(host, 0)
                if veces >= MIN_SIN_RESOLVER:
                    # El nombre se conocía de oídas, pero nunca había existido en el DNS:
                    # alguien acaba de crear el registro.
                    a["es_nuevo"] = True
                    cambios["activos_nuevos"].append({**ficha, "conocido_desde": primera})
                else:
                    info["reaparecidos"].append({**ficha, "primera_vez": primera})

            if prev and prev["resuelve"] and not visto_despues:
                if not resuelve:
                    # Baja en el DNS, no cambio de proveedor. Sin respuesta del
                    # servidor no se sabe: no se da por baja.
                    if _mudo(a):
                        info["dns_sin_respuesta"].append(host)
                    else:
                        cambios["activos_desaparecidos"].append(host)
                else:
                    # Un cambio de proveedor suele ser una migración (o un secuestro
                    # de DNS). «desconocido» y «no resuelve» no son proveedores.
                    cambia_prov = (prev["provider"] not in _SIN_PROVEEDOR and prov not in _SIN_PROVEEDOR
                                   and prev["provider"] != prov)
                    if cambia_prov:
                        cambios["cambios_proveedor"].append({"host": host, "antes": prev["provider"], "ahora": prov})
                    ips = _direcciones(a)
                    if prev["ips"] and ips and set(prev["ips"]) != set(ips):
                        fila = {"host": host, "antes": sorted(prev["ips"]), "ahora": ips}
                        asn = a.get("asn", "")
                        misma_red = not cambia_prov and (not asn or not prev["asn"] or asn == prev["asn"])
                        # CDN, terceros y balanceadores rotan de IP a diario. No se
                        # avisa, pero queda en el JSON: una IP reasignada dentro de la
                        # misma nube también puede ser un problema.
                        if a.get("tras_cdn") or a.get("es_tercero") or misma_red:
                            info["cambios_ip_rutinarios"].append(fila)
                        else:
                            cambios["cambios_ip"].append(fila)

            for p in a.get("puertos_abiertos", []) or []:
                clave = (host, p["puerto"])
                p["primera_vez"] = puertos_hist.get(clave) or run_ts
                # «Nuevo» solo si en el último barrido completo de otro día ese activo
                # se miró, ese puerto se miró y estaba cerrado. Lo demás es un dato
                # nuevo, no un cambio en la exposición. Uno que ya se había visto abierto y
                # nadie ha visto cerrado (ese activo quedó fuera del último barrido) tampoco.
                p["es_nuevo"] = bool(ref_p and p["puerto"] in barridos_antes and clave not in puertos_ref
                                     and p["primera_vez"] > ref_p
                                     and (antes_p.get(host) or {}).get("resuelve"))
                if p["es_nuevo"]:
                    p["cerrado_el"] = ref_p[:10]
                    cambios["puertos_nuevos"].append({
                        "host": host, "puerto": p["puerto"], "servicio": p.get("servicio", ""),
                        "riesgo": p.get("riesgo_base", ""), "entorno": ficha["entorno"]})

        # Desaparecidos: lo que resolvía en la referencia y hoy no está. Se compara
        # solo con ella, así que se avisa una vez y no todas las semanas.
        for host, prev in antes.items():
            if host in actuales or not prev["resuelve"]:
                continue
            if host in mudos:
                info["dns_sin_respuesta"].append(host)
            elif self._sin_su_fuente(prev, caidas):
                info["no_vistos"].append(host)
            else:
                cambios["activos_desaparecidos"].append(host)
        cambios["activos_desaparecidos"].sort()
        # Cerrados: solo si hoy se ha vuelto a mirar ese puerto en ese activo.
        for (host, port), svc in puertos_ref.items():
            a = actuales.get(host)
            if a is None or port not in _puertos_mirados(a, barridos_ahora):
                continue
            if port not in {p["puerto"] for p in a.get("puertos_abiertos") or []}:
                cambios["puertos_cerrados"].append({"host": host, "puerto": port, "servicio": svc})

        cambios["es_primer_escaneo"] = ref is None
        if ref is None:
            # Sin nada con qué comparar no hay «nuevos»: es la línea base.
            for a in activos:
                a["es_nuevo"] = False
        cambios["total_cambios"] = sum(len(cambios[k]) for k in _LISTAS_CAMBIOS)
        cambios["referencia"] = ref or ""
        cambios["referencia_puertos"] = ref_p or ""
        cambios["informativos"] = info
        return cambios

    @staticmethod
    def _sin_su_fuente(prev: Dict, caidas: set) -> bool:
        """¿Falta solo porque hoy no contestó ninguna de las fuentes que lo conocían?"""
        return bool(prev["fuentes"] and caidas and set(prev["fuentes"]) <= caidas)

    def confirmar(self, inventario: dict, run_ts: str, fuentes_caidas: Iterable[str] = (),
                  sin_respuesta: Iterable[str] = (), vistos: Iterable[str] = ()) -> None:
        """Graba la pasada como completa. Llamar SOLO con el informe ya escrito: a
        partir de aquí esta pasada es la referencia de las de otros días.

        De lo que hoy no se pudo comprobar (el DNS no contestó, su fuente estaba caída)
        se arrastra lo último que se supo. Si se grabara vacío, la baja, el cambio de
        proveedor o el puerto abierto entre medias no se avisaría nunca. `fuentes_caidas` y
        `sin_respuesta` son los mismos que en `calcular`. `vistos`: nombres conocidos
        después de hacer el inventario, para que la pasada siguiente los mire."""
        domain = inventario.get("dominio", "")
        activos = inventario.get("activos", []) or []
        barridos = sorted(set(inventario.get("puertos_lista", []) or []))
        cur = self.conn.cursor()
        if cur.execute("SELECT 1 FROM scan_runs WHERE domain=? AND run_ts=?", (domain, run_ts)).fetchone():
            return      # ya confirmada: confirmar dos veces no debe sumar otra pasada
        texto_puertos = ",".join(str(x) for x in barridos)
        previa, previa_p = (cur.execute(
            f"SELECT MAX(run_ts) FROM scan_runs WHERE domain=? AND run_ts<?{extra}", (domain, run_ts)).fetchone()[0]
            for extra in ("", " AND ports<>''"))
        antes = {h: f for h, f in self._foto(domain, previa).items() if f["resuelve"]} if previa else {}
        caidas, mudos = {str(f) for f in fuentes_caidas or ()}, set(sin_respuesta or ())
        hoy = {a["host"]: a for a in activos}
        arrastrados = {h for h, prev in antes.items() if (
            _mudo(hoy[h]) if h in hoy else h in mudos or self._sin_su_fuente(prev, caidas))}
        cur.execute("INSERT INTO scan_runs (domain, run_ts, ports, ligera) VALUES (?,?,?,?)",
                    (domain, run_ts, texto_puertos, int(bool(inventario.get("ligero")))))
        for host in arrastrados:
            cur.execute("INSERT INTO run_assets (domain, run_ts, host, ips, provider, asn, resolves, sources) "
                        "SELECT domain, ?, host, ips, provider, asn, resolves, sources FROM run_assets "
                        "WHERE domain=? AND run_ts=? AND host=?", (run_ts, domain, previa, host))
            if barridos and previa_p:
                cur.execute("INSERT INTO run_ports (domain, run_ts, host, port, service) "
                            "SELECT domain, ?, host, port, service FROM run_ports "
                            "WHERE domain=? AND run_ts=? AND host=?", (run_ts, domain, previa_p, host))
        for a in activos:
            host, ips = a["host"], " ".join(_direcciones(a))
            if host in arrastrados:
                cur.execute("UPDATE assets SET last_seen=?, runs=runs+1 WHERE host=?", (run_ts, host))
                continue
            comunes = (ips, " ".join(a.get("cnames", [])), a.get("proveedor", ""), a.get("asn", ""),
                       a.get("pais", ""), a.get("entorno_info", {}).get("entorno", ""),
                       a.get("riesgo", {}).get("nivel", ""))
            cur.execute(
                "INSERT INTO assets (host, domain, first_seen, last_seen, runs, ips, cnames, provider, asn, "
                "country, environment, risk) VALUES (?,?,?,?,1,?,?,?,?,?,?,?) "
                "ON CONFLICT(host) DO UPDATE SET last_seen=excluded.last_seen, runs=runs+1, ips=excluded.ips, "
                "cnames=excluded.cnames, provider=excluded.provider, asn=excluded.asn, country=excluded.country, "
                "environment=excluded.environment, risk=excluded.risk",
                (host, domain, run_ts, run_ts) + comunes)
            cur.execute(
                "INSERT OR REPLACE INTO run_assets (domain, run_ts, host, ips, provider, asn, resolves, sources) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (domain, run_ts, host, ips, a.get("proveedor", ""), a.get("asn", ""), int(_resuelve(a)),
                 " ".join(str(f).replace(" ", "_") for f in a.get("fuentes") or [])))
            abiertos = set()
            for p in a.get("puertos_abiertos", []) or []:
                abiertos.add(p["puerto"])
                cur.execute(
                    "INSERT INTO asset_ports (host, port, service, first_seen, last_seen) VALUES (?,?,?,?,?) "
                    "ON CONFLICT(host, port) DO UPDATE SET last_seen=excluded.last_seen, service=excluded.service",
                    (host, p["puerto"], p.get("servicio", ""), run_ts, run_ts))
                cur.execute("INSERT OR REPLACE INTO run_ports (domain, run_ts, host, port, service) "
                            "VALUES (?,?,?,?,?)", (domain, run_ts, host, p["puerto"], p.get("servicio", "")))
            # Un puerto que hoy se ha mirado y está cerrado sale del acumulado. Si no se
            # ha mirado (--no-portscan, o el nombre no resuelve), ausencia de dato no es
            # «cerrado» y se queda.
            mirados = _puertos_mirados(a, set(barridos))
            if mirados:
                for (port,) in cur.execute("SELECT port FROM asset_ports WHERE host=?", (host,)).fetchall():
                    if port in mirados and port not in abiertos:
                        cur.execute("DELETE FROM asset_ports WHERE host=? AND port=?", (host, port))
        if barridos:
            cur.execute(
                "INSERT INTO scan_meta (domain, last_ports, last_run) VALUES (?,?,?) "
                "ON CONFLICT(domain) DO UPDATE SET last_ports=excluded.last_ports, last_run=excluded.last_run",
                (domain, texto_puertos, run_ts))
        self._recordar_vistos(cur, domain, run_ts, {*(inventario.get("nombres_en_certificados") or []), *(vistos or ())}
                              - set(hoy))
        self._podar(cur, domain)
        self.conn.commit()

    @staticmethod
    def _recordar_vistos(cur, domain: str, run_ts: str, nombres: Iterable[str]) -> None:
        """Nombres del dominio que hoy no se han inventariado (ver `known_hosts`). El que ya
        es un activo sale de la lista: su historia la lleva `assets`."""
        for n in nombres:
            n = str(n or "").strip().lower().rstrip(".")
            if n.endswith("." + domain) and "*" not in n:
                cur.execute("INSERT INTO nombres_vistos (host, domain, last_seen) VALUES (?,?,?) "
                            "ON CONFLICT(host) DO UPDATE SET last_seen=excluded.last_seen", (n, domain, run_ts))
        cur.execute("DELETE FROM nombres_vistos WHERE host IN (SELECT host FROM assets)")

    @staticmethod
    def _podar(cur, domain: str) -> None:
        """Deja las últimas MAX_FOTOS pasadas y, siempre, la última que barrió puertos."""
        todas = [r[0] for r in cur.execute(
            "SELECT run_ts FROM scan_runs WHERE domain=? ORDER BY run_ts DESC", (domain,)).fetchall()]
        con_puertos = [r[0] for r in cur.execute(
            "SELECT run_ts FROM scan_runs WHERE domain=? AND ports<>'' ORDER BY run_ts DESC LIMIT 2",
            (domain,)).fetchall()]
        for ts in todas[MAX_FOTOS:]:
            if ts in con_puertos:
                continue
            for tabla in ("scan_runs", "run_assets", "run_ports"):
                cur.execute(f"DELETE FROM {tabla} WHERE domain=? AND run_ts=?", (domain, ts))

    def sync(self, inventario: dict, run_ts: str, fuentes_caidas: Iterable[str] = (),
             sin_respuesta: Iterable[str] = ()) -> dict:
        """Calcula y confirma en un solo paso (para quien no genera un informe después)."""
        cambios = self.calcular(inventario, run_ts, fuentes_caidas, sin_respuesta)
        self.confirmar(inventario, run_ts, fuentes_caidas, sin_respuesta)
        return cambios


def _registrar_resumen(cambios: dict) -> None:
    if cambios.get("es_primer_escaneo"):
        log.info("   [*] Inventario: sin una pasada completa de otro día con la que comparar (línea base)")
        return
    rutina = sum(len(v) for v in (cambios.get("informativos") or {}).values())
    log.info("   [*] Inventario vs. %s: %d activo(s) nuevo(s), %d puerto(s) nuevo(s), %d puerto(s) cerrado(s)%s",
             str(cambios.get("referencia", ""))[:10], len(cambios["activos_nuevos"]),
             len(cambios["puertos_nuevos"]), len(cambios["puertos_cerrados"]),
             f" ({rutina} cambio(s) de rutina, solo en el JSON)" if rutina else "")


def calcular_cambios_activos(inventario: dict, output_dir: str, run_ts: str,
                             fuentes_caidas: Iterable[str] = (), sin_respuesta: Iterable[str] = ()) -> dict:
    """Qué ha cambiado en el inventario. NO graba nada en intel.db.

    Un fallo no se disfraza de «sin cambios»: devuelve status «error».
    """
    if not isinstance(inventario, dict) or not inventario.get("activos"):
        return {"status": "sin_datos"}
    try:
        with AssetStore(output_dir, solo_lectura=True) as store:
            cambios = store.calcular(inventario, run_ts, fuentes_caidas, sin_respuesta)
        _registrar_resumen(cambios)
        return cambios
    except Exception as e:  # noqa: BLE001
        log.warning("   [!] No se pudo comparar el inventario con intel.db: %s", e)
        return {"status": "error", "message": motivo_de_red(e, 200)}


def confirmar_activos(inventario: dict, output_dir: str, run_ts: str, fuentes_caidas: Iterable[str] = (),
                      sin_respuesta: Iterable[str] = (), vistos: Iterable[str] = ()) -> bool:
    """Graba el inventario como pasada completa. Llamar cuando el informe ya está escrito y
    con las mismas fuentes caídas y nombres sin respuesta que `calcular_cambios_activos`.
    `vistos`: los nombres que se conocieron después de hacer el inventario."""
    if not isinstance(inventario, dict) or not inventario.get("activos"):
        return False
    try:
        with AssetStore(output_dir) as store:
            store.confirmar(inventario, run_ts, fuentes_caidas, sin_respuesta, vistos)
        return True
    except Exception as e:  # noqa: BLE001
        log.warning("   [!] No se pudo guardar el inventario en intel.db (el próximo escaneo comparará "
                    "con uno anterior a este): %s", e)
        return False


def persist_assets(inventario: dict, output_dir: str, run_ts: str) -> dict:
    """Calcula y graba en un paso. Se conserva para quien no separe las dos cosas; un
    escaneo que escribe informe debe usar `calcular_cambios_activos` y, al final,
    `confirmar_activos`.

    Si SQLite fallara, el escaneo continúa: el inventario del día se genera
    igual, solo se pierde la comparación.
    """
    cambios = calcular_cambios_activos(inventario, output_dir, run_ts)
    if "status" not in cambios:
        confirmar_activos(inventario, output_dir, run_ts)
    return cambios


def primera_vez_puertos(output_dir: str) -> Dict[str, Dict[int, str]]:
    """{ip: {puerto: primera vez que se vio abierto}} según el acumulado. {} si no hay BD.

    Sirve para decir «abierto desde al menos el…» aunque el informe sea de una
    versión que no lo anotaba en cada puerto. La fecha se guarda por nombre: solo se le
    apunta a la IP si las fotos dicen que el nombre ha tenido esa misma desde entonces.
    """
    ruta = os.path.join(output_dir, DB_FILENAME)
    if not os.path.isfile(ruta):
        return {}
    out: Dict[str, Dict[int, str]] = {}
    try:
        conn = sqlite3.connect(f"file:{ruta}?mode=ro", uri=True, timeout=30)
        try:
            con_fotos = bool(conn.execute("SELECT 1 FROM sqlite_master WHERE name='run_assets'").fetchone())
            # Se cruzan aquí y no en la consulta: sin índice por nombre, con miles de ellos tardaba minutos.
            fotos: Dict[tuple, List[tuple]] = {}
            for dominio, host, cuando, suyas in conn.execute(
                    "SELECT domain, host, run_ts, ips FROM run_assets WHERE resolves=1 AND ips<>''") if con_fotos else ():
                fotos.setdefault((dominio, host), []).append((cuando, suyas))
            for dominio, host, ips, puerto, desde in conn.execute(
                    "SELECT a.domain, a.host, a.ips, p.port, p.first_seen FROM asset_ports p JOIN assets a ON a.host=p.host"):
                # Con varias IP no se sabe en cuál estaba abierto: no se afirma nada.
                direcciones = (ips or "").split()
                if len(direcciones) != 1:
                    continue
                suyas = fotos.get((dominio, host), [])
                if con_fotos and (not any(x == ips and t[:10] <= desde[:10] for t, x in suyas)
                                  or any(x != ips and t >= desde for t, x in suyas)):
                    continue
                d = out.setdefault(direcciones[0], {})
                if puerto not in d or desde < d[puerto]:
                    d[puerto] = desde
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.debug("   [!] No se pudo leer el histórico de puertos: %s", e)
    return out


def known_hosts(output_dir: str, domain: str, max_days: int = 120) -> list:
    """Nombres del dominio vistos en escaneos anteriores: los activos (`assets`) y los que
    se conocieron cuando su inventario ya estaba hecho (`nombres_vistos`).

    Los usa el descubrimiento como semilla: las fuentes pasivas no devuelven
    siempre lo mismo, y lo que ya se vio una vez no debe depender de que la
    fuente que lo conocía responda hoy. `max_days` descarta lo que lleva
    demasiado sin verse (0 = sin límite). Nunca lanza: sin BD devuelve [].
    """
    path = os.path.join(output_dir, DB_FILENAME)
    if not os.path.isfile(path):
        return []
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            filtro, params = "domain = ?", [domain]
            if max_days and max_days > 0:
                limite = datetime.datetime.now() - datetime.timedelta(days=max_days)
                filtro += " AND last_seen >= ?"
                params.append(limite.strftime("%Y-%m-%d %H:%M:%S"))
            tablas = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            # Una base anterior no tiene `nombres_vistos`.
            return sorted({r[0] for t in ("assets", "nombres_vistos") if t in tablas
                           for r in conn.execute(f"SELECT host FROM {t} WHERE {filtro}", params) if r[0]})
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.debug("   [!] No se pudo leer el histórico de activos: %s", e)
        return []
