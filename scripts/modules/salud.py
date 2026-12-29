#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Comprobación previa del equipo y copia de seguridad de la base histórica.

`comprobar()` responde, antes de empezar, a «¿va a salir bien este escaneo?»: disco
libre, versión de Python, dependencias (que estén y que no sean versiones con fallos
conocidos), claves configuradas, Tor, Docker y estado de `intel.db`. De las claves
solo se dice si están o no: nunca se lee ni se enseña su valor.

`copiar_intel()` hace la copia de `intel.db` con la API de copia de SQLite, que es
segura aunque otro proceso esté escribiendo (copiar el fichero a mano no lo es).

No hace ninguna petición a Internet.

    venv/bin/python -m scripts.modules.salud               # comprobación
    venv/bin/python -m scripts.modules.salud --copia       # además, copia de intel.db
"""

import argparse
import contextlib
import glob
import os
import re
import shutil
import socket
import sqlite3
import stat
import sys
import time
import urllib.request
from importlib import metadata
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .arranque import preparar
from .diagnostics import API_META, _docker_running
from .intel_store import DB_FILENAME, recuperar
from .utils import get_logger

log = get_logger()

RAIZ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PYTHON_MINIMO = (3, 11, 5)
GB = 1024 ** 3
DISCO_MINIMO_GB = 0.3        # por debajo no caben los informes de una pasada: no merece la pena empezar

BIEN, AVISO, ERROR = "bien", "aviso", "error"
CERROJO = ".escaneo.lock"

# Claves que no están en diagnostics.API_META y qué se pierde sin ellas.
_OTRAS_CLAVES = {
    "NETLAS_API_KEY": "Netlas", "BEVIGIL_API_KEY": "BeVigil", "NVD_API_KEY": "NVD (sin ella va mucho más lento)",
    "DNSDUMPSTER_API_KEY": "DNSdumpster", "INTELX_API_KEY": "Intelligence X", "HIBP_API_KEY": "Have I Been Pwned",
    "LEAKCHECK_API_KEY": "LeakCheck", "DEHASHED_API_KEY": "Dehashed", "PASTEBIN_API_KEY": "Pastebin Pro",
    "SOCRADAR_API_KEY": "SOCRadar", "TELEGRAM_API_ID": "Telegram (cliente)",
}


def _fila(que: str, estado: str, detalle: str, solucion: str = "") -> Dict:
    return {"que": que, "estado": estado, "detalle": detalle, "solucion": solucion}


def _numero(nombre: str, defecto: float) -> float:
    try:
        return float(os.getenv(nombre, "") or defecto)
    except ValueError:
        return defecto


# ============================================================
# Comprobaciones
# ============================================================
def disco(ruta: str) -> Dict:
    """Espacio libre donde se escriben los informes."""
    p = os.path.abspath(ruta)
    while not os.path.exists(p):             # outputs/ puede no existir todavía
        p = os.path.dirname(p)
    try:
        u = shutil.disk_usage(p)
    except OSError as e:
        return _fila("Disco", ERROR, f"no se puede medir: {type(e).__name__}")
    libre = u.free / GB
    # Sobre lo utilizable: en Linux hay un 5 % reservado que `total` cuenta y no está disponible.
    ocupado = round(100 * u.used / (u.used + u.free)) if u.used + u.free else 100
    texto = f"{libre:.1f} GB libres ({ocupado} % ocupado)".replace(".", ",")
    arreglo = "Mover a otro equipo los escaneos antiguos de outputs/ y revisar `docker system df`."
    if libre < DISCO_MINIMO_GB:
        return _fila("Disco", ERROR, texto + ": no caben los informes", arreglo)
    if libre < _numero("OSINT_DISCO_AVISO_GB", 3):
        return _fila("Disco", AVISO, texto, arreglo)
    return _fila("Disco", BIEN, texto)


def _version(texto: str) -> Tuple[int, ...]:
    m = re.match(r"\d+(?:\.\d+)*", texto or "")
    nums = [int(x) for x in m.group(0).split(".")] if m else [0]
    while len(nums) > 1 and nums[-1] == 0:   # 2.9 y 2.9.0 son la misma
        nums.pop()
    return tuple(nums)


def _requisitos(ruta: str) -> List[Tuple[str, str, bool]]:
    """[(paquete, mínimo, obligatorio)] de requirements.txt."""
    out, obligatorio = [], True
    with open(ruta, encoding="utf-8") as fh:
        for linea in fh:
            if linea.startswith("#") and "OPCIONALES" in linea:
                obligatorio = False
            m = re.match(r"([A-Za-z0-9_.-]+)\s*(?:\[[^\]]*\])?\s*[>=]=\s*([\d.]+)", linea)
            if m:
                out.append((m.group(1), m.group(2), obligatorio))
    return out


def dependencias(ruta: str = None) -> List[Dict]:
    ruta = ruta or os.path.join(RAIZ, "requirements.txt")
    arreglo = "venv/bin/python -m pip install --require-hashes -r requirements.lock.txt"
    try:
        requisitos = _requisitos(ruta)
    except OSError as e:
        return [_fila("Dependencias", AVISO, f"no se puede leer requirements.txt: {type(e).__name__}")]
    faltan, opcionales, viejas = [], [], []
    for nombre, minimo, obligatorio in requisitos:
        try:
            v = metadata.version(nombre)
        except metadata.PackageNotFoundError:
            (faltan if obligatorio else opcionales).append(nombre)
            continue
        if _version(v) < _version(minimo):
            viejas.append(f"{nombre} {v} (mínimo {minimo})")
    out = []
    if faltan:
        out.append(_fila("Dependencias", ERROR, "faltan: " + ", ".join(faltan), arreglo))
    if viejas:
        out.append(_fila("Dependencias", AVISO, "versiones antiguas, algunas con fallos de seguridad conocidos: "
                         + ", ".join(viejas), arreglo))
    if opcionales:
        out.append(_fila("Dependencias opcionales", AVISO, "faltan: " + ", ".join(opcionales), arreglo))
    return out or [_fila("Dependencias", BIEN, f"{len(requisitos)} comprobadas")]


def claves() -> List[Dict]:
    """Qué claves hay puestas. Solo presencia: jamás el valor ni su longitud."""
    todas = {v: m["name"] for m in API_META.values() for v in m["env"]}
    todas.update(_OTRAS_CLAVES)
    puestas = [n for v, n in todas.items() if os.getenv(v, "").strip()]
    faltan = [n for v, n in todas.items() if not os.getenv(v, "").strip()]
    out = [_fila("Claves de API", BIEN if puestas else AVISO,
                 f"{len(puestas)} de {len(todas)} configuradas"
                 + (f". Sin clave: {', '.join(sorted(faltan))}" if faltan else ""),
                 "" if puestas else "Rellenar .env (se parte de .env.example)")]
    env = os.path.join(RAIZ, ".env")
    try:
        modo = stat.S_IMODE(os.stat(env).st_mode)
        if modo & 0o077:
            out.append(_fila("Permisos de .env", AVISO, f"otros usuarios del equipo pueden leerlo (modo {modo:o})",
                             "chmod 600 .env"))
    except OSError:
        pass
    return out


def tor(host: str = "127.0.0.1", puerto: int = 9050) -> Dict:
    """Saludo SOCKS5 de verdad: un puerto abierto que no es Tor no vale."""
    arreglo = "sudo systemctl start tor  |  brew services start tor"
    try:
        with socket.create_connection((host, puerto), timeout=3) as s:
            s.settimeout(3)
            s.sendall(b"\x05\x01\x00")
            if s.recv(2)[:1] == b"\x05":
                return _fila("Tor", BIEN, f"responde en {host}:{puerto}")
        return _fila("Tor", AVISO, f"{host}:{puerto} está abierto pero no es un proxy SOCKS5", arreglo)
    except OSError:
        return _fila("Tor", AVISO, f"no responde en {host}:{puerto}; la dark web quedaría sin comprobar", arreglo)


def docker() -> Dict:
    if shutil.which("docker") is None:
        return _fila("Docker", AVISO, "no instalado: sin fingerprinting ni CVE de tecnologías", "Ver docs/GUIA.md")
    if not _docker_running():
        return _fila("Docker", AVISO, "instalado, pero este usuario no puede usarlo o está parado",
                     "sudo systemctl start docker, y que el usuario esté en el grupo docker")
    if not any(os.path.isdir(os.path.join(RAIZ, *p)) for p in (("scripts", "wappalyzer-next"), ("wappalyzer-next",))):
        return _fila("Docker", AVISO, "en marcha, pero falta scripts/wappalyzer-next", "Ver ./install.sh")
    return _fila("Docker", BIEN, "en marcha")


def base_historica(output_dir: str) -> Dict:
    """`intel.db` se abre en solo lectura y pasa la prueba de integridad de SQLite."""
    ruta = os.path.join(output_dir, DB_FILENAME)
    if not os.path.isfile(ruta):
        return _fila("intel.db", BIEN, "aún no existe (primer escaneo)")
    try:
        problema = _integridad(ruta)
    except sqlite3.OperationalError as e:
        if "locked" in str(e) or "busy" in str(e):
            return _fila("intel.db", AVISO, "en uso por otro proceso: no se ha podido comprobar")
        if "readonly" in str(e) and os.path.isfile(ruta + "-journal"):
            return _fila("intel.db", AVISO, "un corte dejó una escritura a medias; no está dañada",
                         "Se deshace sola al empezar la próxima pasada. No restaurar ninguna copia")
        problema = str(e)
    except sqlite3.Error as e:
        problema = str(e)
    if problema:
        return _fila("intel.db", ERROR, f"dañada ({problema[:80]})",
                     f"Restaurar la última copia de {os.path.join(output_dir, CARPETA_COPIAS)}/")
    ultima = _copias(_carpeta_copias(output_dir))[-1:]
    detalle = f"{os.path.getsize(ruta) / 1024 ** 2:.1f} MB, íntegra".replace(".", ",")
    if not ultima:
        return _fila("intel.db", AVISO, detalle + ", sin ninguna copia de seguridad",
                     "venv/bin/python -m scripts.modules.salud --copia")
    dias = int((time.time() - os.path.getmtime(ultima[0])) / 86400)
    return _fila("intel.db", BIEN, f"{detalle}, última copia hace {dias} día(s)")


def red_y_dns() -> List[Dict]:
    """Sin salida o con un DNS que miente, todo saldría vacío o al revés de como es."""
    from . import red
    if not red.activada():
        return [_fila("Red", AVISO, "sin comprobar (COMPROBAR_RED=0)")]
    if not red.hay_salida():
        return [_fila("Red", ERROR, "no hay salida a internet: no se llega a ninguna web de control",
                      "revisa la conexión, el cortafuegos o el portal de acceso (COMPROBAR_RED=0 se lo salta)")]
    filas, mal = [], red.dns_fiable()
    if mal:
        # Sin contestar puede ser un corte y se queda en aviso; si miente, no vale nada de lo que diga.
        filas.append(_fila("Red", ERROR if "no existen" in mal else AVISO, mal,
                           "prueba con otros servidores en DNS_SERVERS o desde otra red"))
    quien = red.inspectores()
    if quien:
        filas.append(_fila("Red", AVISO, f"esta red inspecciona el HTTPS (firma «{', '.join(quien)}»)",
                           "los certificados de los dominios no se podrán comprobar: mejor desde otra red"))
    proxy = urllib.request.getproxies()
    if not filas and any(proxy.get(p) for p in ("https", "http", "all")) and not any(v.salida for v in red._controles()):
        return [_fila("Red", AVISO, "sin comprobar: hay un proxy y no se llega a las webs de control sin él")]
    return filas or [_fila("Red", BIEN, "hay salida a internet y los certificados llegan sin tocar")]


def comprobar(output_dir: str = "outputs", con_tor: bool = True, con_docker: bool = True, con_red: bool = True) -> Dict:
    """Todas las comprobaciones. `bloquea` es True solo si no merece la pena empezar."""
    filas = [disco(output_dir)]
    if sys.version_info[:3] < PYTHON_MINIMO:
        filas.append(_fila("Python", AVISO, "%d.%d.%d" % sys.version_info[:3]
                           + ": no admite las versiones corregidas de dnspython y soupsieve",
                           "Python %d.%d.%d o superior" % PYTHON_MINIMO))
    filas += dependencias() + claves()
    if con_red:
        filas += red_y_dns()
    if con_tor:
        filas.append(tor())
    if con_docker:
        filas.append(docker())
    filas.append(base_historica(output_dir))
    peor = ERROR if any(f["estado"] == ERROR for f in filas) else (
        AVISO if any(f["estado"] == AVISO for f in filas) else BIEN)
    return {"estado": peor, "filas": filas,
            "bloquea": any(f["que"] in ("Disco", "Dependencias", "Red") and f["estado"] == ERROR for f in filas)}


def texto(res: Dict, solo_problemas: bool = False) -> str:
    marca = {BIEN: "[ok]", AVISO: "[aviso]", ERROR: "[ERROR]"}
    out = []
    for f in res["filas"]:
        if solo_problemas and f["estado"] == BIEN:
            continue
        out.append(f"{marca[f['estado']]:<8} {f['que']}: {f['detalle']}")
        if f["solucion"] and f["estado"] != BIEN:
            out.append(f"{'':<8}   → {f['solucion']}")
    return "\n".join(out)


@contextlib.contextmanager
def turno(output_dir: str):
    """True si esta es la única ejecución sobre la carpeta de salidas.

    Dos a la vez (la diaria de cron y un escaneo completo) se pisan ficheros, comparten
    la sesión de Telegram y gastan la misma cuota. El cerrojo lo suelta el sistema al
    morir el proceso, así que no deja un fichero que haya que borrar a mano.
    """
    try:
        import fcntl
    except ImportError:      # Windows: sin cerrojo
        yield True
        return
    os.makedirs(output_dir, exist_ok=True)
    with open(os.path.join(output_dir, CERROJO), "a+", encoding="utf-8") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        yield True


# ============================================================
# Copia de seguridad de intel.db
# ============================================================
CARPETA_COPIAS = "copias_intel"
_RE_COPIA = re.compile(r"^intel_\d{8}-\d{6}\.db$")


def _uri(ruta: str) -> str:
    return Path(os.path.abspath(ruta)).as_uri() + "?mode=ro"


def _integridad(ruta: str) -> str:
    """Cadena vacía si la base está bien; si no, el primer problema."""
    con = sqlite3.connect(_uri(ruta), uri=True, timeout=5)
    try:
        fila = con.execute("PRAGMA quick_check(1)").fetchone()
        return "" if fila and fila[0] == "ok" else str(fila[0] if fila else "sin respuesta")
    finally:
        con.close()


def _entidades(ruta: str) -> int:
    con = sqlite3.connect(_uri(ruta), uri=True, timeout=5)
    try:
        return int(con.execute("SELECT COUNT(*) FROM entities").fetchone()[0])
    except sqlite3.OperationalError:         # base sin esa tabla
        return 0
    finally:
        con.close()


def _carpeta_copias(output_dir: str) -> str:
    return os.getenv("INTEL_COPIA_DIR", "").strip() or os.path.join(output_dir, CARPETA_COPIAS)


def _copias(carpeta: str) -> List[str]:
    """Copias propias, de la más antigua a la más reciente (el nombre lleva la fecha)."""
    return sorted(r for r in glob.glob(os.path.join(glob.escape(carpeta), "intel_*.db"))
                  if _RE_COPIA.match(os.path.basename(r)))


def copiar_intel(output_dir: str, conservar: Optional[int] = None, limite_s: float = 60) -> Dict:
    """Copia `intel.db` a `outputs/copias_intel/` (o INTEL_COPIA_DIR) y retira las viejas.

    La copia se comprueba antes de darla por buena y solo entonces se borra nada. Si
    la base ha perdido más de la mitad de las entidades respecto a la copia anterior
    (se recreó vacía, se dañó), NO se retira ninguna: rotar en ese momento acabaría
    borrando justo las copias que hacen falta. Tampoco si la copia anterior no se
    puede leer: la nueva se guarda igual y se dice cuál es la dañada.
    """
    origen = os.path.join(output_dir, DB_FILENAME)
    if not os.path.isfile(origen):
        return {"status": "sin_base", "message": f"no existe {origen}"}
    if conservar is None:
        conservar = int(_numero("INTEL_COPIAS", 10))
    conservar = max(1, conservar)
    carpeta = _carpeta_copias(output_dir)
    tmp, danada = "", ""
    recuperar(output_dir)
    try:
        os.makedirs(carpeta, mode=0o700, exist_ok=True)
        tam = os.path.getsize(origen)
        if shutil.disk_usage(carpeta).free < tam * 2 + 50 * 1024 ** 2:
            return {"status": "error", "message": "sin espacio en disco para la copia"}
        previas = _copias(carpeta)
        destino = os.path.join(carpeta, time.strftime("intel_%Y%m%d-%H%M%S.db"))
        tmp = destino + f".{os.getpid()}.tmp"
        os.close(os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        limite = time.monotonic() + limite_s

        def _progreso(_estado, _quedan, _total):
            if time.monotonic() > limite:
                raise TimeoutError(f"la copia no terminó en {limite_s:.0f} s")

        con = sqlite3.connect(_uri(origen), uri=True, timeout=10)
        try:
            dst = sqlite3.connect(tmp)
            try:
                con.backup(dst, pages=500, progress=_progreso, sleep=0.05)
            finally:
                dst.close()
        finally:
            con.close()
        problema = _integridad(tmp)
        if problema:
            return {"status": "error", "message": f"la copia no pasa la prueba de integridad: {problema[:120]}"}
        ahora, antes = _entidades(tmp), 0
        try:
            antes = _entidades(previas[-1]) if previas else 0
        except sqlite3.DatabaseError:
            danada = previas[-1]
        os.replace(tmp, destino)
    except (OSError, sqlite3.Error, TimeoutError) as e:
        return {"status": "error", "message": f"{type(e).__name__}: {e}"}
    finally:
        if tmp and os.path.exists(tmp):
            os.unlink(tmp)
    res = {"status": "ok", "ruta": destino, "bytes": os.path.getsize(destino), "entidades": ahora, "borradas": 0,
           "mismo_disco": os.stat(carpeta).st_dev == os.stat(origen).st_dev, "aviso": ""}
    if danada:
        res["aviso"] = (f"la copia anterior de intel.db está dañada y se puede borrar a mano: {danada}. La de hoy está "
                        f"bien. No se ha borrado ninguna.")
        return res
    if antes and ahora < antes / 2:
        res["aviso"] = (f"intel.db tiene {ahora} entidades y la copia anterior {antes}: puede haberse perdido el "
                        f"histórico. No se ha borrado ninguna copia antigua.")
        return res
    for vieja in _copias(carpeta)[:-conservar]:
        try:
            os.unlink(vieja)
            res["borradas"] += 1
        except OSError:
            pass
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Comprobación previa del equipo")
    ap.add_argument("-o", "--output-dir", default=os.path.join(RAIZ, "outputs"))
    ap.add_argument("--copia", action="store_true", help="Copiar también intel.db")
    args = ap.parse_args(argv)
    try:
        preparar(os.path.join(RAIZ, ".env"))
    except ImportError:          # sin python-dotenv sigue: es quien dice qué dependencia falta
        pass
    codigo = 0
    if args.copia:
        c = copiar_intel(args.output_dir)
        if c["status"] == "ok":
            print(f"Copia de intel.db: {c['ruta']} ({c['entidades']} entidades)")
            if c["aviso"]:
                print(f"AVISO: {c['aviso']}")
            if c["mismo_disco"]:
                print("Está en el mismo disco que el original: no protege si se pierde el disco (INTEL_COPIA_DIR).")
        else:
            print(f"Copia de intel.db: {c['message']}")
            codigo = 1
    res = comprobar(args.output_dir)
    print(texto(res))
    return 1 if res["estado"] == ERROR else codigo


if __name__ == "__main__":
    sys.exit(main())
