#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Prototipo OSINT - Descubrimiento pasivo de activos + monitorización.

Modos de uso:
  Interactivo (pregunta el dominio y las fases):
      python main.py

  Automático / no interactivo (recomendado para escaneos en lote):
      python main.py -d ejemplo.com -y
      python main.py -d ejemplo.com --fingerprint --darkweb
      python main.py -f dominios.txt -y --no-active -t 60
      python main.py ejemplo.com --all --formats json,md -o resultados

Ejecuta `python main.py -h` para ver todas las opciones.
"""

import argparse
import contextlib
import glob
import json
import os
import re
import sys
import threading
import time

from dotenv import load_dotenv

from scripts.modules import estado, tiempos, ui
from scripts.modules.utils import (escribir_atomico, get_logger, is_valid_domain, ocultar_secretos,
                                   run_named_parallel, setup_logging)

load_dotenv()
log = get_logger()

CODIGOS_SALIDA = """Códigos de salida:
  0    terminado y con todos los informes escritos
  1    terminado, pero un dominio, una fase o un informe falló o no acabó a tiempo. Una
       fuente que no contesta no cuenta: sale en el informe como «sin comprobar»
  2    petición incorrecta (falta un fichero, un valor no vale)
  3    no se ha empezado: sin espacio en disco o sin dependencias
  4    no se ha empezado: hay otra ejecución en marcha sobre la misma carpeta
  130  interrumpido con Ctrl+C
Con --diario: 0 sin novedades, 10 hay novedades, 20 sin novedades pero con algo sin comprobar."""


def _entero(nombre: str, defecto: int) -> int:
    """Variable de entorno numérica. Vacía o mal escrita vale el valor por defecto."""
    try:
        return int(os.getenv(nombre, "") or defecto)
    except ValueError:
        return defecto


# ============================================================
# CLI
# ============================================================
def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="main.py",
        description="Prototipo OSINT - reconocimiento pasivo de activos, tecnologías, CVEs y dark web.",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=CODIGOS_SALIDA,
    )
    p.add_argument("domain", nargs="?", help="Dominio a analizar (también admite -d).")
    p.add_argument("-d", "--domain", dest="domain_opt", help="Dominio a analizar.")
    p.add_argument("-f", "--file", help="Archivo con una lista de dominios (uno por línea).")

    p.add_argument(
        "--fingerprint", action=argparse.BooleanOptionalAction, default=None,
        help="Activar/desactivar fingerprinting + CVEs (requiere Docker).",
    )
    p.add_argument(
        "--darkweb", action=argparse.BooleanOptionalAction, default=None,
        help="Activar/desactivar monitorización de exposición (brechas, Ahmia, pastes).",
    )
    p.add_argument(
        "--tor", action="store_true",
        help="Capa avanzada: crawling .onion vía Tor (requiere Tor en :9050). Desactivada por defecto.",
    )
    p.add_argument(
        "--socradar", action=argparse.BooleanOptionalAction, default=None,
        help="Inteligencia SOCRadar (ASM/activos, dark web, vulns, incidentes). "
             "Solo endpoints GRATIS por defecto. Requiere SOCRADAR_API_KEY y "
             "SOCRADAR_COMPANY_ID en .env.",
    )
    p.add_argument(
        "--socradar-credits", action="store_true",
        help="Permite que SOCRadar consuma créditos (Identity Intelligence). "
             "Respeta SOCRADAR_MAX_CREDITS (def: 10). Desactivado por defecto.",
    )
    p.add_argument(
        "--browser", action="store_true",
        help="Renderizar páginas con JS usando Firefox/Playwright (respaldo en dark web). "
             "Desactivado por defecto: consume RAM. Requiere 'playwright install firefox'.",
    )
    p.add_argument(
        "--pivot", action="store_true",
        help="Pivoting: tras la dark web, relanza la búsqueda con los IOCs encontrados "
             "(emails, credenciales, dominios/.onion relacionados). Añade tiempo.",
    )
    p.add_argument(
        "--inventario", action=argparse.BooleanOptionalAction, default=True,
        help="Inventario de activos clear web: resuelve TODOS los subdominios, clasifica "
             "dónde están alojados (AWS/Google/Azure/IONOS…) y barre sus puertos. "
             "Activado por defecto; --no-inventario lo omite.",
    )
    p.add_argument(
        "--port-profile", choices=("rapido", "estandar", "completo"), default="estandar",
        help="Puertos a barrer en el inventario: 'rapido' (5, solo comprobar que vive), "
             "'estandar' (79: web, administración, bases de datos y contenedores) o "
             "'completo' (todo el catálogo). Def: estandar.",
    )
    p.add_argument(
        "--no-portscan", action="store_true",
        help="Inventariar y clasificar el hosting SIN barrer puertos (solo DNS y ASN).",
    )
    p.add_argument(
        "--extra-ports", default="",
        help="Puertos adicionales a barrer, separados por comas (ej: 7443,9999).",
    )
    p.add_argument(
        "--zona", default=None, metavar="RUTA",
        help="Exportación de la zona DNS autoritativa del dominio (Route 53 consola/CLI, "
             "BIND o CSV). Sus registros entran en el inventario y se comprueban uno a uno. "
             "Si no se indica, se busca dns_zones/<dominio>.* (DNS_ZONE_DIR).",
    )
    p.add_argument(
        "--infra", default=None, metavar="RUTA",
        help="Fichero de infraestructura conocida (IPs de balanceadores prod/devel…). "
             "Def: infra_conocida.json (INFRA_CONOCIDA_FILE).",
    )
    p.add_argument(
        "--certs", action=argparse.BooleanOptionalAction, default=True,
        help="Comprobar el certificado TLS de cada activo que resuelve (caducidad, "
             "nombre cubierto, cadena). Activado por defecto; --no-certs lo omite.",
    )
    p.add_argument(
        "--higiene", action=argparse.BooleanOptionalAction, default=True,
        help="Generar el .txt de higiene DNS para Sistemas (BORRAR/ARREGLAR/REVISAR + "
             "cambios desde el inventario anterior + cruce con la zona). Activado por defecto.",
    )
    p.add_argument(
        "--higiene-base", metavar="RUTA", default="",
        help="Inventario contra el que comparar en la higiene DNS (JSON *_inventario_activos_*.json "
             "o carpeta de un escaneo). Por defecto, el último de OTRO día.",
    )
    p.add_argument(
        "--bevigil-credits", type=int, metavar="N", default=_entero("BEVIGIL_MAX_CREDITS", 4),
        help="Créditos de BeVigil que puede gastar ESTA ejecución por dominio (0 = solo caché; def. 4; "
             "el plan gratuito da 50/mes y cada llamada gasta 1).",
    )
    p.add_argument(
        "--netlas-requests", type=int, metavar="N", default=_entero("NETLAS_MAX_REQUESTS", 10),
        help="Peticiones a Netlas por dominio y ejecución (0 = solo caché; def. 10; plan Community 50/día).",
    )
    p.add_argument(
        "--vigilancia", metavar="RUTA", default=None,
        help="Lista de vigilancia (términos, correos, usuarios, IP, JA3 y dominios) que se busca en todas las "
             "capas de exposición y dark web. Def: vigilancia.json si existe (VIGILANCIA_FILE). Formato en "
             "vigilancia.example.json.",
    )
    p.add_argument("--no-vigilancia", action="store_true", help="No ejecutar la lista de vigilancia aunque exista.")
    p.add_argument(
        "--solo-vigilancia", action="store_true",
        help="Modo sin dominio: ejecuta SOLO la lista de vigilancia (con --tor y --pivot si se indican) y "
             "escribe outputs/vigilancia_<fecha>/.",
    )
    p.add_argument(
        "--fuentes", metavar="LISTA",
        help="Con --solo-vigilancia: consulta SOLO estas fuentes (separadas por comas) y conserva el resto de la "
             "última pasada del día. Valores: infostealers, telegram, buscadores_onion, foros, pastes, github, "
             "intelx, urlscan, leaksites.",
    )
    p.add_argument(
        "--sin-cache", action="store_true",
        help="Lista de vigilancia y comprobación de correos: no reutilizar nada de lo consultado hoy; se vuelve a "
             "preguntar a todas las fuentes (gasta cuota).",
    )
    p.add_argument(
        "--reintentar", action="store_true",
        help="Con --solo-vigilancia: relanza solo las fuentes que en la última pasada del día quedaron a medias "
             "o con error, y conserva el resto.",
    )
    p.add_argument(
        "--emails-file", metavar="RUTA",
        help="Modo sin dominio: comprueba una lista de correos (CSV o uno por línea) contra infostealers, "
             "brechas y dark web. Salida por correo: comprometido, tipo, fuente, fecha y si es anterior a "
             "--fecha-corte. Escribe outputs/correos_<fecha>/.",
    )
    p.add_argument("--fecha-corte", metavar="DD/MM/AAAA",
                   help="Fecha de corte para --emails-file (p. ej. la del incidente): cada hallazgo se marca "
                        "como anterior o posterior.")
    p.add_argument(
        "--diario", action="store_true",
        help="Comprobación diaria ligera (pocos minutos): lista de vigilancia, infostealers por URL de acceso, "
             "Telegram y reputación de las IP propias. Dominios de -d/-f o de targets.txt. Sale con 0 si no hay "
             "novedades, 10 si las hay y 20 si no hay pero algo quedó sin comprobar. Escribe outputs/diario_<fecha>/.",
    )
    p.add_argument(
        "--reanudar", metavar="CARPETA",
        help="Escribe el informe de un escaneo que se cortó, con lo que ya había recogido en su carpeta "
             "(outputs/<dominio>_<fecha>/). No repite fases: las que faltan salen como no comprobadas. "
             "Solo con datos de las últimas 24 horas.",
    )
    p.add_argument("--no-active", action="store_true", help="Omitir verificación ICMP/TCP de hosts.")
    p.add_argument("--no-diff", action="store_true", help="No comparar con el escaneo anterior (modo monitorización).")
    p.add_argument("--all", action="store_true", help="Ejecutar todas las fases (fingerprint + darkweb).")
    p.add_argument(
        "--heal-onions", action="store_true",
        help="Modo mantenimiento (sin dominio): sondea los .onion caídos y PROPONE "
             "reemplazos frescos verificados por Tor en darkweb_onions.suggested.json. Requiere Tor.",
    )
    p.add_argument(
        "--heal-onions-apply", action="store_true",
        help="Como --heal-onions pero FUSIONA los reemplazos verificados en "
             "darkweb_onions.json (hace copia .bak-<fecha> antes). Úsalo solo si confías en las propuestas.",
    )
    p.add_argument(
        "--telegram-setup", action="store_true",
        help="Modo configuración (sin dominio): inicia sesión UNA vez en la API de "
             "cliente de Telegram (MTProto/Telethon) con el teléfono de TELEGRAM_PHONE. "
             "Pide el código que llega a la app y la contraseña 2FA si la hay. "
             "Requiere TELEGRAM_API_ID / TELEGRAM_API_HASH en .env.",
    )
    p.add_argument(
        "--shodan-compare", action="store_true",
        help="Modo comparación de claves Shodan: analiza los dominios con la clave "
             "antigua (SHODAN_API_KEY) y con la nueva (SHODAN_COMPARE_KEY en .env) y genera "
             "un informe lado a lado. Si no se pasa dominio, usa los de targets.txt.",
    )
    p.add_argument(
        "--shodan-budget", type=int, default=15,
        help="Tope de créditos Shodan por clave y dominio en --shodan-compare (def: 15).",
    )
    p.add_argument(
        "-y", "--yes", action="store_true",
        help="Modo no interactivo: no pregunta nada y usa los flags/valores por defecto.",
    )

    p.add_argument("-o", "--output-dir", default="outputs", help="Carpeta de salida (def: outputs).")
    p.add_argument("-t", "--threads", type=int, default=30, help="Hilos de concurrencia (def: 30).")
    p.add_argument("--formats", default="json,csv,md,html", help="Formatos de informe: json,csv,md,html (def: todos).")
    p.add_argument("--max-fp-urls", type=int, default=25, help="Máx. URLs a analizar en fingerprinting (def: 25).")

    g = p.add_mutually_exclusive_group()
    g.add_argument("-q", "--quiet", action="store_true", help="Salida mínima (solo avisos/errores).")
    g.add_argument("-v", "--verbose", action="store_true", help="Salida detallada (debug).")
    return p.parse_args(argv)


class PeticionIncorrecta(Exception):
    """Lo que se ha pedido no se puede hacer: se dice y se sale con el código 2."""


def collect_domains(args) -> list:
    """Reúne y valida la lista de dominios desde -d, posicional y/o -f.

    Un fichero de -f que no se puede leer lanza: seguir con los demás dominios (o con
    targets.txt) dejaría sin mirar justo los que se han pedido."""
    domains = []
    for d in (args.domain, args.domain_opt):
        if d:
            domains.append(d.strip().lower())
    if args.file:
        try:
            with open(args.file, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip().lower()
                    if line and not line.startswith("#"):
                        domains.append(line)
        except (OSError, UnicodeDecodeError) as e:
            raise PeticionIncorrecta(f"No se pudo leer {args.file}: {_motivo(e)}") from e

    # Modo interactivo si no se pasó ningún dominio y hay terminal
    if not domains and sys.stdin.isatty() and not args.yes:
        while True:
            d = input("   ▶ Introduce el dominio a analizar (ej: google.com): ").strip().lower()
            if d and is_valid_domain(d):
                domains.append(d)
                break
            print("   ⚠️  Dominio no válido. Inténtalo de nuevo.")

    # Validar y deduplicar conservando el orden
    seen, valid = set(), []
    for d in domains:
        if d in seen:
            continue
        seen.add(d)
        if is_valid_domain(d):
            valid.append(d)
        else:
            log.warning(f"[!] Dominio ignorado (formato inválido): {d}")
    return valid


def decide_phase(flag, interactive, prompt, default=False) -> bool:
    """Resuelve si una fase opcional debe ejecutarse según flags / modo interactivo."""
    if flag is not None:
        return flag
    if interactive:
        return input(prompt).strip().lower() in ("s", "y", "si", "yes")
    return default


# ============================================================
# UTILIDADES DEL ESCANEO
# ============================================================
class FaseAgotada(Exception):
    """Una fase no terminó dentro de su límite; su hilo queda abandonado."""


# Límite de reloj de cada fase en segundos. Son topes de seguridad, no el tiempo
# previsto: las fuentes ya llevan presupuestos propios más cortos. Se cambian con
# FASE_<NOMBRE>_MAX_S en .env; 0 = sin límite.
LIMITES = {"DESCUBRIMIENTO": 2400, "EXTERNAS": 600, "INVENTARIO": 3600, "HIGIENE": 600,
           "THREAT": 900, "PARALELO": 1800}
RECOGIDO = ".recogido.json"          # lo recogido de un dominio hasta que se escriben sus informes
REANUDAR_MAX_H = 24
# Lo que se dice en el informe de un dominio de DOMINIOS_LIGEROS, para que nadie lea «sin
# hallazgos» como «comprobado todo».
MODO_LIGERO = ("modo ligero: solo se han mirado los nombres ya conocidos, sus certificados, sus puertos y los "
               "infostealers. No se han buscado nombres nuevos, tecnologías, vulnerabilidades, reputación ni dark web")
NO_EN_LIGERO = "modo ligero: no se mira en este dominio"


def _limite(fase: str) -> float:
    return float(_entero(f"FASE_{fase}_MAX_S", LIMITES[fase])) or None


def _limpio(e) -> str:
    """Texto ajeno (excepciones, respuestas) apto para la consola: sin claves y sin
    que un corchete se interprete como formato y tumbe la línea."""
    t = ocultar_secretos(e)[:300]
    if ui.enabled():
        from rich.markup import escape
        t = escape(t)
    return t


def _motivo(e) -> str:
    return ocultar_secretos(e)[:300] or type(e).__name__


def _sin_datos(motivo: str, **mas) -> dict:
    """Resultado de algo que se pidió y no se pudo hacer. Nunca es un cero."""
    return {"status": "error", "message": motivo,
            "consulta": estado.consulta(estado.NO_COMPROBADO, motivo), **mas}


def _omitido(motivo: str) -> dict:
    """Resultado de algo que no se pidió. Tampoco es un cero."""
    return {"status": "skipped", "message": motivo, "consulta": estado.consulta(estado.OMITIDO, motivo)}


def _acotada(fn, segundos):
    """fn() con límite de reloj. Al agotarse lanza FaseAgotada y deja el hilo atrás:
    vale más seguir con lo que haya que perder el escaneo entero esperando."""
    if not segundos:
        return fn()
    caja: dict = {}

    def _correr():
        try:
            caja["valor"] = fn()
        except BaseException as e:  # noqa: BLE001
            caja["error"] = e

    hilo = threading.Thread(target=_correr, daemon=True, name=getattr(fn, "__name__", "fase"))
    hilo.start()
    hilo.join(segundos)
    if hilo.is_alive():
        raise FaseAgotada(f"no terminó en {tiempos.duracion(segundos)}")
    if "error" in caja:
        raise caja["error"]
    return caja["valor"]


def _medida(nombre: str, dominio: str, fase: str, fn):
    """`fn` cronometrada y con el límite de su fase."""
    limite = _limite(fase)
    with tiempos.fase(nombre, dominio, limite) as f:
        try:
            return _acotada(fn, limite)
        except FaseAgotada as e:
            f.agotada(str(e))
            raise


# Cómo dicen las fuentes que las cortó su propio tope de tiempo.
_RE_SIN_TIEMPO = re.compile(r"agotó (?:el|su) t(?:iempo|ope)|excedió el presupuesto|no terminó (?:en \d|a tiempo)", re.I)


def _sin_tiempo(bloques: dict) -> str:
    """Qué partes de una fase agotaron su tiempo, según ellas mismas («» si ninguna). La fase
    termina con normalidad, así que el cronómetro solo lo sabe si se le dice."""
    fuera = []
    for nombre, b in bloques.items():
        if not isinstance(b, dict):
            continue
        motivo = f"{estado.leer(b).get('motivo') or ''} {b.get('message') or ''}"
        if b.get("status") == "timeout" or _RE_SIN_TIEMPO.search(motivo):
            fuera.append(nombre)
    return ", ".join(fuera)


def _dominios_env(nombre: str) -> list:
    """Dominios válidos de una variable de .env, separados por comas."""
    return [d.strip().lower() for d in os.getenv(nombre, "").replace(";", ",").split(",") if is_valid_domain(d.strip())]


def _es_de(nombre, dominio: str) -> bool:
    """¿Es el dominio o un subdominio suyo? Con un simple endswith, «miejemplo.com»
    pasaría por ser de «ejemplo.com»."""
    n = str(nombre or "").strip().lower().rstrip(".")
    return n == dominio or n.endswith("." + dominio)


def _correos_env() -> list:
    return [e.strip() for e in os.getenv("MONITOR_EMAILS", "").replace(";", ",").split(",") if e.strip()]


def _leer_lista(ruta: str) -> list:
    """Dominios de un fichero, uno por línea. [] si no se puede leer."""
    try:
        with open(ruta, encoding="utf-8") as fh:
            return [l.strip().lower() for l in fh if l.strip() and not l.strip().startswith("#")]
    except OSError:
        return []


class _AlRecorrer:
    """Lista de nombres que se pide al recorrerla, no al crearla.

    La búsqueda en GitHub tarda minutos y el descubrimiento solo necesita esos nombres
    en su segunda pasada: así empieza sin esperarla.
    """

    def __init__(self, leer):
        self._leer = leer

    def __iter__(self):
        return iter(self._leer())


# Segundos que se insiste con las consultas por dominio que topan con el límite del
# servicio: al empezar (los correos aún no han gastado nada) y antes de los informes.
ESPERA_DOMINIOS_INICIO, ESPERA_DOMINIOS_FINAL = 45, 180


class Lote:
    """Lo que comparten todos los dominios de una ejecución."""

    def __init__(self, args, dominios):
        self.args = args
        self.dominios = list(dominios)
        self.fallos: list = []           # lo que obliga a salir con código 1
        self.avisos: list = []
        self.incompletas: list = []
        self.vigilancia = None           # _VigilanciaEnMarcha, si hay lista
        self.vigilados = sorted({d for d in [*self.dominios, *_leer_lista("targets.txt"),
                                             *(_leer_lista(args.file) if args.file else [])] if is_valid_domain(d)})
        # Dominios secundarios que se miran por encima. Apagado si no se configura.
        self.ligeros = set(_dominios_env("DOMINIOS_LIGEROS"))
        # Otros dominios de la organización: los del mismo lote, los de DOMINIOS_PROPIOS
        # (.env) y los de targets.txt (la lista habitual). Una redirección hacia ellos es
        # una migración, no un salto a un dominio ajeno.
        self.propios = sorted({*self.vigilados, *_dominios_env("DOMINIOS_PROPIOS"), *self.ligeros})
        self.github = None
        self._codigo = None
        self._nombres = None
        self._github_hasta = 0.0
        self._cierre = threading.Lock()
        self._dicho: set = set()
        self._por_dominio = None         # exposure.DominiosPrimero, si se pide la fase de exposición

    def decir_una_vez(self, texto: str) -> None:
        if texto not in self._dicho:
            self._dicho.add(texto)
            ui.warn(texto)

    @property
    def por_dominio(self):
        if self._por_dominio is None:
            from scripts.modules.exposure import DominiosPrimero
            self._por_dominio = DominiosPrimero(self.dominios)
        return self._por_dominio

    def preguntar_dominios(self, espera: float) -> None:
        """Consultas por dominio de las fuentes que comparten cuota con los correos."""
        try:
            if not self.por_dominio.pendientes():
                return
            with tiempos.fase("infostealers y brechas por dominio"):
                with ui.progress_status(f"Consultas por dominio, antes que los correos (como mucho "
                                        f"{tiempos.duracion(espera)} de espera)…"):
                    faltan = self.por_dominio.preguntar(espera)
            if faltan:
                ui.warn("Sin respuesta todavía a la consulta por dominio: " + ", ".join(f"{d} ({f})" for f, d in faltan))
        except Exception as e:  # noqa: BLE001
            ui.warn(f"Consultas por dominio: {_limpio(e)}")

    def lanzar_github(self) -> None:
        """Búsqueda de nombres propios en el código de la organización, en un hilo
        (opt-in: GITHUB_TOKEN + GITHUB_ORG)."""
        try:
            from scripts.modules.github_org import en_segundo_plano
            self.github = en_segundo_plano(self.propios)
        except Exception as e:  # noqa: BLE001
            ui.warn(f"GitHub: no disponible: {_limpio(e)}")
        if os.getenv("CODIGO_ORG_AUTO", "0").strip().lower() in ("1", "true", "si", "sí"):
            try:
                from scripts.modules.codigo_org import actualizar_en_segundo_plano
                actualizar_en_segundo_plano(self.propios)      # se aprovecha en el escaneo siguiente
            except Exception as e:  # noqa: BLE001
                ui.warn(f"Lectura del código de la organización: {_limpio(e)}")

    @property
    def codigo(self) -> dict:
        """Última lectura completa del código (scripts/leer_codigo_org.py) o {}."""
        with self._cierre:
            if self._codigo is None:
                try:
                    from scripts.modules.codigo_org import CodigoOrg
                    self._codigo = CodigoOrg().cargar() or {}
                except Exception as e:  # noqa: BLE001
                    log.warning(f"[!] Lectura guardada del código: {_motivo(e)}")
                    self._codigo = {}
            return self._codigo

    def nombres_del_codigo(self, espera: float = 600) -> dict:
        """{dominio: {nombre: [repo:ruta]}}: lo que encuentra el buscador de GitHub más
        la lectura completa, que ve nombres que el buscador no indexa. Solo son
        candidatos: al inventario entran los que resuelven."""
        with self._cierre:
            if self._nombres is not None:
                return self._nombres
        leido = self.codigo.get("hosts") or {}
        out: dict = {}
        # Se mira ANTES de pedir la lista: si acaba mientras tanto, la de ahora está a medias y
        # guardarla dejaría sin los nombres de GitHub a los dominios que quedan.
        completa = self.github is None or self.github.terminado or not self.github.gh.enabled
        if self.github is not None:
            # Copia: se le añaden nombres y el original es la caché de GitHub.
            # La espera es una para todo el lote: si GitHub no contesta, no se paga cada vez.
            if espera and not self._github_hasta:
                self._github_hasta = time.monotonic() + espera
            espera = min(espera, max(0.0, self._github_hasta - time.monotonic()))
            out = {d: dict(h) for d, h in (self.github.resultado(espera) or {}).items()}
        for d in self.propios:
            for h, sitios in leido.items():
                if _es_de(h, d):
                    out.setdefault(d, {}).setdefault(h, sitios)
        if completa:
            with self._cierre:
                self._nombres = out
        return out

    def github_consulta(self, dominio: str) -> dict:
        if self.github is None:
            return estado.consulta(estado.NO_COMPROBADO, "no se pudo iniciar la búsqueda en GitHub")
        return self.github.consulta(dominio)


def _foto(fn):
    """fn() sobre datos que un hilo abandonado puede estar cambiando todavía."""
    for _ in range(20):
        try:
            return fn()
        except RuntimeError:         # «changed size during iteration»
            time.sleep(0.01)
    return fn()


def _refrescar(rec: dict, discovery) -> None:
    d = rec["discovery"]
    d["subdomains"] = _foto(lambda: sorted(discovery.subdomains))
    d["total_subdomains"] = len(d["subdomains"])
    d["subdomain_sources"] = _foto(lambda: {k: sorted(v) for k, v in discovery.sources.items()})


def _guardar_recogido(rec: dict) -> None:
    """Deja en disco lo recogido hasta ahora, para `--reanudar`. No lleva el nombre de
    un informe a propósito: nada debe tomarlo por un escaneo terminado."""
    try:
        escribir_atomico(os.path.join(rec["scan_dir"], RECOGIDO),
                         _foto(lambda: json.dumps(rec, ensure_ascii=False, default=str)))
    except Exception as e:  # noqa: BLE001
        log.warning(f"[!] No se pudo guardar lo recogido de {rec['domain']} (sin --reanudar): {_motivo(e)}")


# ============================================================
# RECOGER: todo lo que pregunta a la red sobre un dominio
# ============================================================
def nuevo_registro(domain: str, args, pedidas: dict) -> dict:
    """Identidad del escaneo: slug del dominio y sellos de tiempo.

    Dos formatos a propósito:
      · run_ts  → ISO ordenable, para la BD/persistencia (intel.db) y el JSON.
      · stamp   → europeo (día-mes-año) para los NOMBRES de archivo y la carpeta, más
                  legible para una persona.
    Cada escaneo va en su propia subcarpeta: outputs/<dominio>_<dd-mm-aaaa_HHhMM>/
    (intel.db y los logs siguen en la raíz de outputs/, son acumulativos).
    """
    ahora = time.localtime()
    slug = domain.replace(".", "_")
    stamp = time.strftime("%d-%m-%Y_%Hh%M", ahora)
    scan_dir = os.path.join(args.output_dir, f"{slug}_{stamp}")
    os.makedirs(scan_dir, exist_ok=True)
    return {"domain": domain, "slug": slug, "stamp": stamp, "run_ts": time.strftime("%Y-%m-%d %H:%M:%S", ahora),
            "scan_dir": scan_dir, "pedidas": pedidas, "discovery": {}, "threat_intel": {}, "incompleto": "",
            "problemas": [], "completo": False, "solape": False, "segundos": 0.0, "fases": [], "ligero": False}


def recoger(rec: dict, args, lote: Lote) -> None:
    """Fases 1 a 4 de un dominio. Va dejando todo en `rec`; un fallo en una fase no
    borra lo que consiguieron las anteriores."""
    ini = time.monotonic()
    try:
        discovery, ctx = _fase_descubrimiento(rec, args, lote)
        _guardar_recogido(rec)
        _fase_inventario(rec, args, lote, discovery, ctx)
        _guardar_recogido(rec)
        if rec.get("ligero"):
            _resto_ligero(rec, args, lote)
        else:
            _fase_threat(rec, args, discovery)
            _guardar_recogido(rec)
            _fases_en_paralelo(rec, args, lote, discovery)
        rec["completo"] = True
    except Exception as e:  # noqa: BLE001
        if not rec["discovery"]:
            raise
        rec["problemas"].append(_motivo(e))
        ui.error(f"{rec['domain']}: el escaneo se ha cortado ({_limpio(e)}). Se informa de lo recogido hasta ahora.")
        log.debug("detalle", exc_info=True)
    finally:
        rec["segundos"] += time.monotonic() - ini
        rec["fases"] += [f for f in tiempos.resumen()["fases"] if f.get("dominio") == rec["domain"]]
        if rec["discovery"]:
            _guardar_recogido(rec)


def _fase_descubrimiento(rec: dict, args, lote: Lote):
    domain, ligero = rec["domain"], bool(rec.get("ligero"))
    ui.phase("FASE 1", "DESCUBRIMIENTO DE ACTIVOS" + (" (MODO LIGERO)" if ligero else ""),
             "Solo los nombres ya conocidos" if ligero else
             "Subdominios (CT, DNS pasivo, fuerza bruta DNS…) · DNS · WHOIS · actividad ICMP/TCP")
    # Semillas del descubrimiento. Se cargan ANTES de lanzarlo para que la
    # segunda pasada (plantillas, permutaciones, cruce) trabaje con todo lo
    # que ya se sabe y para que estos nombres pasen la comprobación de actividad:
    #   · zona DNS autoritativa y listas internas → entran tal cual
    #   · histórico de intel.db → solo lo que siga resolviendo
    #   · nombres de los dominios hermanos → sus etiquetas se prueban aquí
    from scripts.modules.discovery import PassiveDiscovery
    from scripts.modules.dns_zone import (actualizar_zona_route53, find_zone_file, load_zone, load_known_infra,
                                          find_host_lists, load_host_list)
    from scripts.modules.intel_store import known_hosts

    varios = len(lote.dominios) > 1
    # Con ROUTE53_ZONAS=1 baja la zona real y la deja en dns_zones/, donde la encuentra
    # find_zone_file por ser la más reciente. Sin esa variable no conecta con nadie.
    route53 = None
    if not args.zona or varios:
        try:
            route53 = actualizar_zona_route53(domain)
        except Exception as e:  # noqa: BLE001
            route53 = {"consulta": estado.consulta(estado.NO_COMPROBADO, _motivo(e)), "ruta": "", "registros": 0}
        if route53["consulta"]["estado"] in (estado.NO_COMPROBADO, estado.PARCIAL):
            ui.warn(f"Route 53: {_limpio(estado.texto(route53))}; se usa la zona exportada que haya")
    zone = None
    ruta_zona = args.zona if (args.zona and not varios) else find_zone_file(domain)
    if args.zona and varios and not ruta_zona:
        ui.warn(f"--zona solo se aplica a un dominio; con varios se busca dns_zones/<dominio>.* "
                f"(no encontrado para {domain}).")
    semillas: dict = {}
    nombres_zona: list = []
    if ruta_zona:
        zone = load_zone(ruta_zona, domain)
        if zone:
            nombres_zona = zone.hosts() + zone.mail_hosts()
            semillas["zona_dns"] = nombres_zona
    listas_internas = []
    for ruta_lista in find_host_lists(domain):
        nombres_lista = load_host_list(ruta_lista, domain)
        if nombres_lista:
            listas_internas.append((ruta_lista, nombres_lista))
            semillas.setdefault("lista_interna", []).extend(nombres_lista)
    hist_dias = _entero("HISTORICO_DIAS", 120)
    historico = known_hosts(args.output_dir, domain, hist_dias)
    hermanos: dict = {}
    for otro in lote.propios:
        if otro == domain or ligero:         # sus etiquetas serían nombres por adivinar
            continue
        fijos = list(known_hosts(args.output_dir, otro, hist_dias))
        for ruta_lista in find_host_lists(otro):
            fijos += load_host_list(ruta_lista, otro)
        hermanos[otro] = _AlRecorrer(
            lambda o=otro, f=tuple(fijos): sorted({*f, *lote.nombres_del_codigo().get(o, {})}))
    log.info(f"[*] Semillas: {len(nombres_zona)} de la zona DNS, "
             f"{len(semillas.get('lista_interna', []))} de listas internas, {len(historico)} del histórico, "
             f"dominios hermanos: {', '.join(sorted(hermanos)) or 'ninguno'}")

    # Un dominio ligero no espera a GitHub: usa lo que haya, y la cobertura dice si faltaba.
    espera_codigo = {"espera": 0} if ligero else {}
    discovery = PassiveDiscovery(domain, threads=args.threads, semillas=semillas,
                                 historico=historico, hermanos=hermanos,
                                 codigo=_AlRecorrer(lambda: list(lote.nombres_del_codigo(**espera_codigo).get(domain, {}))),
                                 output_dir=args.output_dir)
    try:
        rec["discovery"] = _medida("descubrimiento", domain, "DESCUBRIMIENTO",
                                   (lambda: discovery.run_ligero("modo ligero: solo los nombres ya conocidos")) if ligero else
                                   lambda: discovery.run_all(verificar_actividad=not args.no_active))
    except Exception as e:  # noqa: BLE001
        # Se sigue con los nombres que ya se tenían: los del histórico vuelven a pasar
        # por el DNS en el inventario. `incompleto` impide que lo que hoy no se ha
        # buscado salga como desaparecido.
        motivo = f"el descubrimiento {_motivo(e)}" if isinstance(e, FaseAgotada) else f"el descubrimiento falló: {_motivo(e)}"
        rec["incompleto"] = motivo
        rec["problemas"].append(motivo)
        ui.error(f"{domain}: {_limpio(motivo)}. Se sigue con los nombres ya conocidos; hoy no se informa de bajas.")
        discovery.add_subdomains_from_list(nombres_zona, source="zona_dns")
        discovery.add_subdomains_from_list(semillas.get("lista_interna", []), source="lista_interna")
        discovery.add_subdomains_from_list(historico, source="historico")
        rec["discovery"] = {
            "domain": domain, "consulta": estado.consulta(estado.PARCIAL, motivo),
            "source_status": {**_foto(lambda: dict(discovery.source_status)), "descubrimiento": motivo},
            "source_counts": _foto(lambda: dict(discovery.source_counts)),
            "dns_records": _foto(lambda: dict(discovery.dns_records)), "activos": {}}
        _refrescar(rec, discovery)
    dr = rec["discovery"]
    if route53 is not None:
        dr["route53"] = route53

    def _solo_de(fuente: str, nombres) -> int:
        """Cuántos de esos nombres no los conoce ninguna otra fuente."""
        return sum(1 for n in set(nombres) if discovery.sources.get(n) == {fuente})

    if ligero:
        dr["modo_ligero"] = MODO_LIGERO
        dr["bevigil"], dr["netlas"], netlas_cli = _omitido(NO_EN_LIGERO), _omitido(NO_EN_LIGERO), None
    else:
        netlas_cli = _fuentes_externas(rec, args, lote, discovery)

    # --- Fuente de verdad interna: zona DNS autoritativa + listas ---
    # Lo que se ve desde fuera (CT, DNS pasivo…) es una aproximación; la
    # exportación de la zona es la lista EXACTA de registros. Sus nombres ya
    # entraron como semilla (fuentes 'zona_dns' y 'lista_interna'); aquí solo
    # se informa de cuántos aporta cada una que nadie más conocía.
    if zone:
        nuevos = _solo_de("zona_dns", nombres_zona)
        ui.info(f"[dim]Zona DNS:[/] {zone.summary()['total_registros']} registros, "
                f"{len(nombres_zona)} nombres con destino → [bold]{nuevos}[/] que ninguna otra fuente conocía"
                if ui.enabled() else
                f"[*] Zona DNS: {len(nombres_zona)} nombres, {nuevos} que ninguna otra fuente conocía")
        dr["zona_dns"] = zone.summary()
    for ruta_lista, nombres_lista in listas_internas:
        log.info(f"[+] Lista interna {os.path.basename(ruta_lista)}: {len(nombres_lista)} nombres, "
                 f"{_solo_de('lista_interna', nombres_lista)} que ninguna otra fuente conocía")

    _anotar_codigo(rec, lote, discovery, _solo_de)
    infra = load_known_infra(args.infra)
    if infra:
        dr["infra_conocida"] = infra.summary()
    return discovery, {"zone": zone, "infra": infra, "netlas": netlas_cli}


def _anotar_codigo(rec: dict, lote: Lote, discovery, solo_de) -> None:
    """De dónde sale cada nombre del código (repo:ruta), para poder ir a mirarlo."""
    domain, dr = rec["domain"], rec["discovery"]
    gh = lote.github
    if gh is not None and gh.gh.enabled:
        dr["github_consulta"] = lote.github_consulta(domain)
        if gh.error or gh.aviso:
            lote.decir_una_vez(f"GitHub ({_limpio(gh.gh.org)}): {_limpio(gh.error or gh.aviso)}")
        elif gh.terminado:
            r = gh.gh.resumen(domain)
            log.info(f"[*] GitHub ({gh.gh.org}): {r['nombres']} nombres de {domain} en {r['ficheros']} ficheros de "
                     f"código" + (" (caché)" if gh.gh.desde_cache else ""))
    nombres = lote.nombres_del_codigo(espera=0).get(domain)
    if not nombres:
        return
    de_codigo = [n for n, f in dr["subdomain_sources"].items() if "github_org" in f]
    sin_resolver = dr.get("github_org_sin_resolver", [])
    log.info(f"[+] Código de la organización: {len(de_codigo)} nombres vivos, "
             f"{solo_de('github_org', de_codigo)} que ninguna otra fuente conocía; "
             f"{len(sin_resolver)} declarados que no resuelven")
    dr["github_org"] = {
        "org": gh.gh.org if gh is not None else os.getenv("GITHUB_ORG", ""),
        "origen": {n: list(nombres[n])[:5] for n in sorted(de_codigo) if n in nombres},
        "sin_resolver": {n: list(nombres.get(n, []))[:5] for n in sin_resolver},
    }


def _fuentes_externas(rec: dict, args, lote: Lote, discovery):
    """Apps móviles (BeVigil) y servicios (Netlas), las dos con presupuesto.

    Dan lo que CT logs y DNS pasivo no ven: los backends a los que habla la app y los
    servicios que presentan nuestro certificado aunque se publiquen por IP. Gastan
    cuota: caché y tope por ejecución. Devuelve el cliente de Netlas (o None).
    """
    domain, dr = rec["domain"], rec["discovery"]
    dr["bevigil"] = dr["netlas"] = {"status": "skipped"}

    def _sumar(nombres, fuente: str, titulo: str) -> None:
        nombres = [h for h in nombres or [] if _es_de(h, domain)]
        if nombres:
            antes = len(discovery.subdomains)
            discovery.add_subdomains_from_list(nombres, source=fuente)
            _refrescar(rec, discovery)
            log.info(f"    [+] {titulo}: {len(discovery.subdomains) - antes} nombre(s) que ninguna otra fuente conocía")

    netlas_cli = None
    try:
        from scripts.modules.bevigil import BeVigil
        bv = BeVigil(domain, os.getenv("BEVIGIL_API_KEY", ""),
                     cache_dir=os.path.join(args.output_dir, ".bevigil_cache"),
                     max_credits=args.bevigil_credits, dominios_propios=lote.propios)
        r = dr["bevigil"] = _medida("BeVigil y Netlas", domain, "EXTERNAS", bv.run_all)
        if r.get("status") == "success":
            _sumar(r.get("hosts_propios"), "bevigil_apps", "BeVigil")
            ui.table_bevigil(r)
        elif r.get("status") == "error":
            ui.warn(f"BeVigil: {_limpio(r.get('message') or r.get('mensaje', 'no disponible'))}")
    except Exception as e:  # noqa: BLE001
        dr["bevigil"] = _sin_datos(_motivo(e))
        ui.warn(f"BeVigil: {_limpio(e)}")
    try:
        from scripts.modules.netlas_intel import Netlas
        netlas_cli = Netlas(os.getenv("NETLAS_API_KEY", ""),
                            cache_dir=os.path.join(args.output_dir, ".netlas_cache"),
                            max_requests=args.netlas_requests)
        r = dr["netlas"] = _medida("BeVigil y Netlas", domain, "EXTERNAS",
                                   lambda: netlas_cli.run_descubrimiento(domain, lote.propios))
        if r.get("status") == "success":
            _sumar(r.get("nombres"), "netlas_servicios", "Netlas")
            ui.table_netlas(r)
        elif r.get("status") == "error":
            ui.warn(f"Netlas: {_limpio(r.get('message') or 'no disponible')}")
    except Exception as e:  # noqa: BLE001
        dr["netlas"] = _sin_datos(_motivo(e))
        ui.warn(f"Netlas: {_limpio(e)}")
    return netlas_cli


def _fase_inventario(rec: dict, args, lote: Lote, discovery, ctx: dict) -> None:
    """FASE 1.5: hosting y exposición de cada activo.

    Va entre el descubrimiento y la threat intel porque necesita la lista de
    subdominios pero no depende de ninguna API externa. Los activos que aporten
    VirusTotal/Shodan/SOCRadar más adelante entran en el inventario la próxima pasada.
    """
    domain, dr, scan_dir, stamp = rec["domain"], rec["discovery"], rec["scan_dir"], rec["stamp"]
    dr["inventario"], dr["inventario_cambios"], dr["higiene_dns"] = {"status": "skipped"}, {}, {"status": "skipped"}
    if args.inventario:
        ui.phase("FASE 1.5", "INVENTARIO DE ACTIVOS",
                 "Resolución completa · Proveedor de hosting (AWS/Google/Azure/IONOS…) · "
                 "Puertos expuestos · Entorno (prod/devel) · Certificados · Estado del servicio")
        try:
            from scripts.modules.asset_inventory import AssetInventory, export_csv, export_json
            from scripts.modules.intel_store import calcular_cambios_activos
            from scripts.modules.netlas_intel import puertos_por_ip

            inv = AssetInventory(
                domain,
                dr["subdomains"],
                sources=dr.get("subdomain_sources", {}),
                threads=args.threads,
                port_profile=args.port_profile,
                scan_ports=not args.no_portscan,
                cache_dir=args.output_dir,
                extra_ports=[int(t) for t in (args.extra_ports or "").replace(";", ",").replace(" ", ",").split(",")
                             if t.isdigit()],
                infra=ctx["infra"],
                check_certs=args.certs,
                dominios_propios=lote.propios,
                puertos_conocidos=puertos_por_ip(dr.get("netlas")),
            )
            inventario = dr["inventario"] = _medida("inventario", domain, "INVENTARIO", inv.run)
            if rec.get("ligero"):
                inventario["ligero"] = True         # lo que aquí falte no se ha buscado

            # Qué ha cambiado desde la última pasada completa de otro día. Aquí solo se
            # calcula: esta pasada no es la referencia de nadie hasta que su informe
            # está escrito (`confirmar_activos`, en `informar`).
            cambios = calcular_cambios_activos(inventario, args.output_dir, rec["run_ts"], **_sin_mirar(dr))
            if cambios.get("status") == "error":
                rec["problemas"].append(f"comparación del inventario: {cambios.get('message') or 'error'}")
            if rec["incompleto"]:
                _quitar_bajas(cambios, inventario)
            dr["inventario_cambios"] = cambios
            ui.table_inventory(inventario)
            ui.table_inventory_changes(cambios)

            if args.higiene:
                _higiene_dns(rec, args, lote, ctx)

            # Los nombres que solo aparecen en los certificados servidos vuelven
            # al descubrimiento: así constan ya en la lista de subdominios de
            # este informe y entran como activos completos la próxima semana.
            if inventario.get("nombres_en_certificados"):
                discovery.add_subdomains_from_list(inventario["nombres_en_certificados"], source="tls_cert")
                _refrescar(rec, discovery)

            # El listado se exporta siempre aparte del informe: el CSV es lo que
            # se comparte y se filtra fuera de la herramienta.
            export_csv(inventario, scan_dir, domain, stamp)
            export_json(inventario, scan_dir, domain, stamp)
        except Exception as e:  # noqa: BLE001
            if dr["inventario"].get("status") != "success":
                dr["inventario"] = _sin_datos(_motivo(e))
            rec["problemas"].append(f"inventario: {_motivo(e)}")
            ui.error(f"Inventario de activos: {_limpio(e)}")

    _dominios_sin_vigilar(rec, lote)
    _netlas_por_ip(rec, ctx["netlas"])


def _sin_mirar(dr: dict) -> dict:
    """Lo que hoy no se pudo comprobar: ni es una baja ni debe borrar la referencia."""
    return {"fuentes_caidas": list(dr.get("source_status") or {}),
            "sin_respuesta": dr.get("historico_sin_comprobar") or []}


def _quitar_bajas(cambios: dict, inventario: dict) -> None:
    """Con el descubrimiento a medias, un nombre que falta en la lista no ha desaparecido:
    no se ha buscado. Solo se mantienen las bajas que el DNS ha confirmado hoy."""
    if not cambios.get("activos_desaparecidos"):
        return
    mirados = {a.get("host") for a in inventario.get("activos") or []}
    fuera = [h for h in cambios["activos_desaparecidos"] if h not in mirados]
    cambios["activos_desaparecidos"] = [h for h in cambios["activos_desaparecidos"] if h in mirados]
    cambios.setdefault("informativos", {}).setdefault("no_vistos", []).extend(fuera)
    cambios["total_cambios"] = max(0, int(cambios.get("total_cambios") or 0) - len(fuera))


def _higiene_dns(rec: dict, args, lote: Lote, ctx: dict) -> None:
    """La lista de trabajo para Sistemas (BORRAR / ARREGLAR / REVISAR), la comparación con
    el inventario anterior verificada en vivo y el cruce con la zona autoritativa. Va
    ANTES de exportar el JSON del inventario para que la comparación no se vea a sí misma."""
    domain, dr, scan_dir, stamp = rec["domain"], rec["discovery"], rec["scan_dir"], rec["stamp"]
    base = os.path.join(scan_dir, f"{rec['slug']}_")
    try:
        from scripts.modules import dns_hygiene
        from scripts.modules.dns_zone import load_in_use

        # «No está en el código» solo se puede afirmar si GitHub contestó del todo. Con una
        # búsqueda fallida, un {} acabaría en propuestas de borrado sin fundamento.
        declarados = None
        if lote.github is not None and lote.github.gh.enabled and lote.github_consulta(domain)["estado"] == estado.OK:
            declarados = lote.nombres_del_codigo(espera=0).get(domain)
        en_uso = load_in_use(domain)
        higiene = _medida("higiene DNS", domain, "HIGIENE", lambda: dns_hygiene.analizar(
            dr["inventario"], domain, args.output_dir, scan_dir, zone=ctx["zone"],
            fuentes=dr.get("subdomain_sources", {}), infra_configurada=bool(ctx["infra"]),
            dominios_propios=lote.propios, base=args.higiene_base, en_uso=en_uso, declarados=declarados))
        dr["higiene_dns"] = higiene
        higiene["ruta_txt"] = dns_hygiene.escribir_txt(higiene, scan_dir, domain, stamp)
        # El análisis también en JSON: el inventario unificado y cualquier script
        # posterior lo reutilizan sin recalcular.
        escribir_atomico(f"{base}higiene_dns_{stamp}.json",
                         json.dumps(higiene, ensure_ascii=False, indent=1, default=str))
        ui.table_dns_hygiene(higiene)
    except Exception as e:  # noqa: BLE001
        if dr["higiene_dns"].get("status") == "skipped":
            dr["higiene_dns"] = _sin_datos(_motivo(e))
        ui.warn(f"Higiene DNS: {_limpio(e)}")
        return
    # Excel del dominio en lenguaje llano: qué hacer con cada nombre.
    try:
        from scripts.modules import mapa_dns
        ruta = f"{base}resumen_dns_{stamp}.xlsx"
        mapa_dns.escribir_excel_dominio(ruta, dr["inventario"], higiene, domain, stamp[:10], args.output_dir)
        log.info(f"[+] Excel del dominio (qué hacer con cada nombre): {ruta}")
    except Exception as e:  # noqa: BLE001
        ui.warn(f"Excel de resumen DNS: {_limpio(e)}")


def _dominios_sin_vigilar(rec: dict, lote: Lote) -> None:
    """Dominios que parecen de la organización y nadie escanea. Solo se proponen: no se
    consulta nada sobre ellos."""
    dr = rec["discovery"]
    inventario = dr.get("inventario") or {}
    if not lote.codigo and not inventario.get("activos"):
        return          # sin código leído ni certificados no se ha buscado: la clave falta, no va vacía
    try:
        from scripts.modules.codigo_org import dominios_sin_vigilar, frescura
        filas = dominios_sin_vigilar(lote.codigo, lote.vigilados, [inventario] if inventario.get("activos") else [])
        dr["dominios_sin_vigilar"] = filas
        if lote.codigo:
            dr["codigo_frescura"] = frescura(lote.codigo)
        utiles = [f["dominio"] for f in filas if f.get("confianza") in ("alta", "media")]
        if utiles:
            lote.decir_una_vez(f"Dominios que parecen de la organización y no se vigilan ({len(utiles)}): "
                               f"{', '.join(utiles[:10])}. Si lo son, añádelos a targets.txt (no se han escaneado).")
    except Exception as e:  # noqa: BLE001
        ui.warn(f"Dominios sin vigilar: {_limpio(e)}")


def _netlas_por_ip(rec: dict, netlas_cli) -> None:
    """Netlas, segunda pasada: ficha de las IP propias ya inventariadas (puertos y
    software vistos desde fuera, para contrastar con nuestro barrido)."""
    nl, inventario = rec["discovery"]["netlas"], rec["discovery"]["inventario"]
    if netlas_cli is None or nl.get("status") != "success" or inventario.get("status") != "success":
        return
    try:
        ips = list(dict.fromkeys(ip for a in inventario.get("activos", [])
                                 if a.get("resuelve") and not a.get("es_tercero") and not a.get("tras_cdn")
                                 for ip in a.get("ips", [])))
        nl["hosts"] = _medida("BeVigil y Netlas", rec["domain"], "EXTERNAS", lambda: netlas_cli.run_ips(ips))
        nl["consulta_hosts"] = netlas_cli.consulta_hosts
        nl["cuenta"] = netlas_cli.cuenta()
        nl["peticiones"] = netlas_cli.requests_made
        nl["desde_cache"] = netlas_cli.from_cache
        nl["parado"] = netlas_cli.parado
    except Exception as e:  # noqa: BLE001
        nl.setdefault("consulta_hosts", estado.consulta(estado.NO_COMPROBADO, _motivo(e)))
        ui.warn(f"Netlas (IP propias): {_limpio(e)}")


def _fase_threat(rec: dict, args, discovery) -> None:
    """FASE 2: threat intelligence (APIs en paralelo)."""
    from scripts.modules.threat_intel import ThreatIntel
    domain, dr = rec["domain"], rec["discovery"]
    inventario = dr.get("inventario") or {}
    ui.phase("FASE 2", "THREAT INTELLIGENCE", "APIs de reputación en paralelo (Shodan, VirusTotal, AbuseIPDB…)")

    def _todas():
        t = ThreatIntel(domain)
        return t, t.run_all()

    threat = None
    try:
        threat, tr = _medida("threat intel", domain, "THREAT", _todas)
        rec["threat_intel"].update(tr)
    except Exception as e:  # noqa: BLE001
        rec["problemas"].append(f"threat intel: {_motivo(e)}")
        rec["threat_intel"]["apis_de_reputacion"] = _sin_datos(_motivo(e))
        ui.error(f"Threat intelligence: {_limpio(e)}. Ninguna de sus fuentes se da por comprobada.")
    tr = rec["threat_intel"]

    # AbuseIPDB sobre todas las IPs propias del inventario (no solo el apex). Un
    # reporte contra una IP nuestra = esa máquina ha atacado a alguien: posible
    # compromiso. Se avisa aquí y se lleva al informe.
    try:
        ab = threat.ampliar_abuseipdb(tr.get("abuseipdb") or {}, inventario) if threat else {}
        if ab.get("ips_consultadas"):
            ui.info(f"AbuseIPDB: {ab['ips_consultadas']} IP(s) propias consultadas, "
                    f"{len(ab['atacantes'])} reportada(s) como origen de ataques"
                    + (f"; {len(ab['ips_sin_consultar'])} SIN COMPROBAR" if ab.get("ips_sin_consultar") else ""))
            for r in ab["atacantes"]:
                ui.warn(f"IP propia {r['ip']} ({', '.join(r['hosts'][:3]) or 'sin nombre'}) reportada como "
                        f"ATACANTE: {r['total_reports']} reporte(s) de {r.get('distinct_reporters', '?')} "
                        f"fuente(s), nota {r['abuse_score']}%, último {r.get('last_reported', '')} — "
                        f"posible máquina comprometida")
                for rep in r.get("reports", [])[:3]:
                    ui.warn(f"      {rep['fecha']}  {_limpio(rep['comentario'][:140])}")
    except Exception as e:  # noqa: BLE001
        ui.warn(f"AbuseIPDB (IPs propias): {_limpio(e)}")

    # Combinar subdominios de VirusTotal y urlscan
    extra = [d for d in tr.get("subdomains_from_virustotal") or [] if _es_de(d, domain)]
    extra += [r.get("domain") for r in (tr.get("urlscan") or {}).get("results") or [] if _es_de(r.get("domain"), domain)]
    discovery.add_subdomains_from_list(extra, source="threat_intel")

    # Activos expuestos descubiertos por Shodan (Search API premium): sus
    # hostnames que pertenezcan al dominio se añaden al descubrimiento.
    sh = tr.get("shodan_domain", {})
    if isinstance(sh, dict) and sh.get("status") == "ok":
        nombres = [n for h in sh.get("hosts") or [] for n in h.get("hostnames") or []]
        nombres += [n for f in ((sh.get("search") or {}).get("facetas") or {}).values()
                    for m in f.get("encontrados") or [] for n in m.get("hostnames") or []]
        discovery.add_subdomains_from_list([n for n in nombres if _es_de(n, domain)], source="shodan")
    _refrescar(rec, discovery)

    # Render visual de los hallazgos de descubrimiento
    ui.table_subdomains(dr["subdomains"], dr["subdomain_sources"], dr.get("activos", {}))
    ui.table_dns(dr.get("dns_records", {}), dr.get("dns_records_fallidos"))
    ui.table_correo_dns(dr.get("correo_dns"))
    ui.table_shodan_domain(tr.get("shodan_domain", {}))


def _resto_ligero(rec: dict, args, lote: Lote) -> None:
    """Lo que sigue al inventario en un dominio ligero: los infostealers por dominio (si se
    pidió la dark web). De lo demás queda dicho que no se pidió: sin eso, un informe sin
    vulnerabilidades ni menciones parecería un dominio limpio."""
    domain, tr = rec["domain"], rec["threat_intel"]
    ui.table_subdomains(rec["discovery"]["subdomains"], rec["discovery"].get("subdomain_sources") or {}, {})
    for clave in ("apis_de_reputacion", "fingerprinting", "vulnerabilities", "socradar"):
        tr[clave] = _omitido(NO_EN_LIGERO)
    if not rec["pedidas"]["dw"]:
        return
    from scripts.modules import exposure
    omitidas = {f: estado.consulta(estado.OMITIDO, NO_EN_LIGERO) for f in (
        "leaksites", "ransomlook", "tor_engines", "foros", "pulsedive", "paste_sites", "telegram", "intelx")}
    sin = estado.consulta(estado.NO_COMPROBADO, "Hudson Rock no ha contestado a la consulta por dominio")
    # `partial` y sin las listas de resultados: así ni la comparación ni el informe toman por
    # «cero menciones» lo que no se ha buscado. El recuento lo pone la consulta por dominio.
    tr["darkweb"] = dw = {
        "status": "partial", "keyword": domain, "message": "modo ligero: solo los infostealers del dominio",
        **{c: _omitido(NO_EN_LIGERO) for c in ("breaches", "ahmia", "pastes", "ransomware", "tor")},
        "dark_sources": {"status": "partial", "infostealer": {"status": "error", "consulta": sin}, "consulta": sin,
                         "cobertura": {**omitidas, "hudson_rock": sin}, "nivel_riesgo": "LOW", "nivel_incompleto": True},
        "summary": {"infostealer_comprobado": False, "dark_sources_nivel": "LOW"}}
    exposure.poner_consultas_de_dominio(dw, lote.por_dominio.previas(domain), args.output_dir)


def _fases_en_paralelo(rec: dict, args, lote: Lote, discovery) -> None:
    """FASES 2.5 y 4: independientes entre sí → se solapan EN PARALELO.

    Fingerprinting (Docker+APIs), exposición/dark web (red/Tor), SOCRadar e infostealers
    por correo ya tienen lo que necesitan de las fases 1 y 2, así que lanzarlas a la vez
    recorta el tiempo total sin alterar los resultados. No se hace UI dentro de los
    hilos: las tablas se pintan después, en orden, para no entremezclar la salida.
    """
    domain, tr = rec["domain"], rec["threat_intel"]
    pedidas = rec["pedidas"]
    inventario = rec["discovery"].get("inventario") or {}
    # Lo que cada fase va terminando. Si se agota el tiempo se conserva: un
    # fingerprinting hecho no se tira porque los CVE no hayan llegado a tiempo.
    hecho: dict = {}
    limite, ini = _limite("PARALELO"), time.monotonic()
    turno, medidas = threading.Lock(), {}

    def _hecho(clave: str, resultado: dict) -> None:
        """Lo que termina va al disco ya: es la fase más larga, y si se corta a mitad
        `--reanudar` cuenta con ello. Un hilo abandonado llega tarde y no toca nada."""
        with turno:
            if hecho.get("cerrado"):
                return
            hecho[clave] = resultado
            _guardar_recogido({**rec, "threat_intel": {**tr, **hecho}})

    # Correos a vigilar: los que descubre Hunter + la lista manual de .env.
    hunter = tr.get("hunter") if isinstance(tr.get("hunter"), dict) else {}
    correos = [e["value"] for e in hunter.get("emails") or [] if e.get("value")] + _correos_env()

    def _fingerprint() -> dict:
        """FASE 2.5: tecnologías → CVEs → exploits → INCIBE."""
        from scripts.modules.cve_exploit import CveExploitScanner, tecnologias_de_cabeceras
        from scripts.modules.fingerprint import Fingerprinter, ordenar_hosts
        from scripts.modules.shodan_intel import tecnologias_de_shodan
        with tiempos.fase("fingerprint", domain) as medidas["fingerprint"]:
            # El apex (p.ej. ejemplo.com) suele ser el sitio más rico en tecnologías y
            # versiones (WordPress, plugins…), clave para la fase CVE: va primero.
            urls = [f"https://{h}" for h in dict.fromkeys(
                ordenar_hosts(domain, rec["discovery"]["subdomains"], inventario))]
            # Con inventario se pasan todos: los que no resuelven se descartan y los que
            # sirven la misma aplicación no gastan cupo. Sin él, la lista puede traer
            # miles de nombres muertos y hay que recortarla.
            con_inv = bool(inventario.get("activos"))
            if not con_inv:
                urls = urls[: args.max_fp_urls]
            # Además de lo que ve el navegador, las versiones que TODOS los hosts propios
            # declaran en sus cabeceras y las que vio Shodan.
            extra = tecnologias_de_cabeceras(inventario) + tecnologias_de_shodan(
                tr.get("shodan_domain"), tr.get("shodan"))
            try:
                fp = Fingerprinter(threads=max(2, args.threads // 8))
                if not fp.is_ready():
                    tec = _sin_datos("Docker/wappalyzer-next no disponible.", results=[], total_technologies=0)
                elif not urls:
                    tec = {"status": "skipped"}
                else:
                    tec = fp.scan(urls, inventario=inventario if con_inv else None, max_urls=args.max_fp_urls)
            except Exception as e:  # noqa: BLE001
                tec = _sin_datos(_motivo(e), results=[], total_technologies=0)
            _hecho("fingerprinting", tec)
            if _sin_tiempo({"fingerprint": tec}):
                medidas["fingerprint"].agotada(tec.get("message") or estado.texto(tec))
            # Aunque no haya navegador, las cabeceras y Shodan ya dan versiones que mirar.
            if tec.get("status") == "skipped" and not extra:
                _hecho("vulnerabilities", {"status": "skipped"})
            else:
                # La NVD para antes que la fase, con tiempo para KEV, EPSS, exploits e INCIBE:
                # si la corta el límite se pierden también los CVE ya encontrados.
                resto = None if limite is None else max(0.0, limite - (time.monotonic() - ini))
                try:
                    vulns = CveExploitScanner(cache_dir=args.output_dir).scan(
                        tec, extra, limite_nvd_s=None if resto is None else max(resto / 2, resto - 300))
                except Exception as e:  # noqa: BLE001
                    vulns = _sin_datos(_motivo(e))
                _hecho("vulnerabilities", vulns)
        return {}

    def _exposicion() -> dict:
        """FASE 4: brechas + dark web + pastes + IOCs."""
        from scripts.modules.exposure import ExposureMonitor
        with tiempos.fase("exposición", domain) as medidas["exposicion"]:
            dw = ExposureMonitor(
                domain, emails=correos, run_tor=args.tor, threads=args.threads,
                use_browser=args.browser, use_pivot=args.pivot, cache_dir=args.output_dir,
                previas=lote.por_dominio.previas(domain),
            ).run_all()
            _hecho("darkweb", dw)
            fuentes = (dw.get("dark_sources") or {}).get("cobertura") or {}
            cortadas = _sin_tiempo({**{c: dw.get(c) for c in ("breaches", "ahmia", "pastes", "ransomware", "tor", "dark_sources")},
                                    **{f: {"consulta": c} for f, c in fuentes.items()}})
            if cortadas:
                medidas["exposicion"].agotada(f"sin terminar: {cortadas}")
            lote.por_dominio.anotar("hudson_rock", domain, (dw.get("dark_sources") or {}).get("infostealer"))
            # Exportar IOCs detectados (emails, credenciales, IPs, hashes, cripto…)
            if (dw.get("iocs") or {}).get("total"):
                try:
                    from scripts.modules.ioc_extractor import export_iocs
                    dw["ioc_files"] = export_iocs(dw["iocs"], rec["scan_dir"], domain, timestamp=rec["stamp"])
                except Exception as e:  # noqa: BLE001
                    log.warning(f"[!] No se pudieron exportar los IOC: {_motivo(e)}")
        return {}

    def _infostealers() -> dict:
        """Correos que ya se conocen contra infostealers, sin esperar al final. Solo deja
        hecha la caché: la consulta final pregunta por los que aparezcan después
        (alarmas y brechas) y por los pendientes. Si algún dominio del lote sigue sin su
        consulta no gasta la cuota: los correos esperan a los informes."""
        from scripts.modules import personas
        if lote.por_dominio.pendientes():
            return {}
        conocidos = personas.correos_conocidos({"hunter": hunter}, lote.propios, _correos_manuales(lote))
        if conocidos:
            with tiempos.fase("infostealers por correo", domain):
                personas.infostealer_por_correo(conocidos, cache_dir=args.output_dir)
        return {}

    def _socradar() -> dict:
        """SOCRadar: ASM/activos + dark web + vulns + incidentes."""
        from scripts.modules.socradar import SocRadar
        with tiempos.fase("SOCRadar", domain) as medidas["socradar"]:
            sr = SocRadar(domain, cache_dir=os.path.join(args.output_dir, ".socradar_cache"))
            if not sr.is_configured():
                _hecho("socradar", {"status": "no_api_key",
                                    "message": "Configura SOCRADAR_API_KEY y SOCRADAR_COMPANY_ID en .env"})
            else:
                _hecho("socradar", sr.run_all(
                    spend_credits=args.socradar_credits,
                    asm_max_pages=_entero("SOCRADAR_ASM_MAX_PAGES", 0),
                    # Identity Intelligence (solo si se permiten créditos): el dominio y
                    # los correos públicos.
                    identity_targets=list(dict.fromkeys([domain, *correos])),
                    max_credits=_entero("SOCRADAR_MAX_CREDITS", 10),
                ))
        return {}

    tareas, partes = {}, []
    if pedidas["fp"]:
        tareas["fingerprint"] = _fingerprint
        partes.append("Tecnologías+CVEs+INCIBE")
    if pedidas["dw"]:
        tareas["exposicion"] = _exposicion
        tareas["infostealers"] = _infostealers
        partes.append("Brechas+Dark web+Pastes" + (" · Tor" if args.tor else ""))
    if pedidas["sr"]:
        tareas["socradar"] = _socradar
        partes.append("SOCRadar (ASM/dark web)")
    if not tareas:
        return
    ui.phase("FASES 2.5 + 4", "FINGERPRINTING ‖ EXPOSICIÓN ‖ SOCRADAR (en paralelo)", "  ·  ".join(partes))
    # ¿Compite con la lista de vigilancia por Telegram y GitHub? Se mira después.
    rec["solape"] = lote.vigilancia is not None and not lote.vigilancia.terminada
    try:
        with ui.progress_status("Ejecutando fingerprinting y exposición en paralelo…"):
            salida = run_named_parallel(tareas, max_workers=len(tareas), timeout=limite)
    finally:                             # también con Ctrl-C: `recoger` vuelve a guardar el registro
        with turno:
            tr.update(hecho)
            hecho["cerrado"] = True
    claves = {"fingerprint": ("fingerprinting", "vulnerabilities"), "exposicion": ("darkweb",),
              "socradar": ("socradar",), "infostealers": ()}
    for tarea, r in salida.items():
        if not (isinstance(r, dict) and r.get("status") in ("error", "timeout")):
            continue
        motivo = (f"no terminó en {tiempos.duracion(limite)}" if r["status"] == "timeout"
                  else _motivo(r.get("message") or "error"))
        if r["status"] == "timeout" and tarea in medidas:
            medidas[tarea].agotada(motivo)
        for clave in claves[tarea]:
            if clave not in hecho:
                tr[clave] = _sin_datos(motivo, **({"results": [], "total_technologies": 0}
                                                  if clave == "fingerprinting" else {}))
        if tarea == "infostealers":      # no es grave: la consulta final los vuelve a pedir
            log.info(f"    [!] Infostealers por correo: {motivo}")
        else:
            rec["problemas"].append(f"{tarea}: {motivo}")

    if pedidas["fp"]:
        fp, vu = tr.get("fingerprinting") or {}, tr.get("vulnerabilities") or {}
        if fp.get("status") in ("error", "partial"):
            ui.warn(f"Fingerprinting: {_limpio(fp.get('message') or estado.texto(fp))}")
        ui.table_technologies(fp)
        if estado.leer(vu)["estado"] in (estado.PARCIAL, estado.NO_COMPROBADO):
            ui.warn(f"Vulnerabilidades: {_limpio(estado.texto(vu))}")
        ui.table_cves(vu)
    if pedidas["sr"]:
        sr = tr.get("socradar") or {}
        if sr.get("status") in ("success", "partial"):
            # Los activos ASM (dominios/subdominios) descubiertos por SOCRadar
            # se incorporan al descubrimiento para no perderlos en el informe.
            asm = [d for d in (sr.get("asm") or {}).get("domains") or [] if _es_de(d, domain)]
            if asm:
                discovery.add_subdomains_from_list(asm, source="socradar_asm")
                _refrescar(rec, discovery)
            ui.table_socradar(sr)
        if sr.get("status") in ("error", "no_api_key", "partial"):
            ui.warn(f"SOCRadar: {_limpio(sr.get('message') or estado.texto(sr))}")


def _correos_manuales(lote: Lote) -> list:
    """MONITOR_EMAILS + autores de commits de la organización (si se leyó su código)."""
    return _correos_env() + list((lote.codigo.get("correos") or {}).keys())


# ============================================================
# INFORMAR: completar, comparar con lo anterior y escribir
# ============================================================
def informar(rec: dict, args, lote: Lote, vigilancia: dict = None) -> None:
    """Convierte lo recogido en informes. Trabaja solo con `rec`, así que vale igual para
    un escaneo recién hecho y para uno reanudado."""
    from scripts.modules import diagnostics as diag_mod
    from scripts.modules.report import ReportGenerator
    ini = time.monotonic()
    domain, dr, tr, scan_dir = rec["domain"], rec["discovery"], rec["threat_intel"], rec["scan_dir"]
    pedidas = rec["pedidas"]
    if len(lote.dominios) > 1:
        ui.rule(f"INFORME DE {domain}")

    # Una fase pedida que no dejó nada no se hizo; una que no se pidió se dice «skipped».
    corte = "; ".join(rec["problemas"]) or "el escaneo se interrumpió antes de esta fase"
    dr.setdefault("subdomains", [])
    dr.setdefault("total_subdomains", len(dr["subdomains"]))
    for clave in ("bevigil", "netlas", "inventario", "higiene_dns"):
        dr.setdefault(clave, _sin_datos(corte) if clave != "inventario" or args.inventario else {"status": "skipped"})
    dr.setdefault("inventario_cambios", {})
    for clave, fase in (("fingerprinting", "fp"), ("vulnerabilities", "fp"), ("darkweb", "dw"), ("socradar", "sr")):
        if not tr.get(clave):
            tr[clave] = _sin_datos(corte) if pedidas[fase] else {"status": "skipped"}
    inventario = dr["inventario"]

    # La lista de vigilancia se ejecuta una vez por lote y se adjunta a cada dominio para
    # que entre en el informe, el grafo, los cambios y las recomendaciones.
    if vigilancia:
        tr["vigilancia"] = vigilancia
    if rec["solape"] and (lote.vigilancia is None or lote.vigilancia.terminada):
        _completar_solapado(rec, args)
    if pedidas["dw"]:
        try:
            from scripts.modules.exposure import poner_consultas_de_dominio
            poner_consultas_de_dominio(tr["darkweb"], lote.por_dominio.previas(domain), args.output_dir)
        except Exception as e:  # noqa: BLE001
            ui.warn(f"Consultas por dominio de {domain}: {_limpio(e)}")
    _fase_personas(rec, args, lote)

    if pedidas["dw"]:
        if tr["darkweb"].get("status") == "error":
            ui.error(f"Monitorización de exposición: {_limpio(tr['darkweb'].get('message', 'error'))}")
        else:
            ui.table_exposure(tr["darkweb"])

    # Lo que pintan los informes (todas las claves son opcionales para ellos).
    if dr.get("correo_dns"):
        tr["correo_dns"] = dr["correo_dns"]
    if isinstance(dr.get("dominios_sin_vigilar"), list):      # vacía = se buscó y no hay; ausente = no se buscó
        tr["dominios_sin_vigilar"] = dr["dominios_sin_vigilar"]
    puertos = ((inventario.get("cobertura") or {}).get("puertos") or {}).get("estado")
    if inventario.get("status") != "success" or not inventario.get("puertos_barridos") \
            or puertos in (estado.OMITIDO, estado.NO_COMPROBADO):
        tr["sin_portscan"] = True

    # --- DIAGNÓSTICO: claves API y herramientas (no detiene el escaneo) ---
    diag: dict = {}
    try:
        diag = diag_mod.build(tr)
        tr["diagnostics"] = diag
        ui.diagnostics(diag)
    except Exception as e:  # noqa: BLE001
        ui.warn(f"Diagnóstico: {_limpio(e)}")

    changes = _comparar(rec, args, lote)
    # Los avisos se apuntan antes de escribir el informe: con él en disco, la próxima
    # comparación ya no los saca, y si esto se corta antes del envío se perderían.
    try:
        from scripts.modules import avisos, cambios_amenazas
        nuevos = avisos.desde_cambios([*((changes.get("amenazas") or {}).get("cambios") or []),
                                       *([] if args.no_diff else cambios_amenazas.puertos_abiertos_nuevos(inventario))],
                                      domain, scan_dir)
        lote.avisos += nuevos
        avisos.apuntar(nuevos, args.output_dir)
    except Exception as e:  # noqa: BLE001
        ui.warn(f"Avisos: {_limpio(e)}")
    datos = {"dominio_analizado": domain, "discovery": dr, "threat_intel": tr, "diagnostics": diag,
             "changes_since_last_scan": changes, "timestamp": rec["run_ts"]}
    recs = _recomendaciones_del_dominio(datos, args, lote)

    # --- CORRELACIÓN: grafo de entidades + confidence scoring ---
    try:
        from scripts.modules.entities import build_entity_graph
        # Compara con el histórico (intel.db) y anota first_seen/last_seen/is_new/runs.
        # Aquí solo se lee: se graba cuando el informe está escrito.
        from scripts.modules.intel_store import persist_and_enrich
        tr["entities"] = persist_and_enrich(build_entity_graph(domain, dr, tr), args.output_dir, rec["run_ts"],
                                            grabar=False)
    except Exception as e:  # noqa: BLE001
        tr["entities"] = _sin_datos(_motivo(e))
        ui.warn(f"Grafo de entidades: {_limpio(e)}")

    try:
        from scripts.modules import recomendaciones as mod_rec
        tr["cobertura"] = mod_rec.cobertura(datos)
        sin = [f["fuente"] for f in tr["cobertura"] if f["estado"] in (estado.NO_COMPROBADO, estado.PARCIAL)]
        if sin:
            ui.warn(f"Sin comprobar del todo en {domain} ({len(sin)}): {_limpio(', '.join(sin[:12]))}"
                    + (" …" if len(sin) > 12 else ""))
    except Exception as e:  # noqa: BLE001
        ui.warn(f"Tabla de cobertura: {_limpio(e)}")
    tr["tiempos"] = _tiempos_del_dominio(rec, time.monotonic() - ini)

    # --- FASE 3: informes ---
    ui.phase("FASE 3", "GENERACIÓN DE INFORMES", f"Formatos: {args.formats} → {scan_dir}/")
    formats = {f.strip().lower() for f in args.formats.split(",") if f.strip()}
    reporter = ReportGenerator(scan_dir, domain, timestamp=rec["stamp"])
    escritores = {
        "json": lambda: reporter.to_json(datos),
        "csv": lambda: reporter.to_csv(dr["subdomains"], sources=dr.get("subdomain_sources")),
        "md": lambda: reporter.to_markdown(dr, tr, diagnostics=diag, changes=changes, recomendaciones=recs),
        "html": lambda: reporter.to_html(dr, tr, diagnostics=diag, changes=changes, recomendaciones=recs),
    }
    escritos = set()
    with tiempos.fase("informes", domain):
        for formato, escribir in escritores.items():
            if formato not in formats:
                continue
            try:
                escribir()
                escritos.add(formato)
            except Exception as e:  # noqa: BLE001
                # Un formato que falla no puede dejar sin los demás.
                lote.fallos.append(f"{domain}: informe {formato}")
                ui.error(f"No se ha podido escribir el informe {formato} de {domain}: {_limpio(e)}")
                log.debug("detalle", exc_info=True)
    if formats - set(escritores):
        ui.warn(f"Formatos desconocidos: {_limpio(', '.join(sorted(formats - set(escritores))))}")

    # Con el informe ya en disco, esta pasada pasa a ser la referencia de las siguientes.
    # Antes se grababa a mitad del escaneo: si moría después, lo nuevo no salía nunca.
    if "json" in escritos and (tr["entities"] or {}).get("entities"):
        from scripts.modules.intel_store import persist_and_enrich
        persist_and_enrich(tr["entities"], args.output_dir, rec["run_ts"])
    if inventario.get("activos") and "json" in escritos:
        if rec["incompleto"]:
            ui.warn(f"{domain}: esta pasada no sirve de referencia para la siguiente ({_limpio(rec['incompleto'])}).")
        elif dr["inventario_cambios"].get("status") == "error":
            # No se sabe qué había de nuevo: si quedara de referencia, no se diría nunca.
            ui.warn(f"{domain}: esta pasada no sirve de referencia para la siguiente: no se ha podido comparar con la "
                    f"anterior ({_limpio(dr['inventario_cambios'].get('message') or 'error')}).")
        else:
            from scripts.modules.intel_store import confirmar_activos
            if not confirmar_activos(inventario, args.output_dir, rec["run_ts"], **_sin_mirar(dr), vistos=dr["subdomains"]):
                ui.warn(f"{domain}: el inventario no se ha podido guardar en intel.db; la próxima comparación "
                        f"será con una pasada anterior a esta.")
    if escritos and formats & set(escritores) <= escritos:
        try:
            os.unlink(os.path.join(scan_dir, RECOGIDO))
        except OSError:
            pass
    if rec["problemas"]:
        lote.fallos.append(f"{domain}: {'; '.join(rec['problemas'])}")

    try:
        from scripts.modules import avisos
        lote.incompletas += avisos.sin_comprobar(tr)
    except Exception as e:  # noqa: BLE001
        ui.warn(f"Avisos: {_limpio(e)}")
    rec["segundos"] += time.monotonic() - ini
    ui.summary(domain, dr, tr, rec["segundos"])


def _completar_solapado(rec: dict, args) -> None:
    """Repite lo que falló por competir con la lista de vigilancia.

    La sesión de Telegram es única y GitHub admite unas 10 búsquedas por minuto. Con la
    vigilancia a la vez, la capa del dominio puede quedarse sin turno: ahora que ha
    terminado, se repite solo eso, de una en una.
    """
    dw = rec["threat_intel"].get("darkweb") or {}
    ds = dw.get("dark_sources") or {}
    cobertura = ds.get("cobertura") or {}
    if dw.get("status") != "success" or "summary" not in dw:
        return
    try:
        from scripts.modules import exposure
        # Perdió el turno de la sesión, o esperándolo se le acabó el tiempo de la dark web.
        motivo_tg = str((cobertura.get("telegram") or {}).get("motivo"))
        cortado = "excedió el presupuesto" in motivo_tg
        if ds.get("telegram_mode") != "mtproto" and ("sesión" in motivo_tg or cortado):
            from scripts.modules.darkweb_sources import search_telegram
            with tiempos.fase("Telegram (repetido)", rec["domain"]):
                tg = search_telegram(rec["domain"], use_browser=args.browser)
            if tg.get("mode") == "mtproto" or (cortado and estado.leer(tg)["estado"] in (estado.OK, estado.PARCIAL)):
                hits = tg.get("hits") or []
                antes = len(ds.get("telegram_hits") or [])
                ds["telegram_hits"], ds["telegram_mode"] = hits, tg.get("mode")
                ds["telegram_channels_discovered"] = tg.get("channels_discovered") or []
                ds["total_hits"] = int(ds.get("total_hits") or 0) - antes + len(hits)
                cobertura["telegram"] = estado.leer(tg)
                dw["summary"]["telegram_hits"] = len(hits)
                if ds.get("nivel_riesgo") == "LOW" and any("." in str(h.get("variante") or "") for h in hits):
                    ds["nivel_riesgo"] = dw["summary"]["dark_sources_nivel"] = "MEDIUM"
                pedidas = {f: c for f, c in cobertura.items() if c["estado"] != estado.NO_CONFIGURADO}
                faltan = [f for f, c in pedidas.items() if c["estado"] != estado.OK]
                ds["consulta"] = estado.por_cobertura(len(pedidas) - len(faltan), len(pedidas),
                                                      "sin comprobar del todo: " + ", ".join(faltan) if faltan else "")
        previas = (dw.get("pastes") or {}).get("consultas") or {}
        if (previas.get("github") or {}).get("estado") == estado.NO_COMPROBADO:
            monitor = exposure.ExposureMonitor(rec["domain"], emails=[], run_tor=False, threads=args.threads,
                                               cache_dir=args.output_dir)
            with tiempos.fase("fuentes abiertas (repetidas)", rec["domain"]):
                nuevas = monitor.layer_pastes()
            # Solo si GitHub contesta y ninguna otra fuente sale peor que antes.
            bien = lambda c: (c or {}).get("estado") in (estado.OK, estado.PARCIAL)  # noqa: E731
            ahora = nuevas.get("consultas") or {}
            if bien(ahora.get("github")) and all(bien(ahora.get(f)) for f, c in previas.items() if bien(c)):
                dw["pastes"] = nuevas
                dw["summary"].update(github_menciones=nuevas.get("github_total", 0),
                                     github_credenciales=nuevas.get("github_credenciales", 0),
                                     urlscan_historico=nuevas.get("urlscan_count", 0),
                                     pastebin_hits=nuevas.get("pastebin_count", 0),
                                     intelx_pastes=nuevas.get("intelx_count", 0))
        exposure.valorar(dw)
    except Exception as e:  # noqa: BLE001
        ui.warn(f"Repetición de Telegram y GitHub: {_limpio(e)}")


def _fase_personas(rec: dict, args, lote: Lote) -> None:
    """Una sola lista con quién tiene credenciales comprometidas.

    Los correos corporativos conocidos (Hunter, lista manual, alarmas externas) se
    consultan uno a uno contra la fuente de infostealers: dice si el EQUIPO de esa
    persona está infectado, que es lo más grave y lo que más urge avisar.
    """
    tr, con_dw = rec["threat_intel"], rec["pedidas"]["dw"]
    try:
        from scripts.modules import personas
        with tiempos.fase("personas a avisar", rec["domain"]):
            correos = personas.correos_conocidos(tr, lote.propios, _correos_manuales(lote))
            if con_dw and tr["darkweb"].get("status") == "success":
                # Los correos de las alarmas y del código llegan después de la capa de
                # brechas; además se reintentan los que se quedaron sin mirar.
                try:
                    from scripts.modules.exposure import completar_correos
                    completar_correos(tr["darkweb"], correos, args.output_dir)
                except Exception as e:  # noqa: BLE001
                    ui.warn(f"Segunda pasada de brechas: {_limpio(e)}")
            if correos and con_dw:
                tr["infostealer_correos"] = personas.infostealer_por_correo(correos, cache_dir=args.output_dir)
            tr["personas_a_avisar"] = personas.personas_a_avisar(tr)
            tr["clientes_sin_identificar"] = personas.clientes_sin_identificar(tr)
        ic = tr.get("infostealer_correos") or {}
        ui.info(f"Personas a avisar: {len(tr['personas_a_avisar'])} "
                f"(correos corporativos conocidos: {len(correos)}; comprobados contra infostealers: "
                f"{ic.get('consultados', 0)}, con equipo infectado: {len(ic.get('infectados') or {})}"
                + (f", SIN COMPROBAR: {len(ic['sin_comprobar'])}" if ic.get("sin_comprobar") else "") + ")")
        for p in tr["personas_a_avisar"]:
            ui.warn(f"Avisar a {p['correo']}: {_limpio(p['motivos'][0]['que'])} ({p['motivos'][0]['fecha'] or 's/f'})")
    except Exception as e:  # noqa: BLE001
        ui.warn(f"Personas a avisar: {_limpio(e)}")


def _comparar(rec: dict, args, lote: Lote) -> dict:
    """Cambios respecto a escaneos de otros días y dominios parecidos recién registrados."""
    domain, dr, tr = rec["domain"], rec["discovery"], rec["threat_intel"]
    changes: dict = {"status": "desactivado"}
    if not args.no_diff:
        try:
            from scripts.modules import diffing
            changes = diffing.compute({"dominio_analizado": domain, "discovery": dr, "threat_intel": tr,
                                       "timestamp": rec["run_ts"]}, args.output_dir, rec["slug"])
        except Exception as e:  # noqa: BLE001
            changes = {"status": "error", "message": _motivo(e), "hay_cambios": False}
            ui.warn(f"No se ha podido comparar con el escaneo anterior: {_limpio(e)}")
        if (rec["incompleto"] or rec.get("ligero")) and changes.get("subdominios_eliminados"):
            # Sin descubrimiento entero, que falte un nombre no dice nada.
            confirmadas = set((dr.get("inventario_cambios") or {}).get("activos_desaparecidos") or [])
            changes["subdominios_eliminados"] = [s for s in changes["subdominios_eliminados"] if s in confirmadas]
    try:
        from scripts.modules import cambios_amenazas, dominios_parecidos
        if dominios_parecidos.activado() and not rec.get("ligero"):
            ips = [ip for a in (dr["inventario"].get("activos") or []) if not a.get("es_tercero")
                   for ip in a.get("ips") or []]
            with tiempos.fase("dominios parecidos", domain):
                par = dominios_parecidos.ejecutar(domain, args.output_dir, propios=lote.propios, ips_propias=ips)
            tr["dominios_parecidos"] = par
            if not estado.comprobado(par):
                ui.warn(f"Dominios parecidos: {_limpio(estado.texto(par))}")
            nuevos = dominios_parecidos.a_cambios(par)
            if changes.get("status") == "ok" and nuevos:
                am = changes.setdefault("amenazas", {})
                orden = cambios_amenazas.SEVERIDADES
                am["cambios"] = sorted([*(am.get("cambios") or []), *nuevos],
                                       key=lambda c: orden.index(c["severidad"]) if c["severidad"] in orden else 99)
                changes["hay_cambios"] = True
    except Exception as e:  # noqa: BLE001
        tr["dominios_parecidos"] = _sin_datos(_motivo(e))
        ui.warn(f"Dominios parecidos: {_limpio(e)}")
    ui.table_changes(changes)
    return changes


def _recomendaciones_del_dominio(datos: dict, args, lote: Lote):
    """Qué hacer y a quién le toca, con la antigüedad de cada hallazgo. No graba nada: el
    seguimiento lo confirma la carpeta conjunta de todos los dominios, al final.

    None si no se han podido calcular: una lista vacía diría que no hay nada que hacer."""
    recs = None
    try:
        from scripts.modules import hallazgos, recomendaciones as mod_rec
        from scripts.modules.intel_store import primera_vez_puertos
        domain, codigo = datos["dominio_analizado"], lote.codigo
        recs = mod_rec.fusionar([mod_rec.desde_informe(datos, codigo=codigo,
                                                       historico_puertos=primera_vez_puertos(args.output_dir))])
        recs = mod_rec.ordenar(hallazgos.para_informe(
            recs, args.output_dir, lambda h: mod_rec.comprobado_hoy(h, {domain: datos}, codigo),
            datos["timestamp"], domain))
        datos["threat_intel"]["hallazgos"] = recs
    except Exception as e:  # noqa: BLE001
        ui.warn(f"Recomendaciones: {_limpio(e)}")
    return recs


def _tiempos_del_dominio(rec: dict, informando: float) -> dict:
    """Resumen de tiempos.py acotado a este dominio. El total es el trabajo del dominio:
    no cuenta lo que esperó a los demás ni a la lista de vigilancia."""
    ahora = tiempos.resumen()
    vistas = {(f["fase"], f["inicio_s"]) for f in rec["fases"]}
    fases = rec["fases"] + [f for f in ahora["fases"]
                            if f.get("dominio") == rec["domain"] and (f["fase"], f["inicio_s"]) not in vistas]
    return {"inicio": rec["run_ts"], "total_s": round(rec["segundos"] + informando, 1), "fases": fases}


# ============================================================
# LISTA DE VIGILANCIA
# ============================================================
def _lista_vigilancia(args):
    """Carga la lista de vigilancia que toca (o {} si no hay o se desactivó)."""
    if getattr(args, "no_vigilancia", False):
        return {}
    from scripts.modules import vigilancia
    lista = vigilancia.cargar(args.vigilancia)
    if args.vigilancia and not lista:
        ui.warn(f"Lista de vigilancia no encontrada o vacía: {args.vigilancia}")
    for d in lista.get("descartados") or []:
        ui.warn(f"Lista de vigilancia: elemento descartado por formato → {_limpio(d)}")
    return lista


def _pintar_vigilancia(res: dict) -> None:
    """Resumen en consola de una pasada de la lista de vigilancia."""
    from scripts.modules import vigilancia
    if res.get("status") != "ok":
        return
    clases = vigilancia.por_clase(res.get("coincidencias") or [])
    ui.info(f"Lista de vigilancia: {len(res.get('elementos') or [])} elemento(s) · hablan de nosotros "
            f"{len(clases['propia'])} · pistas sin verificar {len(clases['pista'])} · menciones sueltas "
            f"{len(clases['mencion'])} · de actores {len(clases['actor'])} · {res.get('segundos', 0)} s")
    # Una IP o una huella de un actor que sale en otra fuente es contexto, no una fuga.
    alarman = {str(h.get("termino") or "").lower() for h in clases["propia"] + clases["pista"]}
    for r in res.get("resumen") or []:
        if r["verificadas"]:
            avisa = r["tipo"] not in ("ip", "ja3") and r["termino"].lower() in alarman
            (ui.warn if avisa else ui.info)(
                f"   «{_limpio(r['termino'])}» ({r['tipo']}): {r['verificadas']} coincidencia(s), grado {r['grado']}, "
                f"en {', '.join(r['fuentes'][:5])}" + (f" · desde {r['primera_fecha']}" if r["primera_fecha"] else "")
                + (" · INCLUYE CONTRASEÑA" if r["incluye_contrasena"] else ""))
    for c in vigilancia.sin_resultado(res):
        ui.info(f"   {c['fuente']}: {c['estado']}"
                + (f" ({_limpio(c['motivo'])})" if c["motivo"] else "")
                + f" · sin resultado {len(c['sin_resultado'])} · con resultado {len(c['con_resultado'])}"
                + (f" · SIN BUSCAR {len(c['sin_buscar'])}" if c["sin_buscar"] else "")
                + (f" · solo en mensajes recientes {len(c['solo_recientes'])}" if c["solo_recientes"] else ""))
    for ip, f in ((res.get("ips") or {}).get("fichas") or {}).items():
        r = f.get("resumen") or {}
        ui.info(f"   IP {ip}: {r.get('pais', '?')} · {_limpio(r.get('operador', '?'))} · {r.get('tipo', '')} · "
                f"denuncias: {vigilancia.texto_denuncias(f)}"
                + (f" · {len(r['campanas'])} campaña(s)" if r.get("campanas") else ""))
    reg = res.get("registro") or {}
    if reg.get("estado") == "error":
        ui.warn(f"Lista de vigilancia: no se ha podido guardar en intel.db ({_limpio(reg.get('motivo'))}): "
                f"hoy no se sabe qué coincidencias son nuevas.")


def _cerrar_vigilancia(args, res: dict) -> dict:
    """Anota qué es nuevo, deja la carpeta de la pasada y la pinta. NO la registra en
    intel.db: eso va después, con los informes escritos (`_registrar_vigilancia`). Va
    siempre en el hilo principal: ni la consola ni la base admiten dos a la vez."""
    from scripts.modules import vigilancia
    res = vigilancia.anotar(res, args.output_dir)
    if res.get("status") == "ok":
        destino = os.path.join(args.output_dir, f"vigilancia_{time.strftime('%d-%m-%Y')}")
        sello = time.strftime("%Hh%M")
        escribir_atomico(os.path.join(destino, f"vigilancia_{sello}.json"),
                         json.dumps(res, ensure_ascii=False, indent=2, default=str))
        escribir_atomico(os.path.join(destino, f"vigilancia_{sello}.md"), vigilancia.a_markdown(res))
        res["destino"] = destino
        _pintar_vigilancia(res)
    return res


def _registrar_vigilancia(args, res: dict) -> None:
    """Deja lo encontrado como ya conocido. Si no se sabía qué era nuevo no se registra: es
    preferible que vuelva a salir mañana a que no salga nunca."""
    from scripts.modules import vigilancia
    if res.get("status") != "ok" or (res.get("registro") or {}).get("estado") != "ok":
        return
    reg = vigilancia.registrar(res, args.output_dir).get("registro") or {}
    if reg.get("estado") != "ok":
        ui.warn(f"Lista de vigilancia: no se ha podido guardar en intel.db ({_limpio(reg.get('motivo'))}): "
                f"lo de hoy puede volver a salir como nuevo.")


class _VigilanciaEnMarcha:
    """La lista de vigilancia en un hilo, a la vez que los dominios.

    El hilo solo pregunta a las fuentes: no pinta ni escribe en intel.db. Los recursos
    que comparte con los dominios van por turnos: la sesión de Telegram tiene su propio
    cerrojo, la fuente «github» (y solo ella) espera a que acabe la búsqueda de la
    organización y lo que un dominio no consiga por esa competencia se repite al informar.
    """

    def __init__(self, args, lista: dict, github=None):
        self._args, self._lista, self._github = args, lista, github
        self._res: dict = None
        self._error = ""
        self._cerrada: dict = None
        self.sin_guardar = ""        # por qué no se pudo escribir su carpeta
        self._hilo = threading.Thread(target=self._buscar, name="vigilancia", daemon=True)
        self._hilo.start()

    def _buscar(self) -> None:
        try:
            from scripts.modules import vigilancia
            extra = {} if self._github is None else {"github": self._github}
            with tiempos.fase("lista de vigilancia") as f:
                self._res = vigilancia.ejecutar(self._lista, usar_tor=self._args.tor, cache_dir=self._args.output_dir,
                                                pivot=self._args.pivot, **extra)
                cortadas = _sin_tiempo({c.get("fuente") or c.get("clave"): c for c in (self._res or {}).get("cobertura") or []
                                        if isinstance(c, dict)})
                if cortadas:
                    f.agotada(f"sin terminar: {cortadas}")
        except BaseException as e:  # noqa: BLE001
            self._error = _motivo(e)

    @property
    def terminada(self) -> bool:
        return not self._hilo.is_alive()

    @property
    def entregada(self) -> bool:
        return self._cerrada is not None

    def esperar(self, segundos: float) -> None:
        self._hilo.join(segundos)

    def recoger(self) -> dict:
        """Resultado para los informes. Si no ha terminado o falló, un bloque que lo dice
        (y que la próxima llamada vuelve a intentar si solo faltaba tiempo)."""
        if self._cerrada is not None:
            return self._cerrada
        if not self.terminada:
            return self._sin("la lista de vigilancia no terminó a tiempo")
        if self._error or not isinstance(self._res, dict):
            self._cerrada = self._sin(f"la lista de vigilancia falló: {self._error or 'sin resultado'}")
            ui.warn(f"Lista de vigilancia: {_limpio(self._error or 'sin resultado')}. No se ha comprobado.")
            return self._cerrada
        try:
            self._cerrada = _cerrar_vigilancia(self._args, self._res)
        except Exception as e:  # noqa: BLE001
            self._cerrada = self._res        # lo encontrado vale aunque no se haya podido guardar aparte
            self.sin_guardar = _motivo(e)
            ui.warn(f"Lista de vigilancia: no se ha podido guardar su carpeta: {_limpio(e)}")
        return self._cerrada

    @staticmethod
    def _sin(motivo: str) -> dict:
        c = estado.consulta(estado.NO_COMPROBADO, motivo)
        return {"status": "error", "message": motivo, "consulta": c, "coincidencias": [], "cobertura": [
            {"clave": "todas", "fuente": "todas las fuentes", "estado": "error", "motivo": motivo, "consulta": c}]}


def run_solo_vigilancia(args) -> int:
    """Solo la lista de vigilancia. 0 = hecha, 1 = falló, 2 = petición incorrecta."""
    lista = _lista_vigilancia(args)
    from scripts.modules import vigilancia
    if vigilancia.vacia(lista):
        ui.warn("No hay lista de vigilancia. Copia vigilancia.example.json a vigilancia.json y rellénala.")
        return 2
    fuentes = previo = None
    if args.fuentes or args.reintentar:
        previo = vigilancia.ultimo_resultado(args.output_dir)
        if args.fuentes:
            fuentes, malas = vigilancia.validar_fuentes(args.fuentes)
            if malas or not fuentes:
                ui.error(f"Fuente(s) desconocida(s): {', '.join(malas) or '(ninguna indicada)'}. "
                         f"Valores: {', '.join(vigilancia.FUENTES)}")
                return 2
        else:
            if not previo:
                ui.warn("--reintentar: no hay ninguna pasada de hoy que completar; se hace la pasada entera.")
            fuentes = vigilancia.fuentes_incompletas(previo)
            if previo and not fuentes:
                ui.info("--reintentar: la última pasada de hoy no dejó ninguna fuente a medias. Nada que hacer.")
                return 0
        if previo and fuentes:
            ui.info(f"Pasada parcial: solo {', '.join(fuentes)}; el resto se conserva de la pasada de {previo.get('fecha', '?')}.")
        elif fuentes:
            ui.warn("No hay ninguna pasada de hoy con la que fusionar: el resultado solo tendrá esas fuentes.")
        fuentes, previo = fuentes or None, (previo or None) if fuentes else None
    with ui.progress_status("Buscando la lista de vigilancia en "
                            + (", ".join(fuentes) if fuentes else "todas las fuentes") + "…"):
        res = vigilancia.ejecutar(lista, usar_tor=args.tor, cache_dir=args.output_dir, pivot=args.pivot,
                                  fuentes=fuentes, previo=previo)
    res = _cerrar_vigilancia(args, res)
    if not res.get("destino"):
        ui.error(f"La lista de vigilancia no ha dado resultado ({_limpio(res.get('message') or res.get('status'))}).")
        return 1
    _registrar_vigilancia(args, res)
    ui.info(f"Lista de vigilancia → {res['destino']}/")
    return 0


def run_emails(args) -> int:
    """Modo comprobación de una lista de correos (no necesita dominio)."""
    from scripts.modules import comprobar_correos as cc
    if not os.path.isfile(args.emails_file):
        ui.error(f"No existe el fichero de correos: {args.emails_file}")
        return 2
    corte = cc.parsear_fecha(args.fecha_corte) if args.fecha_corte else None
    if args.fecha_corte and corte is None:
        ui.error(f"Fecha de corte no válida: {args.fecha_corte} (usa DD/MM/AAAA)")
        return 2
    filas = cc.leer_fichero(args.emails_file)
    if not filas:
        ui.warn("El fichero no contiene ningún correo válido.")
        return 2
    lista = _lista_vigilancia(args)
    ui.info(f"Comprobando {len(filas)} correo(s)" + (f" con fecha de corte {corte.strftime('%d/%m/%Y')}" if corte else "")
            + (" · dark web vía Tor" if args.tor else " · sin Tor (añade --tor para foros y buscadores .onion)"))
    with ui.progress_status("Consultando infostealers, brechas y dark web…"):
        res = cc.comprobar(filas, corte=corte, cache_dir=args.output_dir, usar_tor=args.tor,
                           propios=list(lista.get("dominios") or []))
    destino = os.path.join(args.output_dir, f"correos_{time.strftime('%d-%m-%Y')}")
    cc.escribir(res, destino)
    for f in res["filas"]:
        linea = (f"{f['correo']}: " + ("COMPROMETIDO · " + cc.NOMBRE_TIPO.get(f["tipo"], f["tipo"])
                                       + (f" · antes del corte: {f['antes_del_corte']}" if f.get("antes_del_corte") else "")
                                       + (f" · desde {f['fecha_mas_antigua']}" if f.get("fecha_mas_antigua") else "")
                                       + f" · {', '.join(f['fuentes'])}" if f["comprometido"]
                                       else "SIN CONCLUIR" if f.get("sin_comprobar_en") else "sin hallazgos")
                 + (f" · SIN COMPROBAR en {', '.join(f['sin_comprobar_en'])}" if f.get("sin_comprobar_en") else ""))
        (ui.warn if f["comprometido"] else ui.info)(linea)
    ui.info(f"{res['comprometidos']} de {res['total']} comprometidos"
            + (f"; {res['antes_del_corte']} con algo en circulación antes del corte" if corte else "")
            + (f"; {res['sin_concluir']} sin concluir (alguna fuente no contestó)" if res.get("sin_concluir") else "")
            + f" → {destino}/")
    return 0


def run_diario(args) -> int:
    """Comprobación diaria ligera. Para cron, devuelve 0 si no hay novedades, 10 si las
    hay y 20 si no las hay pero alguna fuente quedó sin comprobar."""
    from scripts.modules import diario
    domains = (collect_domains(args) if (args.domain or args.domain_opt or args.file) else []) or _leer_lista("targets.txt")
    if not domains:
        ui.warn("--diario necesita un dominio (-d), un fichero (-f) o targets.txt")
        return 2
    res = diario.ejecutar(domains, args.output_dir, lista=_lista_vigilancia(args), usar_tor=args.tor)
    _pintar_vigilancia(res.get("vigilancia") or {})
    for c in res["cambios"]:
        (ui.warn if c["severidad"] in ("critica", "alta", "media") else ui.info)(
            _limpio(f"[{c['severidad'].upper()}] {c.get('dominio', '')}: {c['titulo']}"))
    for f in res.get("fallos") or []:
        ui.warn(f"SIN COMPROBAR: {_limpio(f)}")
    ui.info(f"Comprobación diaria: {res['novedades']} novedad(es) en {res['segundos']} s → {res['destino']}/")
    try:
        from scripts.modules import avisos
        threats = [i.get("threat_intel") or {} for i in (res.get("por_dominio") or {}).values()]
        _notificar(args, avisos.desde_cambios(res["cambios"], informe=res["destino"]),
                   [x for t in threats for x in avisos.sin_comprobar(t)])
        log.info(tiempos.cerrar(args.output_dir, tipo="diario"))
    except Exception as e:  # noqa: BLE001
        ui.warn(f"Avisos y tiempos: {_limpio(e)}")
    return res["codigo_salida"]


def run_heal_onions(apply: bool = False) -> int:
    """
    Modo mantenimiento: self-healing de direcciones .onion. Sondea los servicios
    caídos y busca reemplazos frescos entre las semillas descubiertas, verificados
    en vivo por Tor. Por defecto PROPONE (fichero .suggested.json); con apply=True
    fusiona en darkweb_onions.json (copia .bak previa).
    """
    ui.rule("🧅 SELF-HEALING DE .ONION")
    # Aviso Tor: sin :9050 las sondas devolverán 'caído' pero no romperán nada.
    try:
        import socket
        s = socket.create_connection(("127.0.0.1", 9050), timeout=3); s.close()
    except OSError:
        ui.warn("Tor no responde en 127.0.0.1:9050. Arráncalo antes (las sondas .onion fallarán).")

    from scripts.modules.onion_selfheal import run_selfheal
    rep = run_selfheal(apply=apply)
    if rep.get("message"):
        ui.warn(_limpio(rep["message"]))

    healed, still = rep.get("healed", []), rep.get("still_down", [])
    if healed:
        ui.success(f"{len(healed)} servicio(s) con reemplazo .onion VIVO encontrado:")
        for h in healed:
            marca = "✓ alias" if h.get("matched_alias") else "· sin confirmar alias en cuerpo"
            ui.info(f"   • {h['name']:<22} → {h['onion']}  [{marca}]  «{_limpio(h.get('title','')[:50])}»")
    else:
        ui.info("No se encontró reemplazo vivo para ningún servicio caído "
                "(o todos están operativos / sin candidatos en las semillas).")
    if still:
        ui.warn(f"{len(still)} servicio(s) sin reemplazo: "
                + ", ".join(f"{s['name']}({s['candidatos']}c)" for s in still))

    dest = rep.get("written_to")
    if dest and rep.get("applied"):
        ui.success(f"Fusionado en '{dest}' (copia de seguridad en '{dest}.bak-<fecha>').")
    elif dest:
        ui.success(f"Propuestas escritas en '{dest}'. Revísalas y cópialas a "
                   f"darkweb_onions.json lo que confirmes (o usa --heal-onions-apply).")
    ui.info(f"[dim]Candidatos .onion probados por Tor: {rep.get('candidates_probed', 0)}[/]"
            if ui.enabled() else f"Candidatos probados: {rep.get('candidates_probed', 0)}")
    return 0


def run_telegram_setup() -> int:
    """
    Modo configuración: inicia sesión UNA vez en la API de cliente de Telegram
    (MTProto/Telethon). Crea el archivo de sesión que luego reutilizan los
    escaneos sin interacción. Requiere terminal (pide el código de acceso).
    """
    ui.rule("✈️  CONFIGURACIÓN DE TELEGRAM (MTProto)")
    from scripts.modules.telegram_mtproto import (
        telethon_installed, is_configured, status, interactive_login,
    )
    if not telethon_installed():
        ui.error("Telethon no está instalado. Actívalo en el venv y ejecuta: "
                 "pip install telethon")
        return 1
    if not is_configured():
        ui.error("Faltan TELEGRAM_API_ID / TELEGRAM_API_HASH en .env. "
                 "Obtén ambos en https://my.telegram.org → «API development tools».")
        return 1

    st = status()
    ui.info(f"[dim]Teléfono:[/] {st['phone'] or '(se pedirá)'}   "
            f"[dim]Sesión:[/] {st['session']}"
            if ui.enabled()
            else f"[*] Teléfono: {st['phone'] or '(se pedirá)'} | Sesión: {st['session']}")
    ui.warn("Telegram enviará un código a tu app. El archivo de sesión es una "
            "credencial: NO lo subas al repo (ya está en .gitignore, chmod 600).")

    code = interactive_login()
    if code == 0:
        ui.success("Sesión de Telegram lista. Los escaneos con --darkweb ya usarán "
                   "la API de cliente (histórico completo + descubrimiento de canales).")
    else:
        ui.error("No se pudo completar el login de Telegram. Revisa las claves y el teléfono.")
    return code


# ============================================================
# MAIN
# ============================================================
SALIDA_ERROR, SALIDA_USO, SALIDA_PREVIA, SALIDA_OCUPADO = 1, 2, 3, 4


@contextlib.contextmanager
def _turno(output_dir: str):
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
    with open(os.path.join(output_dir, ".escaneo.lock"), "a+", encoding="utf-8") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        yield True


def _con_turno(args, fn) -> int:
    with _turno(args.output_dir) as libre:
        if not libre:
            ui.error(f"Ya hay otra ejecución en marcha sobre {args.output_dir}/. No se empieza: se pisarían los "
                     f"ficheros y gastarían la misma cuota. Repítelo cuando termine.")
            return SALIDA_OCUPADO
        from scripts.modules.intel_store import recuperar
        recuperar(args.output_dir)
        try:
            return fn(args)
        except PeticionIncorrecta as e:
            ui.error(_limpio(e))
            return SALIDA_USO


def _cerrar_permisos(output_dir: str) -> None:
    """Una sola vez: los informes que se escribieron legibles para otros usuarios pasan a
    600. Solo en la carpeta de salidas del proyecto, nunca en otra que se indique."""
    try:
        if os.path.realpath(output_dir) != os.path.join(os.path.dirname(os.path.realpath(__file__)), "outputs"):
            return
        if not os.stat(output_dir).st_mode & 0o077:
            return
        n = 0
        for base, dirs, ficheros in os.walk(output_dir):
            for nombre in dirs + ficheros:
                ruta = os.path.join(base, nombre)
                try:
                    st = os.lstat(ruta)
                    if not os.path.islink(ruta) and st.st_mode & 0o077 and st.st_uid == os.getuid():
                        os.chmod(ruta, st.st_mode & 0o700)
                        n += 1
                except OSError:
                    continue
        os.chmod(output_dir, 0o700)
        ui.info(f"Permisos de {output_dir}/ cerrados a otros usuarios ({n} elementos): llevan datos personales.")
    except (OSError, AttributeError) as e:
        ui.warn(f"Permisos de {output_dir}/: {_limpio(e)}")


def _comprobaciones_previas(args, con_docker: bool, con_red: bool = True) -> bool:
    """False si no merece la pena empezar (sin disco, sin dependencias o sin red)."""
    try:
        from scripts.modules import salud
        previa = salud.comprobar(args.output_dir, con_tor=args.tor, con_docker=con_docker, con_red=con_red)
        for linea in salud.texto(previa, solo_problemas=True).splitlines():
            ui.warn(_limpio(linea))
        if previa["bloquea"]:
            ui.error("No se empieza: sin arreglar lo de arriba, el informe no saldría o no sería de fiar.")
            return False
    except Exception as e:  # noqa: BLE001
        ui.warn(f"Comprobación previa: {_limpio(e)}")
    return True


def _cargar_recogido(carpeta: str) -> dict:
    """Lo que dejó a medias un escaneo interrumpido. Lanza ValueError si no se debe usar:
    escribir hoy un informe con datos viejos lo haría pasar por la situación actual."""
    ruta = os.path.join(carpeta, RECOGIDO)
    try:
        with open(ruta, encoding="utf-8") as fh:
            rec = json.load(fh)
        horas = (time.time() - os.path.getmtime(ruta)) / 3600
    except (OSError, ValueError) as e:
        raise ValueError(f"no hay nada que reanudar en {carpeta} ({type(e).__name__})") from None
    if not isinstance(rec, dict) or not rec.get("discovery") or not is_valid_domain(rec.get("domain", "")):
        raise ValueError(f"{ruta} no contiene un escaneo a medias")
    if horas > REANUDAR_MAX_H:
        raise ValueError(f"los datos tienen {horas:.0f} h: hay que repetir el escaneo")
    padre = os.path.dirname(os.path.abspath(carpeta))
    propia = os.path.abspath(carpeta)
    for otra in glob.glob(os.path.join(glob.escape(padre), f"{glob.escape(rec['slug'])}_*", f"{glob.escape(rec['slug'])}_activos_*.json")):
        if os.path.dirname(otra) != propia and os.path.getmtime(otra) > os.path.getmtime(ruta):
            raise ValueError(f"ya hay un informe posterior de ese dominio: {otra}")
    rec["scan_dir"] = carpeta
    return rec


def main(argv=None):
    args = parse_args(argv)
    # Lo que se escribe lleva datos personales: nadie más que el usuario puede leerlo.
    os.umask(0o077)
    setup_logging(verbose=args.verbose, quiet=args.quiet)
    tiempos.iniciar()

    if not args.quiet:
        ui.banner()

    # ── Modo mantenimiento: self-healing de .onion (no necesita dominio) ─────────
    if args.heal_onions or args.heal_onions_apply:
        return run_heal_onions(apply=args.heal_onions_apply)

    # ── Modo configuración: login de Telegram (MTProto), no necesita dominio ─────
    if args.telegram_setup:
        return run_telegram_setup()

    _cerrar_permisos(args.output_dir)
    # ── Modos de vigilancia e incidentes (no necesitan el escaneo completo) ──────
    if getattr(args, "sin_cache", False):
        os.environ["VIGILANCIA_SIN_CACHE"] = "1"
    if args.emails_file:
        return _con_turno(args, run_emails)
    if args.diario:
        return _con_turno(args, run_diario)
    if args.solo_vigilancia:
        return _con_turno(args, run_solo_vigilancia)

    # ── Modo comparación de claves Shodan (dominios fijos por defecto) ───────────
    if args.shodan_compare:
        from scripts.modules import shodan_compare
        try:
            domains = collect_domains(args) or _leer_lista("targets.txt")
        except PeticionIncorrecta as e:
            ui.error(_limpio(e))
            return SALIDA_USO
        if not domains:
            print("[!] --shodan-compare necesita un dominio (-d) o un fichero targets.txt")
            return SALIDA_USO
        return shodan_compare.run(
            domains, old_key=os.getenv("SHODAN_API_KEY", ""), new_key=os.getenv("SHODAN_COMPARE_KEY", ""),
            budget=args.shodan_budget, out_dir=args.output_dir,
        )
    return _con_turno(args, run_escaneo)


def run_escaneo(args) -> int:
    """Escaneo completo de uno o varios dominios. Códigos de salida: ver `python main.py -h`."""
    reanudado = None
    if args.reanudar:
        try:
            reanudado = _cargar_recogido(args.reanudar.rstrip("/"))
        except ValueError as e:
            ui.error(f"--reanudar: {_limpio(e)}")
            return SALIDA_USO
        domains = [reanudado["domain"]]
        do_fp, do_dw, do_sr = (reanudado["pedidas"][k] for k in ("fp", "dw", "sr"))
    else:
        domains = collect_domains(args)
        if not domains:
            ui.warn("No se proporcionó ningún dominio válido. Usa -d, -f o el modo interactivo.")
            return SALIDA_USO

        interactive = sys.stdin.isatty() and not args.yes and not args.all
        do_fp = True if args.all else decide_phase(
            args.fingerprint, interactive, "   ¿Fingerprinting + CVEs + INCIBE-CERT? (s/n): ", default=True
        )
        do_dw = True if args.all else decide_phase(
            args.darkweb, interactive, "   ¿Búsqueda en dark web? (s/n): ", default=False
        )
        # SOCRadar solo si hay credenciales configuradas (si no, ni se ofrece).
        sr_configured = bool(os.getenv("SOCRADAR_API_KEY") and os.getenv("SOCRADAR_COMPANY_ID"))
        do_sr = False
        if sr_configured:
            do_sr = True if args.all else decide_phase(
                args.socradar, interactive,
                "   ¿Inteligencia SOCRadar (ASM/dark web, gratis)? (s/n): ", default=False
            )
        elif args.socradar:
            ui.warn("SOCRadar solicitado pero falta SOCRADAR_API_KEY / SOCRADAR_COMPANY_ID en .env.")

    if not _comprobaciones_previas(args, con_docker=do_fp and not reanudado, con_red=not reanudado):
        return SALIDA_PREVIA

    ui.info(
        f"\n[dim]Objetivos:[/] [bold]{len(domains)}[/]   "
        f"[dim]fingerprint:[/] {'✓' if do_fp else '✗'}   "
        f"[dim]dark web:[/] {'✓' if do_dw else '✗'}   "
        f"[dim]SOCRadar:[/] {'✓' if do_sr else '✗'}   "
        f"[dim]hilos:[/] {args.threads}"
        if ui.enabled()
        else f"\n[*] Dominios: {len(domains)} | fingerprint={do_fp} | darkweb={do_dw} | socradar={do_sr} | hilos={args.threads}"
    )

    lote = Lote(args, domains)
    registros: list = []
    try:
        if reanudado:
            registros.append(reanudado)
            _reanudar(reanudado, args, lote)
        else:
            _escanear(domains, args, lote, {"fp": do_fp, "dw": do_dw, "sr": do_sr}, registros)
    except KeyboardInterrupt:
        ui.warn("Ejecución interrumpida.")
        for rec in registros:
            if os.path.isfile(os.path.join(rec["scan_dir"], RECOGIDO)):
                ui.warn(f"Lo recogido de {rec['domain']} no se ha perdido. Para sacar su informe hoy: "
                        f"python main.py --reanudar {rec['scan_dir']}")
        if lote.avisos:              # de los dominios que sí tienen informe
            _notificar(args, lote.avisos, lote.incompletas)
        return 130
    finally:
        # Cierra el navegador compartido (si se usó --browser) y libera su RAM.
        if args.browser:
            try:
                from scripts.modules.browser_fetch import close_fetcher
                close_fetcher()
            except Exception as e:  # noqa: BLE001
                log.debug(f"[!] Cierre del navegador: {_motivo(e)}")

    _cerrar_lote(args, lote, registros)
    if lote.fallos:
        ui.error(f"Terminado CON FALLOS ({len(lote.fallos)}):")
        for f in lote.fallos:
            ui.error(f"   {_limpio(f)}")
    return SALIDA_ERROR if lote.fallos else 0


def _escanear(domains: list, args, lote: Lote, pedidas: dict, registros: list) -> None:
    """Recoge los dominios en serie, con la lista de vigilancia a la vez, e informa.

    Si la vigilancia ya ha terminado (o no hay), cada dominio se informa en cuanto se
    recoge. Si no, los informes esperan a que acabe: hablan de ella y la comparan. También
    esperan al final si algún dominio sigue sin su consulta de infostealers: informar
    pregunta por los correos, y los dominios del lote van siempre antes.
    """
    lote.lanzar_github()
    if pedidas["dw"]:
        lote.preguntar_dominios(ESPERA_DOMINIOS_INICIO)
        _lanzar_vigilancia(args, lote)

    pendientes: list = []

    def _informar_pendientes() -> None:
        vig = lote.vigilancia.recoger() if lote.vigilancia else None
        while pendientes:
            rec = pendientes.pop(0)
            try:
                informar(rec, args, lote, vig)
            except Exception as e:  # noqa: BLE001
                lote.fallos.append(f"{rec['domain']}: sin informe ({_motivo(e)})")
                ui.error(f"Error al informar de {rec['domain']}: {_limpio(e)}. Lo recogido está en {rec['scan_dir']}/ "
                         f"(--reanudar).")
                log.debug("detalle", exc_info=True)

    for i, domain in enumerate(domains, 1):
        ui.domain_header(domain, i, len(domains))
        try:
            ligero = domain in lote.ligeros
            rec = nuevo_registro(domain, args, {**pedidas, "fp": False, "sr": False} if ligero else pedidas)
            rec["ligero"] = ligero
            if ligero:
                ui.info(f"{domain} está en DOMINIOS_LIGEROS: {MODO_LIGERO}.")
            registros.append(rec)
            recoger(rec, args, lote)
            pendientes.append(rec)
        except Exception as e:  # noqa: BLE001
            lote.fallos.append(f"{domain}: {_motivo(e)}")
            ui.error(f"Error analizando {domain}: {_limpio(e)}")
            log.debug("detalle", exc_info=True)
        if (not lote.vigilancia or lote.vigilancia.terminada) and not (pedidas["dw"] and lote.por_dominio.pendientes()):
            _informar_pendientes()

    if pendientes and lote.vigilancia:
        espera = max(0, _entero("VIGILANCIA_ESPERA_S", 1800))
        with tiempos.fase("espera a la lista de vigilancia", presupuesto=espera or None):
            with ui.progress_status(f"Dominios recogidos; esperando a la lista de vigilancia "
                                    f"(como mucho {tiempos.duracion(espera)})…"):
                lote.vigilancia.esperar(espera)
        if not lote.vigilancia.terminada:
            ui.warn(f"La lista de vigilancia no ha terminado en {tiempos.duracion(espera)} más: los informes salen sin "
                    f"ella y lo dicen. Se cambia con VIGILANCIA_ESPERA_S.")
    if pendientes:
        if pedidas["dw"]:
            lote.preguntar_dominios(ESPERA_DOMINIOS_FINAL)
        _informar_pendientes()


def _lanzar_vigilancia(args, lote: Lote) -> None:
    """Una sola pasada para todo el lote."""
    try:
        from scripts.modules import vigilancia
        lista = _lista_vigilancia(args)
        if vigilancia.vacia(lista):
            return
        ui.phase("VIGILANCIA", "LISTA DE VIGILANCIA (a la vez que los dominios)",
                 f"{len(vigilancia.elementos(lista))} elemento(s) en Telegram, foros, pastes, GitHub, IntelX, "
                 f"urlscan" + (", buscadores .onion y leak sites" if args.tor else " (sin Tor)"))
        gh = lote.github if lote.github is not None and lote.github.gh.enabled else None
        lote.vigilancia = _VigilanciaEnMarcha(args, lista, gh)
    except Exception as e:  # noqa: BLE001
        lote.fallos.append(f"lista de vigilancia: {_motivo(e)}")
        ui.warn(f"Lista de vigilancia: no se ha podido lanzar: {_limpio(e)}")


def _reanudar(rec: dict, args, lote: Lote) -> None:
    """Informe de un escaneo que se cortó, con lo que dejó en disco. No repite fases: las
    que faltan salen como no comprobadas."""
    from scripts.modules import vigilancia
    ui.info(f"Se reanuda {rec['domain']} con lo recogido el {rec['run_ts']}. Lo que no llegó a hacerse sale como "
            f"no comprobado.")
    if not rec.get("completo"):
        rec["problemas"].append("escaneo interrumpido antes de terminar")
    rec["solape"] = False
    vig = vigilancia.ultimo_resultado(args.output_dir, rec["stamp"][:10]) if rec["pedidas"]["dw"] else None
    if rec["pedidas"]["dw"] and not vig and not vigilancia.vacia(_lista_vigilancia(args)):
        vig = _VigilanciaEnMarcha._sin("el escaneo se interrumpió antes de terminar la lista de vigilancia")
    dw = rec["threat_intel"].get("darkweb") or {}
    if rec["pedidas"]["dw"] and dw.get("dark_sources"):
        lote.por_dominio.anotar("hudson_rock", rec["domain"], dw["dark_sources"].get("infostealer"))
        lote.por_dominio.anotar("xposedornot", rec["domain"], (dw.get("breaches") or {}).get("domain_breaches"))
        lote.preguntar_dominios(ESPERA_DOMINIOS_FINAL)
    try:
        informar(rec, args, lote, vig)
    except Exception as e:  # noqa: BLE001
        lote.fallos.append(f"{rec['domain']}: sin informe ({_motivo(e)})")
        ui.error(f"Error al informar de {rec['domain']}: {_limpio(e)}")
        log.debug("detalle", exc_info=True)


def _cerrar_lote(args, lote: Lote, registros: list) -> None:
    """Lo que se hace una vez, con los informes de todos los dominios ya escritos. Cada
    pieza es independiente: si una falla se dice y se sigue con las demás."""
    vig = lote.vigilancia
    if vig and not vig.entregada:
        if vig.terminada:
            # Terminó mientras se escribían los informes: la carpeta de recomendaciones
            # coge la última pasada del día, así que ahí sí entra.
            r = vig.recoger()
            if r.get("status") == "ok":
                ui.info("La lista de vigilancia terminó después de los informes: está en su carpeta y en las "
                        "recomendaciones del día.")
        else:
            lote.fallos.append("la lista de vigilancia no terminó a tiempo")
            ui.warn("La lista de vigilancia sigue sin terminar y se abandona. Para completarla: "
                    "python main.py --solo-vigilancia" + (" --tor" if args.tor else ""))

    if vig and vig.entregada and vig.recoger().get("status") != "ok":
        lote.fallos.append(vig.recoger().get("message") or "la lista de vigilancia falló")
    if vig and vig.entregada:
        if vig.sin_guardar:
            lote.fallos.append(f"carpeta de la lista de vigilancia: {vig.sin_guardar}")
        _registrar_vigilancia(args, vig.recoger())

    # Días de las carpetas de este lote: pueden ser dos si se cruza la medianoche.
    fechas = list(dict.fromkeys(r["stamp"][:10] for r in registros))
    # Carpeta de recomendaciones del día: todos los dominios juntos, por equipo.
    for fecha in fechas:
        try:
            from scripts.recomendaciones import generar
            with tiempos.fase("recomendaciones"):
                r = generar(args.output_dir, fecha)
            for a in r.get("avisos") or []:
                ui.warn(_limpio(a))
            if r.get("status") == "ok":
                seg = r.get("seguimiento") or {}
                ui.info(f"Recomendaciones: {r['total']} acción(es) → {r['destino']}/  ("
                        + " · ".join(f"{n} {p}" for p, n in r["por_plazo"].items() if n) + ")"
                        + f" · resueltas {len(seg.get('resueltas') or [])}"
                        + f" · aceptadas {len(seg.get('aceptadas') or [])}")
                if any(p.endswith("ULTIMO_INFORME.html") for p in r.get("rutas") or []):
                    ui.info(f"Para verlo todo en una página: {os.path.join(args.output_dir, 'ULTIMO_INFORME.html')}")
            else:
                ui.warn(f"Carpeta de recomendaciones del {fecha}: no hay ningún informe JSON de ese día que leer.")
        except Exception as e:  # noqa: BLE001
            lote.fallos.append(f"carpeta de recomendaciones del {fecha}")
            ui.warn(f"Carpeta de recomendaciones: {_limpio(e)}")

    # Inventario unificado y resumen DNS del día: se regeneran SIEMPRE con la pasada
    # que acaba de terminar. Antes había que lanzarlos a mano y, al repetir el
    # escaneo el mismo día, la carpeta unificada se quedaba con los datos viejos.
    if args.inventario:
        for fecha in fechas:
            with tiempos.fase("inventario unificado"):
                lote.fallos += [f"{s} del {fecha}" for s in _regenerar_unificado(args.output_dir, fecha)]

    try:
        from scripts.modules import salud
        with tiempos.fase("copia de intel.db"):
            copia = salud.copiar_intel(args.output_dir)
        if copia["status"] == "error":
            ui.warn(f"Copia de intel.db: {_limpio(copia['message'])}")
        elif copia.get("aviso"):
            ui.warn(_limpio(copia["aviso"]))
        elif copia["status"] == "ok":
            ui.info(f"Copia de intel.db: {copia['ruta']}")
    except Exception as e:  # noqa: BLE001
        ui.warn(f"Copia de intel.db: {_limpio(e)}")

    _notificar(args, lote.avisos, lote.incompletas)

    tabla = ""
    try:
        tabla = tiempos.cerrar(args.output_dir)
    except Exception as e:  # noqa: BLE001
        ui.warn(f"Tiempos: {_limpio(e)}")
    total = tiempos.duracion(tiempos.total())
    bien = not lote.fallos
    if ui.enabled():
        ui.console.rule("[bold green]✅ COMPLETADO" if bien else "[bold yellow]⚠ COMPLETADO CON FALLOS")
        ui.info(f"[bold green]{len(registros)} dominio(s)[/] analizados en [bold]{total}[/]. "
                f"Informes en [cyan]'{args.output_dir}/'[/]")
    else:
        log.info(f"\n{'✅ COMPLETADO' if bien else 'COMPLETADO CON FALLOS'} — {len(registros)} dominio(s) en {total}. "
                 f"Informes en '{args.output_dir}/'")
    if tabla:
        log.info(tabla)


def _notificar(args, lista: list, incompletas: list) -> None:
    """Una llamada por ejecución, para que agrupe. Apagado salvo AVISOS_MODO en .env."""
    try:
        from scripts.modules import avisos
        r = avisos.notificar(lista, args.output_dir, sorted(set(incompletas)), imprimir=lambda t: ui.info(_limpio_largo(t)))
        if r["status"] == "error":
            ui.warn("Avisos: no entregados; quedan pendientes para la próxima vez. "
                    + _limpio("; ".join(str(e) for e in r.get("errores") or [])))
    except Exception as e:  # noqa: BLE001
        ui.warn(f"Avisos: {_limpio(e)}")


def _limpio_largo(texto: str) -> str:
    return "\n".join(_limpio(l) for l in str(texto).splitlines())


def _regenerar_unificado(output_dir: str, fecha: str) -> list:
    """Lanza scripts/inventario_unificado.py y scripts/resumen_dns.py para ese día.

    Los dos leen las carpetas del día y se quedan con la pasada más reciente de
    cada dominio, así que basta con relanzarlos al acabar. Van en un proceso
    aparte (tienen su propio argparse) y un fallo suyo no tumba el escaneo.
    Solo trabajan sobre `outputs/` del proyecto: con otro --output-dir se omiten.
    Devuelve los que han fallado, para que la ejecución no acabe como buena.
    """
    import subprocess
    raiz = os.path.dirname(os.path.abspath(__file__))
    fallos: list = []
    if os.path.abspath(output_dir) != os.path.join(raiz, "outputs"):
        return fallos
    for script in ("inventario_unificado.py", "resumen_dns.py"):
        try:
            r = subprocess.run([sys.executable, os.path.join(raiz, "scripts", script), "--fecha", fecha],
                               cwd=raiz, capture_output=True, text=True, timeout=600)
            # Lo que no han podido leer o contrastar va con «[!]»: sin reenviarlo, un
            # aviso de InternetDB se quedaba dentro del proceso y nadie lo veía.
            for linea in (r.stdout or "").splitlines() + (r.stderr or "").splitlines():
                if "[!]" in linea:
                    ui.warn(_limpio(linea.replace("[!]", "").strip()))
            if r.returncode == 0:
                ui.info(f"Unificado: {script} regenerado → {output_dir}/inventario_unificado_{fecha}/")
            else:
                fallos.append(script)
                ultima = (r.stderr or r.stdout or "").strip().splitlines()[-1:] or ["sin salida"]
                ui.warn(f"Unificado: {script} terminó con error — {_limpio(ultima[0])}")
        except Exception as e:  # noqa: BLE001
            fallos.append(script)
            ui.warn(f"Unificado: {script} no se pudo lanzar — {_limpio(e)}")
    return fallos


def _salir(codigo: int) -> None:
    """Termina el proceso aunque queden hilos colgados.

    run_parallel abandona con shutdown(wait=False) las tareas que exceden su
    presupuesto (un .onion caído, una API que no contesta). Esos hilos no son
    daemon y, al salir, Python se queda esperándolos para siempre:
    un escaneo ya terminado podía seguir vivo horas.
    Los informes ya están escritos cuando llegamos aquí, así que si queda algún
    hilo vivo se vuelcan los logs y se sale sin esperar.
    """
    import logging
    import os
    import threading
    colgados = [t for t in threading.enumerate() if t is not threading.main_thread() and not t.daemon]
    sys.stdout.flush()
    sys.stderr.flush()
    if not colgados:
        sys.exit(codigo)
    logging.getLogger().debug(f"[!] {len(colgados)} hilo(s) sin terminar al salir; salida forzada")
    logging.shutdown()
    os._exit(codigo)


if __name__ == "__main__":
    try:
        _salir(main())
    except KeyboardInterrupt:
        print("\n\n[!] Ejecución interrumpida por el usuario")
        _salir(130)
