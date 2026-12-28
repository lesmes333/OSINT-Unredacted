"""Opciones de la línea de órdenes y qué dominios se analizan."""
import argparse
import os
import sys
import unicodedata

from . import ui
from .utils import get_logger, is_valid_domain, leer_dominio, ocultar_secretos, sin_control

log = get_logger()


CODIGOS_SALIDA = """Códigos de salida:
  0    terminado y con todos los informes escritos
  1    terminado, pero un dominio, una fase o un informe falló o no acabó a tiempo. Una
       fuente que no contesta no cuenta: sale en el informe como «sin comprobar»
  2    petición incorrecta (falta un fichero, un valor no vale)
  3    no se ha empezado: sin espacio en disco, sin permiso para escribir en la carpeta de
       salida, sin dependencias, sin red o porque ningún dominio existe
  4    no se ha empezado: hay otra ejecución en marcha sobre la misma carpeta
  130  interrumpido con Ctrl+C
Con --diario: 0 sin novedades, 10 hay novedades, 20 sin novedades pero con algo sin comprobar."""


FORMATOS = ("json", "csv", "md", "html")


def _positivo(texto: str) -> int:
    n = int(texto) if texto.strip().isdigit() else 0
    if n < 1:
        raise argparse.ArgumentTypeError(f"tiene que ser un número entero mayor que cero, no «{texto}»")
    return n


def _ruta(texto: str) -> str:
    """Una errata en la ruta cambiaría el resultado sin que nadie se entere."""
    if texto and not os.path.exists(texto):
        raise argparse.ArgumentTypeError(f"no existe «{texto}»")
    return texto


def _formatos(texto: str) -> str:
    pedidos = [f.strip().lower() for f in texto.split(",") if f.strip()]
    malos = [f for f in pedidos if f not in FORMATOS]
    if malos or not pedidos:
        raise argparse.ArgumentTypeError(f"{', '.join(malos) or 'vacío'}: los formatos son {', '.join(FORMATOS)}")
    return ",".join(pedidos)


def _puertos(texto: str) -> str:
    trozos = texto.replace(";", ",").replace(" ", ",").split(",")
    malos = [t for t in trozos if t and not (t.isdigit() and 1 <= int(t) <= 65535)]
    if malos:
        raise argparse.ArgumentTypeError(f"{', '.join(malos)}: cada puerto es un número de 1 a 65535")
    return ",".join(t for t in trozos if t)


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
        description="OSINT-Unredacted: reconocimiento pasivo de activos, tecnologías, CVEs y dark web.",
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
        "--extra-ports", default="", type=_puertos, metavar="LISTA",
        help="Puertos adicionales a barrer, separados por comas (ej: 7443,9999).",
    )
    p.add_argument(
        "--zona", default=None, metavar="RUTA", type=_ruta,
        help="Exportación de la zona DNS autoritativa del dominio (Route 53 consola/CLI, "
             "BIND o CSV). Sus registros entran en el inventario y se comprueban uno a uno. "
             "Si no se indica, se busca dns_zones/<dominio>.* (DNS_ZONE_DIR).",
    )
    p.add_argument(
        "--infra", default=None, metavar="RUTA", type=_ruta,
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
        "--higiene-base", metavar="RUTA", default="", type=_ruta,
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
    p.add_argument("-t", "--threads", type=_positivo, default=30, help="Hilos de concurrencia (def: 30).")
    p.add_argument("--formats", type=_formatos, default="json,csv,md,html", help="Formatos de informe: json,csv,md,html (def: todos). El JSON se escribe siempre: "
                        "con él se compara la pasada siguiente y se hace el informe único.")
    p.add_argument("--max-fp-urls", type=_positivo, default=25, help="Máx. URLs a analizar en fingerprinting (def: 25).")

    g = p.add_mutually_exclusive_group()
    g.add_argument("-q", "--quiet", action="store_true", help="Menos salida: sin el banner ni el detalle de cada consulta.")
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
            domains.append(leer_dominio(d))
    if args.file:
        try:
            with open(args.file, encoding="utf-8-sig") as fh:
                for line in fh:
                    line = line.split("#", 1)[0].strip()
                    if line:
                        domains.append(leer_dominio(line))
        except (OSError, UnicodeDecodeError) as e:
            raise PeticionIncorrecta(f"No se pudo leer {args.file}: {_motivo(e)}") from e

    # Modo interactivo si no se pasó ningún dominio y hay terminal
    if not domains and sys.stdin.isatty() and not args.yes:
        while True:
            d = leer_dominio(input("   ▶ Introduce el dominio a analizar (ej: ejemplo.com): "))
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
            log.warning(f"[!] Dominio ignorado (formato inválido): {d or 'vacío'}")
    return valid


def decide_phase(flag, interactive, prompt, default=False) -> bool:
    """Resuelve si una fase opcional debe ejecutarse según flags / modo interactivo."""
    if flag is not None:
        return flag
    if interactive:
        for _ in range(3):
            # Sin tildes, también si llegan sueltas: «sí» contaba como un no.
            r = "".join(c for c in unicodedata.normalize("NFD", input(prompt)) if not unicodedata.combining(c))
            r = r.strip().lower()
            if not r:
                break
            if r in ("s", "y", "si", "yes", "n", "no"):
                return r[0] != "n"
            print("   ⚠️  Contesta s o n.")
    return default


def _limpio(e) -> str:
    """Texto ajeno (excepciones, respuestas) apto para la consola: sin claves y sin
    que un corchete se interprete como formato y tumbe la línea."""
    t = sin_control(ocultar_secretos(e))[:300]
    if ui.enabled():
        from rich.markup import escape
        t = escape(t)
    return t


def _motivo(e) -> str:
    return ocultar_secretos(e)[:300] or type(e).__name__
