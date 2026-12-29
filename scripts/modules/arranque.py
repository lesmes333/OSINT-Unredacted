"""Lo primero que hace cualquier programa de la herramienta: leer el .env y preparar la consola.

No importa nada del proyecto a propósito: varios módulos leen el entorno al importarse, así que
esto tiene que ir antes.
"""
import os
import sys

RAIZ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def cargar_env(ruta: str = "") -> None:
    """Carga el .env sin pisar lo ya exportado. Si no se puede leer sale con 2: seguir sin las
    claves parecería que no hay ninguna configurada."""
    from dotenv import load_dotenv
    previas = set(os.environ)
    try:
        load_dotenv(ruta or os.path.join(RAIZ, ".env"), encoding="utf-8-sig")     # con BOM se perdía la primera clave
    except UnicodeDecodeError:
        print("[!] El fichero .env no está guardado en UTF-8: ábrelo con un editor y guárdalo como UTF-8.", file=sys.stderr)
        sys.exit(2)
    except OSError as e:
        print(f"[!] No se puede leer el fichero .env: {e.strerror or type(e).__name__}", file=sys.stderr)
        sys.exit(2)
    # «NETLAS_MAX_PAGES=» sin valor en el .env es lo mismo que no ponerla; vacía, rompía al leer el número.
    for vacia in [k for k, v in os.environ.items() if k not in previas and not v.strip()]:
        del os.environ[vacia]


def preparar(ruta: str = "") -> None:
    """Consola y .env. Al redirigir en Windows, o con un idioma que no es UTF-8, la salida no admite
    símbolos como «→»: sale «?» en su lugar en vez de caerse el programa."""
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    cargar_env(ruta)
