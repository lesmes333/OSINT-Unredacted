#!/bin/bash
# Instalación para macOS/Linux.
#
#   ./install.sh                 entorno virtual, dependencias, .env y hooks de git
#   ./install.sh --solo-hooks    solo (re)instala los hooks de git
#   ./install.sh --sin-hooks     todo menos los hooks
#
# Se puede repetir: no pisa el .env, y el entorno virtual solo se rehace si no tiene pip.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

# Commit de wappalyzer-next con el que se ha probado la herramienta (01-05-2026).
WAPPALYZER_COMMIT="6c5fa8a0032f188497e2a345288465c82282c716"

HOOKS=1
SOLO_HOOKS=0
for arg in "$@"; do
    case "$arg" in
        --solo-hooks) SOLO_HOOKS=1 ;;
        --sin-hooks) HOOKS=0 ;;
        -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
        *) echo "Opción desconocida: $arg (usa --help)" >&2; exit 2 ;;
    esac
done

# ---------------------------------------------------------------------
# Hooks de git: impiden publicar datos internos o claves.
# Se COPIAN al directorio de hooks en vez de usar core.hooksPath: con hooksPath,
# al cambiar a una rama antigua sin scripts/hooks/ git dejaría de comprobar sin
# avisar, y un «git pull» cambiaría lo que se ejecuta sin que nadie lo revise.
# ---------------------------------------------------------------------
instalar_hooks() {
    if ! command -v git >/dev/null 2>&1 || [ "$(git rev-parse --show-toplevel 2>/dev/null)" != "$(pwd -P)" ]; then
        echo "ℹ️  Esta carpeta no es un repositorio git: no se instalan los hooks."
        return 0
    fi
    local propio destino h copia
    propio="$(git config --get core.hooksPath || true)"
    if [ -n "$propio" ]; then
        echo "⚠️  Git usa otra carpeta de hooks (core.hooksPath=$propio): los de este proyecto NO se instalan." >&2
        echo "    Para usarlos: git config --unset core.hooksPath && ./install.sh --solo-hooks" >&2
        return 1
    fi
    destino="$(git rev-parse --git-common-dir)/hooks"
    mkdir -p "$destino"
    for h in pre-commit commit-msg pre-push; do
        if [ -e "$destino/$h" ] && ! cmp -s "scripts/hooks/$h" "$destino/$h"; then
            copia="$destino/$h.anterior-$(date +%Y%m%d%H%M%S)"
            mv "$destino/$h" "$copia"
            echo "ℹ️  Ya había un $h distinto; queda guardado en $copia"
        fi
        cp "scripts/hooks/$h" "$destino/$h"
        chmod 755 "$destino/$h"
    done
    cp scripts/hooks/comprobar.py "$destino/comprobar.py"
    echo "✅ Hooks de git instalados en $destino (pre-commit, commit-msg y pre-push)"
    if [ ! -f .privado.txt ]; then
        echo "⚠️  Falta .privado.txt: los commits se bloquearán hasta que exista."
        echo "    Escribe un término privado por línea (nombre de la organización, dominios, IP…)."
        echo "    No se versiona. Si no hay ninguno, deja solo una línea «# sin términos»."
    fi
}

if [ "$SOLO_HOOKS" = 1 ]; then
    instalar_hooks
    exit $?
fi

echo "🔍 Instalando OSINT-Unredacted..."

# 1) Python y entorno virtual
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 11, 5))'; then
    echo "❌ Hace falta Python 3.11.5 o superior y este es $(python3 -V 2>&1)." >&2
    echo "   Las versiones de dnspython y soupsieve sin fallos conocidos no admiten uno anterior." >&2
    exit 1
fi
# Se mira pip y no solo si existe el Python: en Debian y Ubuntu sin python3-venv, el primer
# intento falla y deja un entorno a medias que ya no se arreglaba al repetir.
if ! venv/bin/python -m pip --version >/dev/null 2>&1; then
    if [ -L venv ]; then      # --clear vaciaría la carpeta a la que apunta
        echo "❌ venv es un enlace a un entorno que no funciona o no tiene pip. Arréglalo o quita el enlace." >&2
        exit 1
    fi
    python3 -m venv --clear venv
fi

# 2) Dependencias: versiones exactas y con huella comprobada
venv/bin/python -m pip install --upgrade 'pip>=26.2'
venv/bin/python -m pip install --require-hashes -r requirements.lock.txt

# 3) Archivo .env (con las claves: solo lo lee el propietario)
if [ ! -f .env ]; then
    cp .env.example .env
    echo "⚠️  Archivo .env creado. Añade tus API keys (opcional) con: nano .env"
fi
chmod 600 .env

# 4) Hooks de git. Que no se puedan instalar no estropea la herramienta: se avisa y se sigue.
if [ "$HOOKS" = 1 ]; then
    instalar_hooks || true
fi

# 5) Comprobaciones de herramientas externas (todas opcionales)
command -v subfinder >/dev/null 2>&1 || \
    echo "ℹ️  Subfinder no instalado (opcional). Mejora el descubrimiento: brew install subfinder / en Linux, ver docs/GUIA.md, «Herramientas externas»"

command -v searchsploit >/dev/null 2>&1 || \
    echo "ℹ️  searchsploit no instalado (opcional, exploits). brew install exploitdb / en Linux, ver docs/GUIA.md, «Herramientas externas»"

command -v tor >/dev/null 2>&1 || \
    echo "ℹ️  Tor no instalado (opcional, dark web). brew install tor / apt install tor"

command -v docker >/dev/null 2>&1 || \
    echo "ℹ️  Docker no instalado (opcional, fingerprinting). https://www.docker.com/"

# 6) wappalyzer-next (opcional, para fingerprinting), siempre en el commit probado
if command -v docker >/dev/null 2>&1 && [ ! -d scripts/wappalyzer-next ]; then
    echo "ℹ️  Para fingerprinting, clona wappalyzer-next:"
    echo "    git clone https://github.com/s0md3v/wappalyzer-next.git scripts/wappalyzer-next"
    echo "    git -C scripts/wappalyzer-next checkout $WAPPALYZER_COMMIT"
    echo "    (cd scripts/wappalyzer-next && docker compose build)"
fi

echo ""
echo "✅ Instalación completada."
echo ""
echo "⚠️  IMPORTANTE: las dependencias se instalaron dentro del venv."
echo "    Antes de ejecutar la herramienta DEBES activar el entorno virtual:"
echo ""
echo "        source venv/bin/activate      # (el prompt cambiará a '(venv)')"
echo ""
echo "    Si ejecutas 'python3 main.py' sin activar el venv verás"
echo "    'ModuleNotFoundError: No module named dotenv'."
echo ""
echo "📌 Uso interactivo:    source venv/bin/activate && python main.py"
echo "📌 Uso automático:     source venv/bin/activate && python main.py -d ejemplo.com -y"
echo "📌 Lote de dominios:   source venv/bin/activate && python main.py -f dominios.txt -y -t 60"
echo "📌 Sin activar (alt.):  venv/bin/python main.py -d ejemplo.com -y"
echo "📌 Estado del equipo:  venv/bin/python -m scripts.modules.salud"
