#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Comprueba que no se publican datos internos ni secretos. Lo usan los hooks de git
(pre-commit, commit-msg y pre-push) y la integración continua.

    comprobar.py preparado            lo que está en el índice (pre-commit)
    comprobar.py mensaje <fichero>    el texto del commit (commit-msg)
    comprobar.py subida <remoto>      todos los commits que se van a subir (pre-push)
    comprobar.py arbol                todos los ficheros versionados (CI)

Tres comprobaciones, en este orden:

  1. Ficheros que nunca se suben (.env, listas internas, outputs/, sesiones, bases
     de datos). No depende de ninguna configuración.
  2. Secretos con formato reconocible (claves privadas, tokens de GitHub, AWS…).
  3. Términos privados de `.privado.txt` (una expresión por línea, sin distinguir
     mayúsculas). Si el fichero falta se BLOQUEA: sin la lista no se puede saber
     si el código nombra a la organización. Quien no tenga nada que ocultar crea
     el fichero con una línea de comentario.

Una línea concreta se exceptúa con la marca «privado:permitir» (p. ej. la expresión
regular que reconoce un token). La salida nunca imprime el secreto ni el término,
solo dónde está. Solo usa la biblioteca estándar: git lo ejecuta fuera del venv.
"""

import os
import re
import subprocess
import sys
from typing import Iterable, List, NamedTuple, Optional, Tuple

LISTA = ".privado.txt"
MARCA = "privado:permitir"
CERO = re.compile(r"^0+$")

_PROHIBIDOS = re.compile(
    r"(^|/)("
    r"\.env(\..+)?|\.privado\.txt|targets\.txt|dominios\.txt|infra_conocida\.json|ajustes_locales\.json|incidente\.json|"
    r"confirmaciones_nmap\.json|vigilancia(\.[^/]*)?\.json|darkweb_(onions|seeds)(\.local)?\.json|"
    r"dominios_parecidos_revisados\.txt|"
    r"(cuentas|correos)[^/]*\.(csv|txt|xlsx)|[^/]*_activos_[^/]*\.json|[^/]*\.(session|session-journal|"
    r"db|sqlite3?|pem|p12|pfx|key|jks|keystore)"
    r")$|(^|/)outputs(/|$)|(^|/)dns_zones/", re.I)
_PERMITIDOS = re.compile(r"\.example(\.[a-z]+)?$|(^|/)dns_zones/README\.md$", re.I)

_SECRETOS = (
    ("clave privada", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----")),
    ("clave de AWS", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("clave de API de Google", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("token de GitHub", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})")),  # privado:permitir
    ("token de GitLab", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    ("token de Slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("clave de Stripe", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{20,}")),
    ("webhook de Slack", re.compile(r"hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{16,}")),
    ("webhook de Power Automate", re.compile(r"/triggers/[^\s\"']+[?&]sig=[A-Za-z0-9_%-]{20,}")),
    ("cuenta de servicio de Google", re.compile(r'"private_key_id"\s*:\s*"[0-9a-f]{20,}"')),
    # NOMBRE_API_KEY="valor" con un valor de verdad: así se vería un .env con otro nombre.
    ("variable de entorno con clave", re.compile(
        r"^\s*(?:export\s+)?[A-Z][A-Z0-9_]*(?:_KEY|_TOKEN|_SECRET|_PASSWORD|_PAT|_API_HASH)\s*=\s*"
        r"[\"']?[A-Za-z0-9+/_=-]{20,}[\"']?\s*(?:#.*)?$")),
)


class Error(Exception):
    """No se ha podido comprobar: siempre bloquea."""


class Linea(NamedTuple):
    donde: str          # «fichero:línea» o «commit abc123, fichero:línea»
    texto: str


def git(*args: str) -> bytes:
    r = subprocess.run(["git", "-c", "core.quotePath=false", *args], capture_output=True)
    if r.returncode != 0:
        raise Error(f"git {args[0]} ha fallado: {r.stderr.decode('utf-8', 'replace').strip()[:300]}")
    return r.stdout


def nombres_z(salida: bytes) -> List[str]:
    return [n.decode("utf-8", "surrogateescape") for n in salida.split(b"\0") if n]


def imprimible(texto: str) -> str:
    return texto.encode("utf-8", "replace").decode("utf-8")


# ============================================================
# Lista de términos privados
# ============================================================
_POSIX = {"[:space:]": r"\s", "[:digit:]": r"\d", "[:alpha:]": "a-zA-Z", "[:alnum:]": "a-zA-Z0-9",
          "[:upper:]": "A-Z", "[:lower:]": "a-z", "[:punct:]": r"!-/:-@\[-`{-~"}


def cargar_lista(ruta: str) -> List[Tuple[int, "re.Pattern"]]:
    """[(nº de línea, expresión)]. El nº permite avisar sin escribir el término."""
    try:
        with open(ruta, encoding="utf-8-sig") as fh:     # con BOM, el primer término no casaría nunca
            lineas = fh.read().splitlines()
    except FileNotFoundError:
        raise Error(f"falta {LISTA} en la raíz del repositorio. Copia el de otro equipo, o créalo con un término "
                    f"privado por línea. Si de verdad no hay ninguno, deja solo una línea «# sin términos».")
    except (OSError, UnicodeDecodeError) as e:
        raise Error(f"no se puede leer {LISTA}: {type(e).__name__}")
    out = []
    for n, linea in enumerate(lineas, 1):
        t = linea.strip()
        if not t or t.startswith("#"):
            continue
        for clase, equivalente in _POSIX.items():      # la lista se escribió para grep -E
            t = t.replace(clase, equivalente)
        t = t.replace(r"\<", r"\b").replace(r"\>", r"\b")
        try:
            expr = re.compile(t, re.I)
        except re.error:
            raise Error(f"la línea {n} de {LISTA} no es una expresión regular válida")
        if expr.search(""):
            raise Error(f"la línea {n} de {LISTA} casa con cualquier texto")
        out.append((n, expr))
    return out


# ============================================================
# Comprobaciones
# ============================================================
def fichero_prohibido(nombre: str) -> bool:
    return bool(_PROHIBIDOS.search(nombre)) and not _PERMITIDOS.search(nombre)


def revisar(nombres: Iterable[Tuple[str, str]], lineas: Iterable[Linea],
            lista: Optional[List[Tuple[int, "re.Pattern"]]]) -> List[str]:
    """Problemas encontrados. `nombres` son pares (contexto, ruta)."""
    problemas = []
    for contexto, nombre in nombres:
        pref = f"{contexto}, " if contexto else ""
        if fichero_prohibido(nombre):
            problemas.append(f"{pref}{imprimible(nombre)}: fichero de datos internos, no se versiona")
        for n, expr in lista or []:
            if expr.search(nombre):
                problemas.append(f"{pref}nombre de fichero con un término privado (línea {n} de {LISTA})")
    for l in lineas:
        for tipo, expr in _SECRETOS:
            if expr.search(l.texto) and MARCA not in l.texto:
                problemas.append(f"{imprimible(l.donde)}: {tipo}")
        for n, expr in lista or []:
            if expr.search(l.texto) and MARCA not in l.texto:
                problemas.append(f"{imprimible(l.donde)}: término privado (línea {n} de {LISTA})")
    return list(dict.fromkeys(problemas))


_RE_TROZO = re.compile(r"^(@@+) .*?\+(\d+)(?:,\d+)? @@+")


def lineas_anadidas(diff: bytes, contexto: str = "") -> List[Linea]:
    """Líneas nuevas de un diff, también de los combinados (-c) de una fusión."""
    out, fichero, n, columnas, dentro = [], "?", 0, 1, False
    pref = f"{contexto}, " if contexto else ""
    for cruda in diff.split(b"\n"):
        l = cruda.decode("utf-8", "replace")
        m = _RE_TROZO.match(l)
        if m:
            columnas, n, dentro = len(m.group(1)) - 1, int(m.group(2)), True
            continue
        if l.startswith("diff --"):
            dentro = False
            continue
        if not dentro:                       # cabecera: aquí «+++» sí es el nombre
            if l.startswith("+++ "):
                fichero = l[4:].strip().strip('"')
                fichero = fichero[2:] if fichero.startswith("b/") else fichero
            continue
        marca, texto = l[:columnas], l[columnas:]
        if l.startswith("\\") or "-" in marca:
            continue
        if "+" in marca:
            out.append(Linea(f"{pref}{fichero}:{n}", texto))
        n += 1
    return out


_DIFF = ("-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--diff-filter=ACMRT")


def preparado(lista) -> List[str]:
    nombres = nombres_z(git("diff", "--cached", "--name-only", "-z", "--no-renames", "--diff-filter=ACMRT"))
    return revisar([("", n) for n in nombres], lineas_anadidas(git("diff", "--cached", *_DIFF)), lista)


def de_mensaje(texto: str, contexto: str, lista) -> List[str]:
    return revisar([], [Linea(f"{contexto}, línea {i}", l) for i, l in enumerate(texto.splitlines(), 1)], lista)


def _config(patron: str) -> str:
    r = subprocess.run(["git", "config", "--get-regexp", patron], capture_output=True, text=True)
    return (r.stdout.splitlines() or [""])[-1].partition(" ")[2].strip()


def sin_plantilla(texto: str) -> str:
    """El mensaje sin lo que añade el editor (el diff de «git commit -v» y los comentarios).

    Solo si hubo editor: con «git commit -m» una línea que empieza por «#» («#12 arreglo»)
    es parte del mensaje y se publica. Git lo dice con GIT_EDITOR=«:»."""
    if os.environ.get("GIT_EDITOR") == ":":
        return texto
    marca = _config(r"^core\.comment(char|string)$")
    marca = "#" if marca in ("", "auto") else marca
    texto = re.split(rf"(?m)^{re.escape(marca)} -+ >8 -+$", texto)[0]
    if _config(r"^commit\.cleanup$") in ("whitespace", "verbatim", "scissors"):
        return texto
    # Se vacían en vez de quitarse para que el número de línea siga siendo el del fichero.
    return "\n".join("" if l.startswith(marca) else l for l in texto.splitlines())


def subida(remoto: str, entrada: Iterable[str], lista) -> List[str]:
    """Todos los commits que el remoto aún no tiene, uno a uno: lo que se borró en
    un commit posterior también se publica con el historial."""
    problemas, vistos = [], set()
    for linea in entrada:
        partes = linea.split()
        if len(partes) != 4:
            continue
        _, local, _, remota = partes
        if CERO.match(local):                # se borra la rama remota: no se sube nada
            continue
        fuera = [f"--remotes={remoto}"]
        if not CERO.match(remota):
            existe = subprocess.run(["git", "cat-file", "-e", f"{remota}^{{commit}}"], capture_output=True)
            if existe.returncode == 0:
                fuera.append(remota)
        for sha in git("rev-list", local, "--not", *fuera).decode().split():
            if sha in vistos:
                continue
            vistos.add(sha)
            donde = f"commit {sha[:10]}"
            arbol = ("diff-tree", "--root", "-r", "--no-commit-id", "-c")
            nombres = nombres_z(git(*arbol, "--name-only", "-z", "--no-renames", sha))
            # Un fichero que el commit solo borra no publica nada nuevo.
            quedan = set(nombres_z(git("ls-tree", "-r", "--name-only", "-z", sha))) if nombres else set()
            problemas += revisar([(donde, n) for n in nombres if n in quedan],
                                 lineas_anadidas(git(*arbol, "-p", *_DIFF, sha), donde), lista)
            problemas += de_mensaje(git("show", "-s", "--format=%B", sha).decode("utf-8", "replace"),
                                    f"{donde}, mensaje", lista)
    return problemas


def arbol(lista) -> List[str]:
    nombres = nombres_z(git("ls-files", "-z"))
    lineas = []
    for n in nombres:
        if os.path.islink(n) or not os.path.isfile(n):
            continue
        with open(n, "rb") as fh:
            datos = fh.read()
        if b"\0" in datos[:8000]:
            continue
        lineas += [Linea(f"{n}:{i}", l) for i, l in enumerate(datos.decode("utf-8", "replace").split("\n"), 1)]
    return revisar([("", n) for n in nombres], lineas, lista)


def main(argv: List[str]) -> int:
    modo = argv[0] if argv else ""
    try:
        raiz = git("rev-parse", "--show-toplevel").decode().rstrip("\n")
        aviso = ""
        if modo == "arbol":                  # en la CI no hay (ni debe haber) lista privada
            os.chdir(raiz)
            problemas = arbol(None)
        elif modo in ("preparado", "mensaje", "subida"):
            # Lo que no depende de la lista se comprueba siempre, y primero.
            try:
                lista, falta = cargar_lista(os.path.join(raiz, LISTA)), None
                if not lista:
                    aviso = f"aviso: {LISTA} no tiene ningún término; solo se han mirado ficheros y secretos."
            except Error as e:
                lista, falta = None, str(e)
            if modo == "preparado":
                problemas = preparado(lista)
            elif modo == "mensaje":
                with open(argv[1], encoding="utf-8", errors="replace") as fh:
                    problemas = de_mensaje(sin_plantilla(fh.read()), "mensaje del commit", lista)
            else:
                problemas = subida(argv[1] if len(argv) > 1 else "origin", sys.stdin, lista)
            if falta:
                problemas.append(falta)
        else:
            raise Error("modo desconocido; usa preparado, mensaje <fichero>, subida <remoto> o arbol")
    except (Error, OSError, IndexError) as e:
        problemas, aviso = [f"no se ha podido comprobar: {e}"], ""
    if aviso:
        print(aviso, file=sys.stderr)
    if not problemas:
        return 0
    print("BLOQUEADO: hay datos internos o secretos, o no se han podido comprobar.", file=sys.stderr)
    for p in problemas[:40]:
        print(f"  - {p}", file=sys.stderr)
    if len(problemas) > 40:
        print(f"  … y {len(problemas) - 40} más", file=sys.stderr)
    print(f"Si una línea es un falso positivo, añádele la marca «{MARCA}» en un comentario.", file=sys.stderr)
    if modo == "subida":
        print("Lo ya confirmado en un commit hay que quitarlo del historial antes de subir "
              "(git rebase o git filter-repo): borrarlo en un commit nuevo no basta.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
