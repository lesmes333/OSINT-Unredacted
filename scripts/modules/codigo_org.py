#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Lectura COMPLETA del código de la organización en GitHub.

`github_org.py` usa la búsqueda de código de GitHub: es rápida, pero solo ve los
ficheros que el buscador indexa y solo saca nombres de host. Este módulo lee
TODOS los repositorios a los que da acceso el token y extrae lo que sirve para
revisar la exposición:

  - hosts de los dominios propios y en qué fichero se declaran;
  - IPs públicas escritas en el código;
  - versiones de software fijadas (`FROM nginx:1.18.0`, `image: redis:5`): es
    lo que dice DÓNDE hay que tocar para arreglar una versión vulnerable;
  - otros dominios que aparecen en ficheros de infraestructura (dominios hermanos);
  - UBICACIÓN de posibles secretos (claves privadas, tokens, contraseñas en
    claro, ficheros .env subidos). Se guarda el tipo, el fichero y la línea.
    NUNCA el valor.

Cada repositorio se descarga como tarball y se recorre en streaming: nada se
escribe en disco salvo el resumen (`<DNS_ZONE_DIR>/.codigo_org.json`, permisos
600, fuera del repo). Es opt-in: necesita GITHUB_TOKEN y GITHUB_ORG.

La lectura es INCREMENTAL. En `.codigo_org_repos.json` se guarda lo leído de cada
repositorio con su fecha, y el resumen se compone de ahí:

  - un repositorio sin cambios (mismo `pushed_at`) no se vuelve a descargar;
  - uno que falla, o que no se pidió, conserva sus datos anteriores con SU fecha:
    un corte de red no puede hacer que un secreto parezca corregido;
  - uno que desaparece de la organización también se conserva y se avisa (puede
    ser que el token haya perdido el permiso). Se quita con `olvidar()`.

HISTORIAL (`leer_historial`, opcional y apagado por defecto): una clave borrada
en un commit posterior sigue en el historial de git y sigue valiendo si nadie la
cambió. Se busca con gitleaks si está instalado (clon temporal, de uno en uno) o
por la API de GitHub. Se guarda tipo, repo, ruta, commit, fecha y huella de la
UBICACIÓN; nunca el valor, y nunca se prueba contra el proveedor.
"""

import base64
import gzip
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
from typing import Dict, Iterator, List, Optional, Tuple

import requests

from . import estado
from .github_org import sin_comodines
from .rdap import es_terminacion, registrable
from .utils import escribir_atomico, is_valid_domain, motivo_de_red, ocultar_secretos

log = logging.getLogger("osint")

API = "https://api.github.com"
CACHE_NAME = ".codigo_org.json"
REPOS_NAME = ".codigo_org_repos.json"        # lo leído de cada repositorio, con su fecha
HISTORIAL_NAME = ".codigo_historial.json"
MAX_FICHERO = 1_500_000
# Sube cuando cambia lo que se extrae: obliga a releer los repositorios sin cambios.
VERSION_ANALISIS = 7
MAX_DIAS = 7                                 # a partir de aquí la lectura se avisa como antigua
_CANDADO = threading.RLock()

# En minúsculas: se comparan con la ruta en minúsculas y con «/» delante.
_DIRS_FUERA = ("/node_modules/", "/.git/", "/vendor/", "/pods/", "/.dart_tool/",
               "/site-packages/", "/venv/", "/__pycache__/", "/.gradle/", "/deriveddata/")
# Carpetas de compilación: se saltan salvo los ficheros de infraestructura (hay
# quien guarda ahí los Dockerfile) y los que son un secreto por su nombre.
_DIRS_GENERADOS = ("/build/", "/dist/")
_EXT_BINARIAS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".pdf", ".zip", ".gz", ".tgz",
                 ".jar", ".aar", ".so", ".dylib", ".a", ".ttf", ".otf", ".woff", ".woff2", ".eot", ".mp3",
                 ".mp4", ".mov", ".wav", ".bin", ".keystore", ".jks", ".p12", ".xcf", ".psd", ".map",
                 ".min.js", ".min.css", ".lock", ".pbxproj", ".storyboard", ".xib", ".riv", ".lottie")
_EXT_INFRA = (".tf", ".hcl", ".tfvars", ".conf", ".yaml", ".yml", ".toml", ".ini", ".cfg")
# Ficheros que por nombre son un secreto en sí mismos (si están en el repo, ya es el hallazgo).
_RE_FICHERO_SECRETO = re.compile(
    r"(^|/)(\.env(\.(?!example|sample|template|dist)[\w.-]+)?|id_rsa|id_ed25519|.*\.key|"
    r".*service[-_]?account.*\.json|credentials\.json|.*\.p12|.*\.jks|.*\.keystore|.*\.pfx)$", re.I)

_RE_IP = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_RE_IMAGEN = re.compile(
    r"""(?:^[ \t]*FROM\s+(?:--platform=\S+\s+)?|\bimage:\s*["']?|\bimage\s*=\s*["'])"""
    r"""([a-z0-9][a-z0-9._/-]*?):(v?\d[\w.-]*)""", re.I | re.M)
_RE_FQDN = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b", re.I)

# Cómo se llama un secreto: con «_» delante (DB_PASSWORD, AWS_SECRET_ACCESS_KEY) o como palabra
# de un nombre junto (dbPassword, clientSecret). «pass» a secas, solo tras un guion: si no,
# casaría con «bypass». El «Secret» de Helm (existingSecret, tlsSecret) es el nombre de un objeto.
_NOMBRE = (r"(?:(?<![A-Za-z0-9])|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z]))(?<!existing)(?<![Pp]ull)(?<!tls)"
           r"(?i:password|pgpassword|passwd|pwd|(?<=[_-])pass|secret|secret_?key|(?:secret_?)?access_?key|api_?key|auth_?token|"
           r"access_?token|client_?secret|private_key)")
# Lo que hay entre el nombre y el valor: «=», «:», «:=» (Go), y con el tipo en medio: «password: string =» (TS,
# Kotlin, Rust), «password string =» (Go), «password[] =» (C), «Password { get; set; } =» (C#).
_ASIGNA = (r"""\b["']?\??\]?\s*(?::=|[:=]|:[ \t]*[\w.<\[|&' ]{0,30}(?i:str)[\w<>\[\]|? ]{0,30}=|[ \t]\*?string[ \t]*=|"""
           r"""\[\d*\][ \t]*=|\{[ \t]*get;[^}\n]{0,60}\}[ \t]*=)\s*""")
_CITADO = r"""[@rRbBuU]{0,2}["']([^"'\s]{8,})["']"""
# Cómo no empieza un valor escrito a mano: así empieza un hueco por rellenar («{0}», «$clave», «%s», «@p1», «:clave»).
_LITERAL = r"""(?![{<\[(:?*]|\$[A-Za-z_]|%[sdv(]|@\w+(?:[\s;,)&"'<}]|$))"""
_RE_CONEXION = re.compile(r"(?i)\b(?:server|data source|host|hostname|addr|address|endpoint|accountname|dsn|driver|dbname|"
                          r"database|initial catalog|user id|uid)\s*=|\bjdbc:")

# (tipo, expresión). El grupo capturado, si lo hay, es el valor: se usa solo para
# descartar marcadores de ejemplo y se tira.
_RE_CLAVE_GOOGLE = re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b")
_SECRETOS = [
    ("clave privada", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("clave privada con contraseña", re.compile(r"-----BEGIN ENCRYPTED PRIVATE KEY-----")),  # privado:permitir
    ("clave privada PGP", re.compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----")),  # privado:permitir
    ("clave de AWS", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("clave de API de Google", _RE_CLAVE_GOOGLE),
    ("token de GitHub", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b")),  # privado:permitir
    ("token de Slack", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    ("clave de Stripe (producción)", re.compile(r"\b(sk_live_[0-9a-zA-Z]{20,})\b")),
    ("clave de SendGrid", re.compile(r"\b(SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,})\b")),
    ("cuenta de servicio (JSON)", re.compile(r'"private_key_id"\s*:\s*"([0-9a-f]{20,})"')),
    ("URL con credenciales", re.compile(r"\b[a-z][a-z0-9+.-]{2,12}://[^\s:/@'\"]*:([^\s:/@'\"${}<>]{6,})@[\w.-]+")),
    ("contraseña o secreto en claro", re.compile(_NOMBRE + _ASIGNA + _CITADO)),
    # PHP: define('DB_PASSWORD', '…'). La coma solo vale ahí: en f(password, 'usuario1') no asigna nada.
    ("contraseña o secreto en claro", re.compile(r"""\b(?i:define)\(\s*["'][\w.-]*?""" + _NOMBRE + r"""["']\s*,\s*""" + _CITADO)),
]
# Formatos en los que también se escriben nombres de campo, reglas y rótulos: pasan más filtros.
_SECRETOS_DUDOSOS = [
    # PHP, Ruby, Perl: 'password' => '…', :password => '…'. Con el nombre suelto en mitad de una línea
    # («password => 'x'») es una función de JavaScript, y tras «case», una rama.
    re.compile(r"""(?m)(?:(?<!case )["'][\w.-]{0,60}?|:\w{0,60}?|^[ \t]*\w{0,60}?)""" + _NOMBRE + r"""\b["']?\s*=>\s*""" + _CITADO),
    # Docker Compose y similares, todo entre comillas: "DB_PASSWORD=…"
    re.compile(r"""["'][\w.-]{0,60}?""" + _NOMBRE + r"""=""" + _LITERAL + r"""([^"'\s]{8,})["']"""),
    # Nombre y valor por separado (Kubernetes, Terraform, web.config): name: DB_PASSWORD, value: "…"
    re.compile(r"""\b(?:name|key)["']?\s*[:=]\s*["']?[\w.:/-]{0,60}?""" + _NOMBRE
               + r"""["']?\s*,?\s*["']?\bvalue["']?\s*[:=]\s*""" + _CITADO),
    # Terraform: variable "db_password" { default = "…" }
    re.compile(r"""\bvariable\s+["'][\w-]{0,60}?""" + _NOMBRE + r"""["']\s*\{[^{}]{0,400}?\bdefault\s*=\s*""" + _CITADO),
    # XML: <password>…</password>, <property name="password">…</property>
    re.compile(r"""<[\w.:-]{0,60}?""" + _NOMBRE + r""">\s*(?:<!\[CDATA\[)?""" + _LITERAL + r"""([^<>\s]{8,}?)(?:\]\]>)?\s*</"""),
    re.compile(r"""<(?:param|property|entry)\s[^<>]{0,80}?\b(?:name|key)=["'][\w.-]{0,60}?""" + _NOMBRE
               + r"""["']\s*>\s*""" + _LITERAL + r"""([^<>\s]{8,})\s*</"""),
]
# El valor de reserva por si falta la variable: el segundo argumento de getenv, DB_PASSWORD || "…", ${DB_PASSWORD:-…}
_SECRETOS_DE_RESERVA = [
    re.compile(r"""\b(?i:getenv\w*|env(?:iron)?|config|setdefault|getproperty)(?:\.\w+)?\(\s*["'][\w.-]{0,60}?""" + _NOMBRE
               + r"""["']\s*,\s*(?:default\s*=\s*)?""" + _CITADO),
    re.compile(_NOMBRE + r"""\b(?:["']\s*[)\]]+)?\s*(?:\|\||\?\?|\?:|\bor\b)\s*""" + _CITADO),
    re.compile(r"""\$\{[\w.-]{0,60}?""" + _NOMBRE + r"""(?::[-=]?|-)(?!\+)""" + _LITERAL + r"""([^}"'\s]{8,200})\}"""),
]
# «Server=db;User Id=app;Password=…;»: cuenta si va dentro de unas comillas y junto a un servidor.
_SECRETO_EN_CONEXION = re.compile(r"""(?i)(?<!\w)(?:password|pwd|accountkey|sharedaccesskey)\s*=\s*""" + _LITERAL
                                  + r"""([^;&"'\s<>]{8,})""")
_SECRETOS += [("contraseña o secreto en claro", rx) for rx in (*_SECRETOS_DUDOSOS, *_SECRETOS_DE_RESERVA, _SECRETO_EN_CONEXION)]
# Lo mismo sin comillas, que es como se escribe en un .env, un compose o un .properties. Solo en
# esos ficheros: en código, lo que va sin comillas es el nombre de una variable. «#», «,» y «;» son
# parte del valor si no van los primeros; la «/» solo en una clave en base64 (si no, es una ruta).
_SECRETO_SIN_COMILLAS = ("contraseña o secreto en claro", re.compile(
    r"""(?m)^[ \t]*(?:-[ \t]+)?(?i:export[ \t]+|env[ \t]+)?[\w.-]*""" + _NOMBRE + r"""[ \t]*[:=][ \t]*"""
    r"""((?=[a-z0-9+/]*[A-Z])[A-Za-z0-9+][A-Za-z0-9+/]{31,}={0,2}|[^\s"'#,;(\[/`][^\s"'(\[/]{7,})[ \t]*(?:[ \t]#.*)?\r?$"""))
_VALOR_SIN_COMILLAS = ("contraseña o secreto en claro", re.compile(
    r"""\bname:[ \t]*["']?[\w.-]{0,60}?""" + _NOMBRE + r"""["']?[ \t]*\r?\n[ \t]*value:[ \t]*""" + _LITERAL
    + r"""([^\s"'#&|>][^\s"']{7,})[ \t]*(?:[ \t]#.*)?(?=\r?$)""", re.M))
_RE_SIN_COMILLAS = re.compile(r"\.(?:ya?ml|env|properties|ini|cfg|conf|sh|toml)$|(?:^|/)\.env[^/]*$|(?:^|/)dockerfile[^/]*$")
# «credenciales-bd-2» o «var.clave_db1»: el nombre del secreto o de la variable, no su valor.
# Igual «DB_PASSWORD_1» (con «VERANO_2026» no basta: tiene que nombrar algo) y el alias de YAML «*clave_db1».
_RE_NOMBRE_DE_SECRETO = re.compile(
    r"^[a-z]+(?:[-_.][a-z0-9]+)+$|"
    r"^(?=(?:[A-Z0-9]*_){2}|.*(?:PASS|PWD|SECRET|KEY|TOKEN|CLAVE))[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
_RE_GESTOR = re.compile(r"secrets?_?manager|key_vault|\bvault_")
_RE_ALIAS_YAML = re.compile(r"^\*[\w.-]+$")
_RE_HABLA_DE_SECRETOS = re.compile(r"(?i)pass|pwd|secret|key|token|clave|cred|auth")
# Reglas de validación («required|min:8», «trim|min_length[8]», «^(?=.*\d).{8,}$») y clases de PHP («App\\Models\\Token2»).
_RE_VALIDACION = re.compile(
    r"^.*(?:\(\?[=!:]|\]\{\d+,?\d*\}|\\[dws][+*{])|"
    r"^(?:[a-z_]+(?:[:\[][^|]*)?\|)*(?:required(?:_\w+)?|nullable|sometimes|bail|trim|filled|string|confirmed|"
    r"(?:min|max|between|size|digits|same|different|regex|exists|unique|datetime)(?:_length)?(?=[:\[]))(?:[:\[][^|]*)?(?:\|.*)?$|^\\*(?:[A-Za-z_]\w*\\+)+\w+$")
# «localdev1», «dev-secret-1»: como valor de reserva, dice que es para el equipo de cada uno.
_RE_DE_DESARROLLO = re.compile(r"(?i)(?:^|[-_.])(?:dev|local|insecure|default|unsafe|demo|test)"
                               r"(?:dev|test|elopment|ing|host|user|pass|password|secret|key)?(?![a-z])|not[-_]?(?:so|for)[-_]")
_RE_RUTA_PRUEBA = re.compile(r"(^|/)(tests?|__tests__|spec|specs|fixtures|mocks?|testdata)/|(^|/)test_[^/]*$|"
                             r"_test\.[a-z]+$|\.spec\.[a-z]+$|\.test\.[a-z]+$|simulator")
_RE_RUTA_TEXTOS = re.compile(r"(^|/)(l10n|i18n|langs?|locales?|translations?|swagger)(/|[^/]*\.json$)|\.arb$|\.po$|"
                             r"swagger-ui|bundle\.js$|chunk[^/]*\.js$|/www/|/static/js/")
_RE_RUTA_APP = re.compile(r"google-services\.json$|googleservice-info\.plist$|firebase_options\.dart$|"
                          r"(^|/)(android|ios|lib)/.*\.(dart|xml|plist|swift|kt|java|json)$|appdelegate\.swift$")
_TLD_REALES = {"com", "es", "io", "net", "org", "eu", "app", "cloud", "dev", "fr", "pt", "it", "de", "uk",
               "co", "info", "tech", "cat", "eus", "gal", "energy", "pro", "online", "site", "me", "ai"}
_DOMINIOS_COMUNES = {"googleapis.com", "amazonaws.com", "kubernetes.io", "k8s.io", "terraform.io", "github.com",
                     "google.com", "hashicorp.com", "gcr.io", "docker.io", "docker.com", "nginx.org", "nginx.com",
                     "w3.org", "letsencrypt.org", "cloudflare.com", "microsoft.com", "gstatic.com", "run.app",
                     "googleusercontent.com", "googlesyndication.com", "example.com", "pkg.dev", "elastic.co",
                     "apple.com", "mozilla.org", "cert-manager.io", "helm.sh", "istio.io", "quay.io"}

# «test», «tu-» y «your-» solo son un ejemplo si el valor acaba ahí o sigue una palabra de
# ejemplo («your-api-key», «test_password»): «Test1234!xyz» y «tu-Clave9876» son contraseñas.
_PALABRA_EJEMPLO = (r"(?:super|own|api|app|access|auth|aws|client|company|db|domain|email|github|google|host|jwt|key|org|pass|"
                    r"private|project|pwd|secret|server|service|token|user|usuario|value|valor|name|clave|contrase|dominio|"
                    r"correo|proyecto|servidor|\d+[-_]?bit)[a-zñ]*(?=$|[-_.]|\d{1,3}$)")
_RE_MARCADOR = re.compile(
    r"(?i)^(x{4,}|\*{4,}|changeme|change_me|example|ejemplo|password|passw0rd|secret|"
    r"(?:your|tu|test|testing)(?:[-_]?\d{0,4}$|[-_]?" + _PALABRA_EJEMPLO + r")|"
    r"<.*>|%\(.*|os\.environ|process\.env|env\(|(?:none|null|true|false|todo)(?![a-z0-9])|dummy|"
    r"placeholder|contrase[nñ]a(?![a-zñ0-9])|12345678|abcdefgh)")
# Valor que se rellena al ejecutar: «${VAR}», «$VAR», «$fila['clave']», «{{ x }}», «{nombre}»,
# «$(orden)», «@propiedad@» (Maven), «%VARIABLE%» (Windows), «__Variable__» (Azure), «[YOUR-PASSWORD]»; la
# dirección en un gestor de secretos («vault:…», «arn:…», «op://…», «projects/x/secrets/…»); lo que no está en
# claro: el resumen de una contraseña («$2b$10$…») o lo cifrado con SOPS o Jasypt («ENC[…]», «ENC(…)»); y una
# fecha con hora. Un «$» o una llave sueltos («Pa$$w0rd…») son caracteres normales de una contraseña.
_RE_REFERENCIA = re.compile(
    r"^ENC[\[(]|\$\{|\$\(|\{\{|#\{|<%|\{[A-Za-z_][A-Za-z_.]{2,}\d{0,2}\}|^\$[A-Za-z_]\w*(?:$|->|\[|[.:/])|^\$\w{1,8}\$|"
    r"^@[\w.-]+@$|^%[\w.()-]+%$|^__\w+__$|^\[[^\]]*\]$|^(?:vault|arn|ssm|secretsmanager|ref\+\w+):|"
    r"^(?:op|sm|gcp-?sm|aws-?sm|akv|secrets?|env|file)://|^@Microsoft\.KeyVault\(|^projects/[^/]+/secrets/|^\d{4}-\d\d-\d\dT\d")
# «forgotPassword: "/api/v1/forgot"»: la dirección de una página, no una contraseña.
_RE_DIRECCION = re.compile(r"^(?:https?://[^\s@]+|\.{0,2}(?:/(?:[a-z0-9_.-]+|[{:]\w+\}?))+/?)$")
# La clave de la documentación de AWS («…EXAMPLE»), la del emulador de Azure, que es pública y la
# misma para todos, y, en un README, los valores de relleno.
_RE_CLAVE_DE_MANUAL = re.compile(r"EXAMPLE(?:KEY)?$|^Eby8vdM02xNOcq")
_RE_RELLENO = re.compile(r"(?i)(.)\1{5}|your|example|sample|placeholder|dummy|fake|token|here$|123456789|abcdefgh")
# Lo que sigue a «BEGIN PRIVATE KEY» cuando la clave está de verdad: una línea larga de base64.
_RE_CUERPO_CLAVE = re.compile(
    r"""(?:[\s>"'#*+|]++|\\[nr]|(?:Proc-Type|DEK-Info|Version|Comment|Charset|Hash|MessageID):(?:(?!\\[nr])[^\n]){0,200}(?:\n|\\[nr])){0,30}+([A-Za-z0-9+/=]{48,})""")
# «Password» seguido de cifras que no son 123… es una contraseña débil, no un ejemplo.
_RE_CLAVE_DEBIL = re.compile(r"(?i)^(?:password|passw0rd|secret)(?=.*\d{2})")
_RE_FICHERO_EJEMPLO = re.compile(r"\.(example|sample|template|dist)$", re.I)
# Línea que DECLARA un nombre como propio (nginx, Terraform), frente a la que solo lo usa.
_RE_DECLARA = re.compile(r"\b(server_name|hosts|domains?|domain_name|dns_name|common_name|fqdn|"
                         r"subject_alternative_names|zone(?:_name)?)\b", re.I)


# Las que pueden ser de un certificado; una PGP, no.
_CLAVES_TLS = ("clave privada", "clave privada con contraseña")
_RE_CERT = re.compile(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.S)


def _leer_certificado(cuerpo_b64: str) -> Optional[Dict]:
    """Huella, nombre y caducidad de un certificado en PEM. None si no se puede leer."""
    import ssl
    try:
        der = base64.b64decode("".join(cuerpo_b64.split()))
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
            fh.write(ssl.DER_cert_to_PEM_cert(der))
            ruta = fh.name
        try:
            datos = ssl._ssl._test_decode_cert(ruta)  # type: ignore[attr-defined]
        finally:
            os.unlink(ruta)
    except Exception:  # noqa: BLE001
        return None
    campo = lambda nombre, que: next((v for grupo in datos.get(que, ()) for k, v in grupo if k == nombre), "")  # noqa: E731
    cn = campo("commonName", "subject")
    try:
        caduca = time.strftime("%Y-%m-%d", time.gmtime(ssl.cert_time_to_seconds(datos["notAfter"])))
    except Exception:  # noqa: BLE001
        caduca = ""
    nombres = [v for k, v in datos.get("subjectAltName", ()) if k == "DNS"]
    return {"huella": hashlib.sha256(der).hexdigest(), "cn": cn, "caduca_el": caduca,
            "nombres": nombres[:6], "es_ca": not nombres and cn == campo("commonName", "issuer") and "." not in cn
            or bool(re.search(r"\bCA\b|Root|Authority|Certification", cn))}


def _es_marcador(valor: str) -> bool:
    """True si el «valor» es un ejemplo o una referencia a una variable, no un secreto."""
    if len(set(valor)) < 5 or _RE_REFERENCIA.search(valor):
        return True
    if _RE_CLAVE_DEBIL.match(valor):
        cifras = re.sub(r"\D", "", valor)
        return cifras in "01234567890" or cifras in "9876543210"
    return bool(_RE_MARCADOR.match(valor))


def _linea(texto: str, pos: int) -> int:
    return texto.count("\n", 0, pos) + 1


def _dominio_base(fqdn: str) -> str:
    """Dominio registrable: api.acme.com → acme.com; api.acme.com.es → acme.com.es."""
    return registrable(fqdn.strip("."))


def _es_de(host: str, dominios) -> bool:
    return any(host == d or host.endswith("." + d) for d in dominios)


def _declarado(texto: str, inicio_linea: int, pos: int) -> bool:
    """True si el nombre de `pos` se declara: `server_name x;`, `hosts = ["x"]`, también
    cuando la lista ocupa varias líneas."""
    antes = texto[inicio_linea:pos]
    if _RE_DECLARA.search(antes):
        return True
    if antes.strip(" \t\"'*.,"):
        return False
    abierta = re.search(r"(\w+)\s*=\s*\[[^\]]*$|\b(server_name)\b[^;]*$", texto[max(0, inicio_linea - 1500):inicio_linea])
    return bool(abierta and _RE_DECLARA.search(abierta.group(1) or abierta.group(2)))


def _gravedad_fichero(ruta: str) -> str:
    """Gravedad de un fichero que es sensible por su nombre."""
    bajo = ruta.lower()
    if os.path.basename(bajo) == "debug.keystore":
        return "info"            # la de depuración de Android es la misma para todo el mundo
    return "baja" if _RE_RUTA_PRUEBA.search(bajo) else "alta"


def _es_fichero_secreto(ruta: str) -> bool:
    return bool(_RE_FICHERO_SECRETO.search(ruta)) and not _RE_FICHERO_EJEMPLO.search(ruta)


def _es_infra(bajo: str) -> bool:
    return bajo.endswith(_EXT_INFRA) or "dockerfile" in bajo or "nginx" in bajo or "/k8s/" in bajo \
        or "helm" in bajo or "compose" in bajo


def _texto_de(crudo: bytes) -> Optional[str]:
    """Texto de un fichero, o None si es binario. Los de Windows en UTF-16 llevan
    ceros por todas partes, pero son texto."""
    if crudo[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return crudo.decode("utf-16", "replace")
    return None if b"\x00" in crudo[:2000] else crudo.decode("utf-8", "replace")


def _con_cuerpo(texto: str, pos: int) -> bool:
    """¿Detrás de «BEGIN PRIVATE KEY» hay una clave, y no «...» o «xxxx»?"""
    m = _RE_CUERPO_CLAVE.match(texto, pos)
    return bool(m and len(set(m.group(1))) >= 12)


def _en_conexion(texto: str, pos: int, sin_comillas: bool) -> bool:
    """¿La posición cae dentro de una cadena de conexión? Entre comillas; en un fichero de configuración basta la línea."""
    ini = max(texto.rfind("\n", 0, pos) + 1, pos - 1000)
    fin = texto.find("\n", pos)
    linea, pos = texto[ini:fin if fin >= 0 else None][:2000], pos - ini
    antes = max(linea.rfind(c, 0, pos) for c in "\"'")
    if antes >= 0 and linea.count(linea[antes], 0, pos) % 2:
        despues = linea.find(linea[antes], pos)
        return bool(_RE_CONEXION.search(linea[antes + 1:despues if despues >= 0 else None]))
    return sin_comillas and bool(_RE_CONEXION.search(linea))


def _iterar_secretos(ruta: str, texto: str) -> Iterator[Tuple[str, int, str, str]]:
    """(tipo, línea, gravedad, valor) de cada posible secreto de un texto.

    El valor sale de aquí SOLO para comparar en memoria: quien llame no puede
    guardarlo ni imprimirlo.
    """
    bajo = ruta.lower()
    if bajo.endswith(("package-lock.json", ".lock", ".sum")):
        return
    # En documentación y ejemplos una contraseña suele ser inventada: ahí solo cuentan los
    # formatos inequívocos (clave privada, AKIA…, ghp_…), con menos gravedad.
    es_doc = bool(re.search(r"\.(example|sample|template|dist|md|rst|txt)$|(^|/)(examples?|samples?|docs?)/", bajo))
    es_prueba = bool(_RE_RUTA_PRUEBA.search(bajo))
    es_app_movil = bool(_RE_RUTA_APP.search(bajo))
    vistos = set()
    sin_comillas = _SECRETO_SIN_COMILLAS[1]
    es_config = bool(_RE_SIN_COMILLAS.search(bajo))
    for tipo, rx in [*_SECRETOS, *([_SECRETO_SIN_COMILLAS, _VALOR_SIN_COMILLAS] if es_config else [])]:
        dudoso = rx in _SECRETOS_DUDOSOS or rx in _SECRETOS_DE_RESERVA or rx is _VALOR_SIN_COMILLAS[1]
        # Con estas cabeceras, un programa que solo las busca en un texto no es una clave.
        con_cuerpo = es_doc or tipo in ("clave privada con contraseña", "clave privada PGP")
        generico = tipo == "contraseña o secreto en claro"
        if generico and (es_prueba or _RE_RUTA_TEXTOS.search(bajo)):
            continue      # traducciones («password»: «Contraseña») y datos de test
        if es_doc and (generico or tipo == "URL con credenciales"):
            continue
        for m in rx.finditer(texto):
            valor = m.group(1) if m.groups() else ""
            if valor and (_es_marcador(valor) or _RE_CLAVE_DE_MANUAL.search(valor)):
                continue
            if es_doc and valor and _RE_RELLENO.search(valor) or con_cuerpo and not valor and not _con_cuerpo(texto, m.end()):
                continue
            if tipo == "URL con credenciales" and valor.isupper() and _RE_NOMBRE_DE_SECRETO.match(valor):
                continue
            if dudoso and _RE_NOMBRE_DE_SECRETO.match(valor) and _RE_HABLA_DE_SECRETOS.search(valor):
                continue
            if rx is _SECRETO_EN_CONEXION and not _en_conexion(texto, m.start(), es_config):
                continue
            if rx is sin_comillas and (_RE_NOMBRE_DE_SECRETO.match(valor)
                                       or bajo.endswith((".yml", ".yaml")) and _RE_ALIAS_YAML.match(valor)):
                continue
            # tokenSecret: "DB_PASSWORD_1" nombra dónde está la clave, no es la clave.
            if generico and m.start() and texto[m.start() - 1].isalnum() and _RE_NOMBRE_DE_SECRETO.match(valor):
                continue
            # En un Terraform que lee de un gestor de secretos, «bd-principal-1» es cómo se llama allí la clave.
            if generico and bajo.endswith(".tf") and _RE_NOMBRE_DE_SECRETO.match(valor) and _RE_GESTOR.search(texto):
                continue
            # La clave de Google ya sale con su tipo, aunque su nombre esté en la línea de arriba.
            if generico and (_RE_DIRECCION.match(valor) or _RE_VALIDACION.match(valor) or _RE_CLAVE_GOOGLE.fullmatch(valor)):
                continue
            # Una contraseña real lleva cifras o símbolos; «Contraseña» o
            # «UserPassword» son texto, no secretos.
            if generico and not (re.search(r"\d", valor) and re.search(r"[A-Za-z]", valor)):
                continue
            ln = _linea(texto, m.start())
            # La misma línea no cuenta dos veces: manda el tipo concreto.
            if (tipo, ln) in vistos or (generico and any(x == ln for _, x in vistos)):
                continue
            vistos.add((tipo, ln))
            if tipo == "clave de API de Google" and es_app_movil:
                # En una app móvil esa clave viaja dentro de la app: es pública
                # por diseño. Lo que hay que comprobar es que esté restringida.
                gravedad = "info"
            elif es_prueba or rx in _SECRETOS_DE_RESERVA and _RE_DE_DESARROLLO.search(valor):
                gravedad = "baja"
            elif generico or es_doc or tipo == "clave privada con contraseña":
                gravedad = "media"
            else:
                gravedad = "alta"
            yield tipo, ln, gravedad, valor or m.group(0)
            if len(vistos) >= 40:      # un fichero lleno de claves: con saberlo basta
                return


def analizar_fichero(repo: str, ruta: str, texto: str, dominios: List[str]) -> Dict:
    """Extrae de UN fichero lo que interesa. Función pura (se prueba sin red)."""
    donde = f"{repo}:{ruta}"
    out = _vacio()
    bajo = ruta.lower()

    if dominios:
        rx = re.compile(r"(?<![a-z0-9_.-])((?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)*(?:%s))(?![a-z0-9-])"
                        % "|".join(re.escape(d) for d in dominios), re.I)
        for m in rx.finditer(sin_comodines(texto)):
            host = m.group(1).lower().lstrip(".")
            out["hosts"].setdefault(host, f"{donde}:{_linea(texto, m.start())}")

    es_infra = _es_infra(bajo)
    if es_infra or bajo.endswith((".env", ".json", ".py", ".js", ".ts", ".php", ".go", ".sh", ".dart")):
        for m in _RE_IP.finditer(texto):
            try:
                ip = ipaddress.ip_address(m.group(1))
            except ValueError:
                continue
            if ip.is_global and not m.group(1).startswith(("1.", "0.")):
                out["ips"].setdefault(str(ip), f"{donde}:{_linea(texto, m.start())}")

    if es_infra:
        for m in _RE_IMAGEN.finditer(texto):
            imagen, tag = m.group(1).lower(), m.group(2)
            if "/" in imagen and "." in imagen.split("/")[0] and imagen.count("/") > 3:
                continue
            out["imagenes"].setdefault(f"{imagen}:{tag}", []).append(f"{donde}:{_linea(texto, m.start())}")
    # Dominios hermanos: solo donde se declaran nombres de verdad (Terraform, nginx).
    if bajo.endswith((".tf", ".hcl", ".tfvars")) or (bajo.endswith(".conf") and "nginx" in bajo):
        propios = [d.lower() for d in dominios]
        for m in _RE_FQDN.finditer(texto):
            fq = m.group(1).lower()
            base = _dominio_base(fq)
            if _es_de(fq, propios) or fq.split(".")[-1] not in _TLD_REALES or base in _DOMINIOS_COMUNES:
                continue
            out["dominios"][base] = out["dominios"].get(base, 0) + 1
            ini = texto.rfind("\n", 0, m.start()) + 1
            det = out["dominios_detalle"].setdefault(base, {"donde": [], "declarado": False, "nombres": []})
            det["declarado"] = det["declarado"] or _declarado(texto, ini, m.start())
            if not det["donde"]:
                det["donde"].append(f"{donde}:{_linea(texto, m.start())}")
            if fq not in det["nombres"] and len(det["nombres"]) < 20:
                det["nombres"].append(fq)

    # Certificados TLS guardados en el código: se anota su huella para poder decir
    # si es el que se está sirviendo hoy, y si su clave privada está al lado.
    # El primero que no sea de una autoridad: en una cadena mal ordenada va antes la CA.
    for bloque in _RE_CERT.findall(texto)[:4]:
        cert = _leer_certificado(bloque)
        if cert and not cert.get("es_ca"):
            cert.update({"donde": donde, "con_clave": "PRIVATE KEY-----" in texto})
            out["certificados"].append(cert)
            break

    if _es_fichero_secreto(ruta):
        out["secretos"].append({"tipo": "fichero sensible subido al repositorio", "donde": donde,
                                "linea": 0, "gravedad": _gravedad_fichero(ruta)})
    for tipo, ln, gravedad, _valor in _iterar_secretos(ruta, texto):
        out["secretos"].append({"tipo": tipo, "donde": donde, "linea": ln, "gravedad": gravedad})
    return out


def _vacio() -> Dict:
    return {"hosts": {}, "ips": {}, "imagenes": {}, "dominios": {}, "dominios_detalle": {},
            "secretos": [], "certificados": []}


def _fusionar(total: Dict, parte: Dict) -> None:
    """Suma a `total` lo de un fichero (`analizar_fichero`) o lo de un repositorio."""
    for k in ("hosts", "ips"):
        for clave, donde in parte[k].items():
            total[k].setdefault(clave, []).extend(donde if isinstance(donde, list) else [donde])
    for img, sitios in parte["imagenes"].items():
        total["imagenes"].setdefault(img, []).extend(sitios)
    for dom, n in parte["dominios"].items():
        total["dominios"][dom] = total["dominios"].get(dom, 0) + n
    for dom, det in (parte.get("dominios_detalle") or {}).items():
        t = total["dominios_detalle"].setdefault(dom, {"donde": [], "declarado": False, "nombres": []})
        t["declarado"] = t["declarado"] or det["declarado"]
        t["donde"] += det["donde"]
        t["nombres"] = sorted(set(t["nombres"]) | set(det["nombres"]))[:20]
    total["secretos"].extend(parte["secretos"])
    total["certificados"].extend(parte.get("certificados") or [])


def _certificados_con_clave(total: Dict) -> List[Dict]:
    """Marca como «con clave» también el certificado que tiene una clave privada
    en su misma carpeta (servidor.pem + servidor.key)."""
    carpetas_con_clave = {os.path.dirname(s["donde"]) for s in total["secretos"] if s["tipo"] in _CLAVES_TLS}
    for c in total["certificados"]:
        if c.get("con_clave"):
            c.setdefault("clave_en", "el mismo fichero")
        elif os.path.dirname(c["donde"]) in carpetas_con_clave:
            # Indicio fuerte, no prueba: no se ha comparado la clave con el certificado.
            c["con_clave"], c["clave_en"] = True, "la misma carpeta"
        else:
            c["con_clave"] = False
    return sorted(total["certificados"], key=lambda c: (not c["con_clave"], c["caduca_el"]), reverse=False)


def certificados_en_uso(resumen: Dict, inventarios: List[Dict], hoy: str = None) -> List[Dict]:
    """Certificados del código cuya clave privada está en el repositorio, cruzados
    con lo que se sirve hoy. Devuelve una fila por certificado con los hosts que
    lo usan. Coincide por huella; si el inventario es antiguo y no la trae, por
    nombre + fecha de caducidad."""
    hoy = hoy or time.strftime("%Y-%m-%d")
    por_huella, por_nombre = {}, {}
    for inv in inventarios:
        for a in (inv or {}).get("activos") or []:
            tls = a.get("tls") or {}
            if tls.get("huella"):
                por_huella.setdefault(tls["huella"], []).append(a.get("host"))
            if tls.get("cn") and tls.get("caduca_el"):
                por_nombre.setdefault((tls["cn"], tls["caduca_el"]), []).append(a.get("host"))
    vistos, filas = set(), []
    for c in resumen.get("certificados") or []:
        if not c.get("con_clave") or c["huella"] in vistos:
            continue
        vistos.add(c["huella"])
        hosts = por_huella.get(c["huella"]) or por_nombre.get((c["cn"], c["caduca_el"])) or []
        sitios = sorted({x["donde"] for x in resumen["certificados"] if x["huella"] == c["huella"]})
        carpetas = {os.path.dirname(x) for x in sitios}
        claves = sorted({s["donde"] for s in resumen.get("secretos") or []
                         if s["tipo"] in _CLAVES_TLS and os.path.dirname(s["donde"]) in carpetas})
        filas.append({"cn": c["cn"], "caduca_el": c["caduca_el"], "vigente": c["caduca_el"] >= hoy,
                      "hosts": sorted(set(h for h in hosts if h)), "donde": sitios, "claves": claves})
    return sorted(filas, key=lambda f: (not f["hosts"], not f["vigente"], f["cn"]))


class CodigoOrg:
    """Lee todos los repositorios de la organización y resume lo relevante."""

    def __init__(self, token: str = None, org: str = None, cache_dir: str = None):
        self.token = token or os.getenv("GITHUB_TOKEN", "")
        self.org = org or os.getenv("GITHUB_ORG", "")
        self.cache_dir = cache_dir or os.getenv("DNS_ZONE_DIR", "dns_zones")
        self.session = requests.Session()
        self.session.headers.update({"Authorization": f"token {self.token}",
                                     "Accept": "application/vnd.github+json",
                                     "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "osint-unredacted"})
        try:
            self.max_s_repo = float(os.getenv("CODIGO_ORG_REPO_MAX_S", "900") or 900)
        except ValueError:
            self.max_s_repo = 900.0

    def enabled(self) -> bool:
        return bool(self.token and self.org)

    @property
    def ruta_cache(self) -> str:
        return os.path.join(self.cache_dir, CACHE_NAME)

    @property
    def ruta_repos(self) -> str:
        return os.path.join(self.cache_dir, REPOS_NAME)

    @property
    def ruta_historial(self) -> str:
        return os.path.join(self.cache_dir, HISTORIAL_NAME)

    @staticmethod
    def _json(ruta: str) -> Dict:
        try:
            with open(ruta, encoding="utf-8") as fh:
                d = json.load(fh)
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def cargar(self) -> Dict:
        """Último resumen del código. Con la lectura del historial de git, si se hizo,
        en la clave «historial»."""
        resumen = self._json(self.ruta_cache)
        if resumen:
            hist = resumir_historial(self._json(self.ruta_historial), resumen)
            if hist:
                resumen["historial"] = hist
        return resumen

    # ------------------------------------------------------------
    # API
    # ------------------------------------------------------------
    def _get(self, url: str, **kw) -> requests.Response:
        """GET a la API; si se alcanza un límite breve, espera una vez y repite."""
        kw.setdefault("timeout", 30)
        r = self.session.get(url, **kw)
        if r.status_code in (403, 429) and ("rate limit" in r.text.lower()
                                            or r.headers.get("x-ratelimit-remaining") == "0"):
            reinicio = float(r.headers.get("x-ratelimit-reset") or 0)
            espera = float(r.headers.get("retry-after") or (reinicio - time.time() if reinicio else 60))
            if espera > 120:
                raise RuntimeError(f"límite de la API de GitHub agotado (vuelve en {espera / 60:.0f} min)")
            time.sleep(max(espera, 1) + 1)
            r = self.session.get(url, **kw)
        return r

    def repos(self) -> List[Dict]:
        salida, pagina = [], 1
        while True:
            r = self._get(f"{API}/orgs/{self.org}/repos",
                          params={"per_page": 100, "page": pagina, "type": "all"})
            if r.status_code != 200:
                raise RuntimeError(f"HTTP {r.status_code} al listar los repositorios de la organización")
            lote = r.json()
            if not lote:
                return salida
            salida += lote
            pagina += 1

    def _correos_repo(self, nombre: str, dominios: List[str], por_repo: int = 300) -> Tuple[Dict[str, str], str]:
        """({correo: último commit}, error) de un repositorio."""
        correos: Dict[str, str] = {}
        sufijos = tuple("@" + d.lower() for d in dominios)
        for pagina in range(1, max(1, por_repo // 100) + 1):
            try:
                r = self._get(f"{API}/repos/{self.org}/{nombre}/commits", params={"per_page": 100, "page": pagina})
            except (requests.RequestException, RuntimeError) as e:
                return correos, motivo_de_red(e, 120)
            if r.status_code == 409:          # repositorio vacío
                return correos, ""
            if r.status_code != 200:
                return correos, f"HTTP {r.status_code}"
            lote = r.json()
            for c in lote:
                for quien in ("author", "committer"):
                    dato = ((c.get("commit") or {}).get(quien) or {})
                    correo = str(dato.get("email") or "").lower()
                    if correo.endswith(sufijos):
                        fecha = str(dato.get("date") or "")[:10]
                        if fecha > correos.get(correo, ""):
                            correos[correo] = fecha
            if len(lote) < 100:
                break
        return correos, ""

    def correos_autores(self, dominios: List[str], repos: List[str] = None, por_repo: int = 300) -> Dict[str, str]:
        """Correos corporativos de quienes han hecho commits: {correo: último commit}.

        Sirve para saber a QUIÉN vigilar: la herramienta solo puede comprobar si un
        correo está comprometido si conoce el correo, y las fuentes públicas dan
        una decena. Los autores de commits son plantilla técnica real.
        """
        correos: Dict[str, str] = {}
        for nombre in repos or [r["name"] for r in self.repos()]:
            de_repo, error = self._correos_repo(nombre, dominios, por_repo)
            if error:
                log.info(f"    [!] Correos de autores de {nombre}: {error}")
            for correo, fecha in de_repo.items():
                correos[correo] = max(fecha, correos.get(correo, ""))
        return dict(sorted(correos.items()))

    # ------------------------------------------------------------
    # Lectura de la última versión
    # ------------------------------------------------------------
    def _leer_repo(self, repo: str, dominios: List[str], total: Dict, vacio: bool = False) -> Dict:
        """Recorre el tarball del repo en streaming. Devuelve contadores.

        Lanza si la descarga se corta: leer medio repositorio no es leerlo.
        """
        cuenta = {"ficheros": 0, "leidos": 0, "bytes": 0, "grandes_sin_leer": 0}
        limite = time.time() + self.max_s_repo
        with self._get(f"{API}/repos/{self.org}/{repo}/tarball", stream=True, timeout=120) as r:
            if r.status_code == 404 and vacio:
                return cuenta
            if r.status_code != 200:
                raise RuntimeError(f"HTTP {r.status_code} al descargar el código")
            r.raw.decode_content = True
            # gzip aparte y no «r|gz»: tarfile da por bueno un fichero cortado.
            with gzip.GzipFile(fileobj=r.raw, mode="rb") as gz:
                with tarfile.open(fileobj=gz, mode="r|") as tar:
                    for miembro in tar:
                        if time.time() > limite:
                            raise RuntimeError(f"más de {self.max_s_repo:.0f} s leyendo el repositorio")
                        if miembro.isfile():
                            self._leer_miembro(repo, tar, miembro, dominios, total, cuenta)
                while gz.read(65536):       # hasta el final: comprueba que llegó entero
                    pass
        return cuenta

    @staticmethod
    def _leer_miembro(repo: str, tar, miembro, dominios: List[str], total: Dict, cuenta: Dict) -> None:
        cuenta["ficheros"] += 1
        ruta = miembro.name.split("/", 1)[1] if "/" in miembro.name else miembro.name
        bajo = "/" + ruta.lower()
        sensible = _es_fichero_secreto(ruta)
        if any(d in bajo for d in _DIRS_FUERA):
            return
        if any(d in bajo for d in _DIRS_GENERADOS) and not (sensible or _es_infra(bajo)):
            return
        if bajo.endswith(_EXT_BINARIAS) and not sensible:
            return
        grande = miembro.size > MAX_FICHERO
        if grande or (sensible and bajo.endswith((".p12", ".jks", ".keystore", ".pfx"))):
            if sensible:
                total["secretos"].append({"tipo": "fichero sensible subido al repositorio",
                                          "donde": f"{repo}:{ruta}", "linea": 0,
                                          "gravedad": _gravedad_fichero(ruta)})
            cuenta["grandes_sin_leer"] += grande
            return
        fh = tar.extractfile(miembro)
        if fh is None:
            return
        crudo = fh.read()
        texto = _texto_de(crudo)
        if texto is None:
            return
        cuenta["leidos"] += 1
        cuenta["bytes"] += len(crudo)
        _fusionar(total, analizar_fichero(repo, ruta, texto, dominios))

    def _cargar_repos(self) -> Dict:
        """Lo guardado de cada repositorio. Si solo existe un resumen de la versión
        anterior de la herramienta, se reparte por repositorio."""
        d = self._json(self.ruta_repos)
        if d.get("org") == self.org and isinstance(d.get("repos"), dict):
            return d
        antiguo = self._json(self.ruta_cache)
        if antiguo.get("org") != self.org:
            antiguo = {}
        return {"org": self.org, "repos": _repartir_resumen(antiguo), "dominios": antiguo.get("dominios_buscados") or [],
                "correos_antiguos": antiguo.get("correos") or {}, "dominios_antiguos": antiguo.get("dominios") or {}}

    def _guardar(self, almacen: Dict, errores: List[str]) -> Dict:
        resumen = _componer(almacen, errores)
        escribir_atomico(self.ruta_repos, json.dumps(almacen, ensure_ascii=False))
        escribir_atomico(self.ruta_cache, json.dumps(resumen, ensure_ascii=False, indent=1))
        return resumen

    def olvidar(self, nombres: List[str]) -> Dict:
        """Quita del resumen repositorios que ya no existen."""
        with _CANDADO:
            almacen = self._cargar_repos()
            for n in nombres:
                almacen["repos"].pop(n, None)
            return self._guardar(almacen, [])

    def leer_todo(self, dominios: List[str], solo: List[str] = None, progreso=None,
                  completo: bool = False, max_segundos: float = None) -> Dict:
        """Lee los repos (o los de `solo`) que han cambiado y guarda el resumen, que
        siempre es el de TODA la organización. Devuelve el resumen.

        `completo` relee aunque no haya cambios y busca solo `dominios`; sin él se
        mantienen también los dominios buscados en lecturas anteriores.
        `max_segundos` limita la pasada: lo que falte sigue en la siguiente.
        Lanza RuntimeError si no se puede ni listar la organización (y no toca nada).
        """
        with _CANDADO:
            return self._leer_todo(dominios, solo, progreso, completo, max_segundos)

    def _leer_todo(self, dominios, solo, progreso, completo, max_segundos) -> Dict:
        fin = time.time() + max_segundos if max_segundos else float("inf")
        try:
            metas = self.repos()
        except (requests.RequestException, ValueError) as e:
            raise RuntimeError(motivo_de_red(e, 200)) from None
        almacen = self._cargar_repos()
        dominios = sorted({d.lower() for d in dominios} | (set() if completo else
                                                          {d for d in almacen.get("dominios") or [] if is_valid_domain(d)}))
        almacen["dominios"], almacen["total_repos"] = dominios, len(metas)
        guardados = almacen["repos"]

        por_id = {e.get("id"): n for n, e in guardados.items() if e.get("id")}
        actuales = {m["name"] for m in metas}
        for m in metas:                                    # renombrado: mismo id, otro nombre
            viejo = por_id.get(m.get("id"))
            if viejo and viejo != m["name"] and viejo not in actuales:
                guardados.pop(viejo, None)
        for nombre, e in guardados.items():
            e["desaparecido"] = nombre not in actuales

        errores, sin_tiempo = [], []
        for n in sorted(set(solo or []) - actuales):
            errores.append(f"{n}: no está en la organización o el token no lo ve")
        try:
            for meta in sorted(metas, key=lambda x: x.get("size", 0)):
                nombre = meta["name"]
                if solo and nombre not in solo:
                    continue
                if time.time() > fin:
                    sin_tiempo.append(nombre)
                    continue
                t0 = time.time()
                error = self._leer_uno(meta, guardados, dominios, completo)
                if error:
                    errores.append(f"{nombre}: {error}")
                if progreso:
                    progreso(nombre, (guardados.get(nombre) or {}).get("cuenta") or dict(_CUENTA_VACIA), time.time() - t0)
                if time.time() - t0 > 2:                   # solo si se ha descargado algo
                    escribir_atomico(self.ruta_repos, json.dumps(almacen, ensure_ascii=False))
            if sin_tiempo:
                errores.append(f"sin tiempo en esta pasada: {', '.join(sin_tiempo)}")
        finally:
            resumen = self._guardar(almacen, errores)
        return resumen

    def _leer_uno(self, meta: Dict, guardados: Dict, dominios: List[str], completo: bool) -> str:
        """Lee un repositorio si ha cambiado. Devuelve el error, o "" si fue bien."""
        nombre, ahora = meta["name"], time.strftime("%Y-%m-%d %H:%M:%S")
        previo = guardados.get(nombre)
        ficha = {"id": meta.get("id"), "ultimo_push": (meta.get("pushed_at") or "")[:10],
                 "archivado": bool(meta.get("archived")), "privado": bool(meta.get("private")),
                 "lenguaje": meta.get("language") or "", "desaparecido": False}
        if (previo and not completo and not previo.get("error") and previo.get("version") == VERSION_ANALISIS
                and previo.get("pushed_at") and previo["pushed_at"] == meta.get("pushed_at")
                and previo.get("rama") == meta.get("default_branch")
                and set(dominios) <= set(previo.get("dominios") or [])):
            previo.update(ficha, comprobado=ahora)
            return ""
        datos = _vacio()
        try:
            cuenta = self._leer_repo(nombre, dominios, datos, vacio=not meta.get("size"))
            error = ""
        except Exception as e:  # noqa: BLE001
            cuenta, error = dict(_CUENTA_VACIA), motivo_de_red(e, 160) or type(e).__name__
        if error and previo and previo.get("datos"):
            # Se conserva la lectura anterior, con su fecha.
            previo.update(ficha, error=error, intentado=ahora)
            return error
        datos["certificados"] = _certificados_con_clave(datos)
        entrada = {**ficha, "datos": datos, "cuenta": cuenta, "error": error, "version": VERSION_ANALISIS,
                   "dominios": dominios, "rama": meta.get("default_branch"), "leido": ahora,
                   # Una primera lectura cortada vale lo que encontró, pero no cuenta como hecha.
                   "comprobado": "" if error else ahora, "pushed_at": "" if error else meta.get("pushed_at") or ""}
        correos, fallo = ({}, "") if error else self._correos_repo(nombre, dominios)
        if fallo:
            for c, f in ((previo or {}).get("correos") or {}).items():
                correos[c] = max(f, correos.get(c, ""))
            entrada["pushed_at"] = ""                      # se reintenta en la próxima pasada
            fallo = f"correos de autores: {fallo}"
        entrada["correos"] = correos
        guardados[nombre] = entrada
        return error or fallo

    # ------------------------------------------------------------
    # Historial de git (opcional)
    # ------------------------------------------------------------
    def leer_historial(self, solo: List[str] = None, modo: str = "auto", max_commits: int = 300,
                       max_segundos: float = 3600, progreso=None) -> Dict:
        """Busca secretos en commits antiguos. Devuelve el resumen (`resumir_historial`).

        modo «gitleaks»: clona cada repositorio en una carpeta temporal, uno cada
        vez, y la borra. Ve todas las ramas y todo el historial.
        modo «api»: sin clonar; mira los `max_commits` últimos commits de la rama
        principal y, después, solo los nuevos. Una petición por commit.
        modo «auto»: gitleaks si está instalado; si no, la API.
        """
        if modo == "auto":
            modo = "gitleaks" if shutil.which("gitleaks") and shutil.which("git") else "api"
        if modo not in ("gitleaks", "api"):
            raise ValueError(f"modo desconocido: {modo}")
        if modo == "gitleaks" and not (shutil.which("gitleaks") and shutil.which("git")):
            raise RuntimeError("hace falta tener instalados gitleaks y git")
        with _CANDADO:
            fin = time.time() + max_segundos
            try:
                metas = self.repos()
            except (requests.RequestException, ValueError) as e:
                raise RuntimeError(motivo_de_red(e, 200)) from None
            almacen = self._json(self.ruta_historial)
            if almacen.get("org") != self.org:
                almacen = {"org": self.org, "repos": {}}
            guardados = almacen["repos"]
            if modo == "gitleaks":
                _limpiar_clones()
            metas = [m for m in metas if not solo or m["name"] in solo]
            # Primero lo que nunca se ha leído y luego lo más antiguo: si se acaba el
            # tiempo, la pasada siguiente sigue por donde se quedó.
            metas.sort(key=lambda m: ((guardados.get(m["name"]) or {}).get("fecha", ""), m.get("size", 0)))
            pendientes, parada = [], ""
            for meta in metas:
                nombre = meta["name"]
                previo = guardados.get(nombre) or {}
                if parada or time.time() > fin:
                    pendientes.append(nombre)
                    continue
                if not meta.get("size"):
                    guardados[nombre] = {"fecha": time.strftime("%Y-%m-%d"), "modo": modo, "commits": 0,
                                         "completo": True, "hallazgos": previo.get("hallazgos") or [], "error": ""}
                    continue
                if (previo.get("completo") and not previo.get("error") and previo.get("modo") == modo
                        and (modo == "gitleaks" or previo.get("version") == VERSION_ANALISIS) and previo.get("pushed_at") and previo["pushed_at"] == meta.get("pushed_at")):
                    previo["fecha"] = time.strftime("%Y-%m-%d")
                    continue
                try:
                    if modo == "gitleaks":
                        nuevo = self._historial_gitleaks(meta, max(30, fin - time.time()))
                    else:
                        nuevo = self._historial_api(meta, previo, max_commits, fin)
                except _LimiteAlcanzado as e:
                    parada = str(e)
                    pendientes.append(nombre)
                    guardados[nombre] = {**previo, "hallazgos": previo.get("hallazgos") or [], "error": parada}
                    continue
                except Exception as e:  # noqa: BLE001
                    guardados[nombre] = {**previo, "hallazgos": previo.get("hallazgos") or [],
                                         "error": motivo_de_red(e, 160) or type(e).__name__}
                else:
                    # Lo hallado antes sigue en el historial aunque esta pasada no lo mire.
                    nuevo["hallazgos"] = _unir_hallazgos(previo.get("hallazgos") or [], nuevo["hallazgos"])
                    guardados[nombre] = {**nuevo, "fecha": time.strftime("%Y-%m-%d"), "modo": modo,
                                         "pushed_at": meta.get("pushed_at") or "", "error": "", "version": VERSION_ANALISIS}
                escribir_atomico(self.ruta_historial, json.dumps(almacen, ensure_ascii=False))
                if progreso:
                    progreso(nombre, guardados[nombre])
            almacen["pendientes"], almacen["parada"] = pendientes, parada
            almacen["total_repos"] = len(metas) if not solo else almacen.get("total_repos", 0)
            escribir_atomico(self.ruta_historial, json.dumps(almacen, ensure_ascii=False))
            return resumir_historial(almacen, self._json(self.ruta_cache))

    def _url_clon(self, repo: str) -> str:
        return f"https://github.com/{self.org}/{repo}.git"

    def _historial_gitleaks(self, meta: Dict, segundos: float) -> Dict:
        nombre, kb = meta["name"], int(meta.get("size") or 0)
        carpeta = tempfile.mkdtemp(prefix="osint_hist_", dir=os.getenv("CODIGO_HISTORIAL_TMP") or None)   # permisos 700
        try:
            libre = shutil.disk_usage(carpeta).free
            if libre < kb * 1024 * 2 + 500 * 2**20:
                raise RuntimeError(f"poco disco para clonar ({kb // 1024} MB, quedan {libre // 2**20} MB)")
            clon, informe = os.path.join(carpeta, "repo.git"), os.path.join(carpeta, "informe.json")
            base = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR",
                                                                 "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy")}
            base.update(HOME=carpeta, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0")
            # El token va por entorno: ni en la URL ni en los argumentos, que se ven con `ps`.
            basic = base64.b64encode(f"x-access-token:{self.token}".encode()).decode()
            con_token = {**base, "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
                         "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic}"}
            fin = time.time() + segundos
            self._orden(["git", "clone", "--quiet", "--mirror", self._url_clon(nombre), clon], con_token, carpeta,
                        segundos, "git clone")
            # gitleaks no recibe el token, y su informe sale ya sin valores (--redact).
            self._orden(["gitleaks", "git", "--no-banner", "--redact=100", "--log-level", "error", "--exit-code", "0",
                         "--report-format", "json", "--report-path", informe, clon], base, carpeta,
                        max(10, fin - time.time()), "gitleaks")
            with open(informe, encoding="utf-8") as fh:
                filas = json.load(fh) or []
            return {"hallazgos": _de_gitleaks(nombre, filas), "commits": None, "completo": True, "ultimo": ""}
        finally:
            shutil.rmtree(carpeta, ignore_errors=True)

    @staticmethod
    def _orden(orden: List[str], entorno: Dict, carpeta: str, segundos: float, que: str) -> None:
        try:
            r = subprocess.run(orden, env=entorno, cwd=carpeta, capture_output=True, timeout=segundos)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"{que}: más de {segundos:.0f} s") from None
        except OSError as e:
            raise RuntimeError(f"{que}: {e.strerror}") from None
        if r.returncode != 0:                  # la salida no se copia: podría llevar contenido
            raise RuntimeError(f"{que} terminó con código {r.returncode}")

    def _historial_api(self, meta: Dict, previo: Dict, max_commits: int, fin: float) -> Dict:
        nombre = meta["name"]
        # Lo ya mirado no se repite, salvo que ahora se pida llegar más atrás o se busquen más cosas.
        hasta = previo.get("ultimo", "") if previo.get("modo") == "api" and previo.get("version") == VERSION_ANALISIS and (
            previo.get("completo") or max_commits <= previo.get("max_commits", 0)) else ""
        commits, pagina, alcanzado = [], 1, False
        while len(commits) < max_commits and not alcanzado:
            r = self._pedir_historial(f"{API}/repos/{self.org}/{nombre}/commits", {"per_page": 100, "page": pagina}, fin)
            if r is None:                      # repositorio vacío
                alcanzado = True
                break
            lote = r.json()
            for c in lote:
                if hasta and c["sha"] == hasta:
                    alcanzado = True
                    break
                commits.append(c)
            if len(lote) < 100:
                alcanzado = True
            pagina += 1
        recortado = len(commits) > max_commits or not alcanzado
        commits = commits[:max_commits]
        clave = os.urandom(32)                 # distingue valores iguales solo en memoria y en esta pasada
        abiertos: Dict[Tuple, Dict] = {}
        sin_diff = 0
        for c in commits:                      # del más nuevo al más antiguo
            if len(c.get("parents") or []) > 1:
                continue                       # una fusión repite los cambios de sus commits
            fecha = str(((c.get("commit") or {}).get("committer") or {}).get("date") or "")[:10]
            for f in self._ficheros_commit(nombre, c["sha"], fin):
                sin_diff += _analizar_cambio(nombre, f, c["sha"], fecha, clave, abiertos)
        completo = not recortado and (not hasta or bool(previo.get("completo")))
        return {"hallazgos": _cerrar(abiertos), "commits": (previo.get("commits") or 0) * bool(hasta) + len(commits),
                "completo": completo, "max_commits": max_commits, "sin_diff": sin_diff,
                "ultimo": commits[0]["sha"] if commits else previo.get("ultimo", "")}

    def _ficheros_commit(self, nombre: str, sha: str, fin: float) -> Iterator[Dict]:
        for pagina in range(1, 11):            # GitHub da 300 por página y 3.000 como mucho
            r = self._pedir_historial(f"{API}/repos/{self.org}/{nombre}/commits/{sha}",
                                      {"per_page": 300, "page": pagina}, fin)
            ficheros = (r.json().get("files") or []) if r is not None else []
            yield from ficheros
            if r is None or "next" not in (r.links or {}):
                return

    def _pedir_historial(self, url: str, params: Dict, fin: float) -> Optional[requests.Response]:
        if time.time() > fin:
            raise _LimiteAlcanzado("se agotó el tiempo de la pasada")
        r = self._get(url, params=params)
        if r.status_code == 409:
            return None
        if r.status_code != 200:
            raise RuntimeError(f"HTTP {r.status_code} al leer los commits")
        # La cuota es compartida con el resto de la herramienta: se deja un margen.
        if int(r.headers.get("x-ratelimit-remaining") or 9999) < 500:
            raise _LimiteAlcanzado("se reserva la cuota de la API de GitHub para el resto de la herramienta")
        return r


def _limpiar_clones(horas: float = 24) -> None:
    """Borra clones temporales de una pasada que se mató a medias."""
    raiz = os.getenv("CODIGO_HISTORIAL_TMP") or tempfile.gettempdir()
    try:
        for e in os.scandir(raiz):
            if (e.name.startswith("osint_hist_") and e.is_dir(follow_symlinks=False)
                    and e.stat(follow_symlinks=False).st_uid == os.getuid()
                    and time.time() - e.stat(follow_symlinks=False).st_mtime > horas * 3600):
                shutil.rmtree(e.path, ignore_errors=True)
    except OSError:
        pass


class _LimiteAlcanzado(Exception):
    """Hay que parar la pasada entera, no solo este repositorio."""


_CUENTA_VACIA = {"ficheros": 0, "leidos": 0, "bytes": 0, "grandes_sin_leer": 0}


# ============================================================
# Resumen a partir de lo guardado por repositorio
# ============================================================
def _repartir_resumen(resumen: Dict) -> Dict[str, Dict]:
    """Reparte por repositorio un resumen de la versión anterior de la herramienta."""
    fecha = str(resumen.get("fecha") or "")
    fallidos = {str(e).split(":", 1)[0] for e in resumen.get("errores") or []}
    salida: Dict[str, Dict] = {}
    for r in resumen.get("repos") or []:
        # Sin «pushed_at» ni «version»: se releerá en cuanto se pueda.
        salida[r["nombre"]] = {"datos": _vacio(), "leido": fecha,
                               "comprobado": "" if r["nombre"] in fallidos else fecha, "error": "",
                               "cuenta": {k: r.get(k, 0) for k in _CUENTA_VACIA}, "correos": {}, "antiguo": True,
                               **{k: r.get(k) for k in ("ultimo_push", "archivado", "privado", "lenguaje")}}

    def de(sitio: str) -> Optional[Dict]:
        e = salida.get(str(sitio).split(":", 1)[0])
        return e["datos"] if e else None

    for k in ("hosts", "ips", "imagenes"):
        for clave, sitios in (resumen.get(k) or {}).items():
            for sitio in sitios:
                d = de(sitio)
                if d is not None:
                    d[k].setdefault(clave, []).append(sitio)
    for k in ("secretos", "certificados"):
        for x in resumen.get(k) or []:
            d = de(x.get("donde", ""))
            if d is not None:
                d[k].append(x)
    return salida


def _componer(almacen: Dict, errores: List[str]) -> Dict:
    """Resumen de toda la organización con lo último que se sabe de cada repositorio."""
    total = _vacio()
    correos: Dict[str, str] = {}
    info_repos, fechas, avisos = [], [], []
    repos = almacen["repos"]
    for nombre, e in sorted(repos.items()):
        dia = str(e.get("comprobado") or e.get("leido") or "")[:10]
        datos = e.get("datos") or _vacio()
        _fusionar(total, {**datos, "secretos": [{**s, "leido_el": dia} for s in datos["secretos"]],
                          "certificados": [{**c, "leido_el": dia} for c in datos["certificados"]]})
        for c, f in (e.get("correos") or {}).items():
            correos[c] = max(f, correos.get(c, ""))
        info_repos.append({"nombre": nombre, "ultimo_push": e.get("ultimo_push") or "",
                           "archivado": bool(e.get("archivado")), "privado": bool(e.get("privado")),
                           "lenguaje": e.get("lenguaje") or "", **{**_CUENTA_VACIA, **(e.get("cuenta") or {})},
                           "leido_el": e.get("leido") or "", "comprobado_el": e.get("comprobado") or "",
                           "error": e.get("error") or "", "desaparecido": bool(e.get("desaparecido"))})
        if e.get("desaparecido"):
            avisos.append(f"{nombre}: ya no aparece en la organización (borrado, o el token perdió el permiso); "
                          f"se conserva lo leído el {dia}")
        elif e.get("comprobado"):
            fechas.append(e["comprobado"])
    if any(e.get("antiguo") for e in repos.values()):
        # Quedan repositorios sin releer: estos dos datos no se podían repartir.
        for c, f in (almacen.get("correos_antiguos") or {}).items():
            correos[c] = max(str(f), correos.get(c, ""))
        for d, n in (almacen.get("dominios_antiguos") or {}).items():
            total["dominios"][d] = max(n, total["dominios"].get(d, 0))
    dominios = sorted(total["dominios"].items(), key=lambda kv: (-kv[1], kv[0]))
    menciones = {}
    for d in almacen.get("dominios") or []:
        sitios = {x.rsplit(":", 1)[0] for h, v in total["hosts"].items() if _es_de(h, [d]) for x in v}
        menciones[d] = {"ficheros": len(sitios), "repos": len({x.split(":", 1)[0] for x in sitios})}
    return {
        # La fecha del resumen es la del repositorio comprobado hace MÁS tiempo.
        "org": almacen.get("org", ""), "fecha": min(fechas) if fechas else "",
        "ultima_pasada": time.strftime("%Y-%m-%d %H:%M:%S"),
        "dominios_buscados": almacen.get("dominios") or [],
        "correos": dict(sorted(correos.items())),
        "repos": info_repos, "errores": errores, "avisos": avisos,
        "hosts": {h: sorted(set(v))[:6] for h, v in sorted(total["hosts"].items())},
        "menciones_propias": menciones,
        "ips": {i: sorted(set(v))[:6] for i, v in sorted(total["ips"].items())},
        "imagenes": {i: sorted(set(v))[:12] for i, v in sorted(total["imagenes"].items())},
        "dominios": dict(dominios[:80]), "dominios_total": len(dominios),
        "dominios_detalle": {d: {**t, "donde": sorted(set(t["donde"]))[:6]}
                             for d, t in sorted(total["dominios_detalle"].items())},
        "secretos": total["secretos"],
        "certificados": _certificados_con_clave(total),
        "consulta": _consulta_resumen(almacen, errores),
    }


def _consulta_resumen(almacen: Dict, errores: List[str]) -> Dict:
    vivos = [e for e in almacen["repos"].values() if not e.get("desaparecido")]
    bien = sum(1 for e in vivos if e.get("comprobado") and not e.get("error"))
    # Los que nunca se han leído (primera pasada con --repos o sin tiempo) también cuentan.
    previstos = max(len(vivos), almacen.get("total_repos") or 0)
    return estado.por_cobertura(bien, previstos, "; ".join(errores)[:300] or "hay repositorios sin leer")


def frescura(resumen: Dict, max_dias: int = None, ahora: float = None) -> Dict:
    """Cuánto hace que se leyó el código. Lo que salga de una lectura antigua puede
    estar ya corregido, y lo subido después no se ha visto.

    {"fecha", "dias", "caducada", "atrasados": [repos], "texto"}
    """
    if max_dias is None:
        try:
            max_dias = int(os.getenv("CODIGO_ORG_MAX_DIAS", "") or MAX_DIAS)
        except ValueError:
            max_dias = MAX_DIAS
    ahora = ahora or time.time()

    def dias(fecha: str) -> Optional[int]:
        try:
            return max(0, int((ahora - time.mktime(time.strptime(str(fecha)[:10], "%Y-%m-%d"))) // 86400))
        except (ValueError, OverflowError):
            return None

    fecha = str((resumen or {}).get("fecha") or "")
    n = dias(fecha)
    atrasados = []
    for r in (resumen or {}).get("repos") or []:
        d = dias(r.get("comprobado_el", fecha))
        if not r.get("desaparecido") and (d is None or d > max_dias):
            atrasados.append(r["nombre"])
    if n is None:
        return {"fecha": "", "dias": None, "caducada": True, "atrasados": atrasados,
                "texto": "el código de la organización no se ha leído"}
    texto = f"código leído el {fecha[:10]}" + (f" (hace {n} días)" if n > 1 else "")
    if atrasados and len(atrasados) < len(resumen.get("repos") or []):
        texto += f"; {len(atrasados)} repositorio(s) sin comprobar desde hace más de {max_dias} días"
    return {"fecha": fecha[:10], "dias": n, "caducada": n > max_dias or bool(atrasados),
            "atrasados": atrasados, "texto": texto}


def actualizar_en_segundo_plano(dominios: List[str], max_segundos: float = 900) -> Optional[threading.Thread]:
    """Lanza la lectura incremental en un hilo y vuelve en el acto. None si no está
    configurada. El resumen se escribe de una vez al terminar: mientras tanto,
    `cargar()` sigue dando el anterior."""
    lector = CodigoOrg()
    if not lector.enabled() or not dominios:
        return None

    def _leer():
        try:
            r = lector.leer_todo(dominios, max_segundos=max_segundos)
            if r["errores"]:
                log.info(f"    [!] Lectura del código: {'; '.join(r['errores'])[:300]}")
        except Exception as e:  # noqa: BLE001
            log.warning(f"    [!] Lectura del código de la organización: {ocultar_secretos(e)[:200]}")

    hilo = threading.Thread(target=_leer, name="codigo_org", daemon=True)
    hilo.start()
    return hilo


# ============================================================
# Historial: de los cambios de un commit a hallazgos sin valor
# ============================================================
_RE_TROZO = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _huella(*partes) -> str:
    """Identifica el SITIO de un hallazgo. No se calcula con el valor: la huella de
    una contraseña corta permite adivinarla."""
    return hashlib.sha256("\0".join(str(p) for p in partes).encode()).hexdigest()[:16]


def _analizar_cambio(repo: str, fichero: Dict, sha: str, fecha: str, clave: bytes, abiertos: Dict) -> int:
    """Anota en `abiertos` los secretos que un commit añade o quita en un fichero.

    Los commits llegan del más nuevo al más antiguo. Las líneas quitadas también
    cuentan: delatan una clave que entró antes de los commits que se miran.
    Devuelve 1 si GitHub no manda las diferencias (fichero grande o binario).
    """
    ruta = fichero.get("filename") or ""
    accion = fichero.get("status")
    bajo = "/" + ruta.lower()
    if any(d in bajo for d in _DIRS_FUERA):
        return 0
    if _es_fichero_secreto(ruta) and accion in ("added", "removed"):
        _anotar(abiertos, (ruta, "fichero", ""), accion == "added", sha, fecha, 0,
                {"tipo": "fichero sensible subido al repositorio", "repo": repo, "ruta": ruta,
                 "gravedad": _gravedad_fichero(ruta)})
    if bajo.endswith(_EXT_BINARIAS):
        return 0
    parche = fichero.get("patch")
    if parche is None:
        return int(bool(fichero.get("changes")))
    lados = {"+": ([], []), "-": ([], [])}           # signo → (textos, números de línea)
    vieja = nueva = 0
    for linea in parche.split("\n"):
        m = _RE_TROZO.match(linea)
        if m:
            vieja, nueva = int(m.group(1)), int(m.group(2))
            continue
        signo = linea[:1]
        if signo in lados:
            lados[signo][0].append(linea[1:])
            lados[signo][1].append(nueva if signo == "+" else vieja)
        if signo != "\\":
            nueva += signo != "-"
            vieja += signo != "+"
    entran = set()
    for signo in ("+", "-"):
        textos, numeros = lados[signo]
        for tipo, ln, gravedad, valor in _iterar_secretos(ruta, "\n".join(textos)):
            mac = hmac.new(clave, valor.encode("utf-8", "replace"), hashlib.sha256).digest()
            k = (ruta, tipo, mac)
            if signo == "+":
                entran.add(k)
            elif k in entran:
                continue                                 # la línea se ha movido, no se ha quitado
            _anotar(abiertos, k, signo == "+", sha, fecha, numeros[ln - 1],
                    {"tipo": tipo, "repo": repo, "ruta": ruta, "gravedad": gravedad})
    return 0


def _anotar(abiertos: Dict, k: Tuple, entra: bool, sha: str, fecha: str, linea: int, base: Dict) -> None:
    h = abiertos.setdefault(k, {**base, "linea": linea, "commit": "", "fecha": "", "retirado_en": "", "retirado_el": ""})
    if entra:
        h.update(commit=sha, fecha=fecha, linea=linea)       # el más antiguo manda
    elif not h["commit"] and not h["retirado_en"]:
        h.update(retirado_en=sha, retirado_el=fecha)         # el último que lo quitó


def _cerrar(abiertos: Dict) -> List[Dict]:
    salida = []
    for h in abiertos.values():
        h["huella"] = _huella(h["repo"], h["ruta"], h["tipo"], h["commit"] or h["retirado_en"], h["linea"])
        salida.append(h)
    return salida


_REGLAS_MEDIA = ("generic-api-key", "curl-auth", "hashicorp-tf-password", "jwt")


def _de_gitleaks(repo: str, filas: List[Dict]) -> List[Dict]:
    """Pasa el informe de gitleaks a nuestro formato. Se copian SOLO estos campos:
    ni «Secret», ni «Match», ni el autor, ni el mensaje del commit."""
    salida = {}
    for f in filas if isinstance(filas, list) else []:
        ruta, regla = str(f.get("File") or ""), str(f.get("RuleID") or "")
        bajo = ruta.lower()
        if regla == "gcp-api-key" and _RE_RUTA_APP.search(bajo):
            gravedad = "info"
        elif _RE_RUTA_PRUEBA.search(bajo) or _RE_FICHERO_EJEMPLO.search(bajo):
            gravedad = "baja"
        else:
            gravedad = "media" if regla.startswith(_REGLAS_MEDIA) else "alta"
        h = {"tipo": f"gitleaks: {regla}", "repo": repo, "ruta": ruta, "linea": int(f.get("StartLine") or 0),
             "commit": str(f.get("Commit") or ""), "fecha": str(f.get("Date") or "")[:10], "gravedad": gravedad,
             "retirado_en": "", "retirado_el": ""}
        h["huella"] = _huella(repo, ruta, h["tipo"], h["commit"], h["linea"])
        salida[h["huella"]] = h
    return list(salida.values())


def _unir_hallazgos(antes: List[Dict], ahora: List[Dict]) -> List[Dict]:
    por_huella = {h["huella"]: h for h in antes}
    por_huella.update({h["huella"]: h for h in ahora})
    return sorted(por_huella.values(), key=lambda h: (h["ruta"], h["tipo"], h["fecha"], h["huella"]))


def resumir_historial(almacen: Dict, resumen: Dict = None) -> Dict:
    """Lo hallado en el historial de git de toda la organización. {} si no se ha leído.

    `en_version_actual`: True si ese sitio también tiene un secreto en la última
    versión leída; False si ya no; None si no se ha podido comparar.
    """
    repos = (almacen or {}).get("repos") or {}
    if not repos:
        return {}
    leidos = {r["nombre"] for r in (resumen or {}).get("repos") or [] if r.get("comprobado_el")}
    actuales: Dict[str, set] = {}
    for s in (resumen or {}).get("secretos") or []:
        actuales.setdefault(s["donde"], set()).add(s["tipo"])
    hallazgos = []
    for nombre, e in sorted(repos.items()):
        for h in e.get("hallazgos") or []:
            tipos = actuales.get(f"{h['repo']}:{h['ruta']}", set())
            if nombre not in leidos:
                sigue = None
            elif h["tipo"].startswith("gitleaks: "):
                sigue = True if tipos else None          # sus reglas ven más que las nuestras
            else:
                sigue = h["tipo"] in tipos
            hallazgos.append({**h, "en_version_actual": sigue})
    orden = {"alta": 0, "media": 1, "baja": 2, "info": 3}
    hallazgos.sort(key=lambda h: (orden.get(h["gravedad"], 9), h["repo"], h["ruta"], h["linea"]))
    enteros = [n for n, e in repos.items() if e.get("completo") and not e.get("error")]
    previstos = max(almacen.get("total_repos") or 0, len(repos))
    motivos = [f"{n}: {e['error']}" for n, e in sorted(repos.items()) if e.get("error")]
    a_medias = sum(1 for e in repos.values() if not e.get("completo") and not e.get("error"))
    if a_medias:
        motivos.append(f"{a_medias} repositorio(s) solo con los últimos commits")
    if almacen.get("pendientes"):
        motivos.append(f"{len(almacen['pendientes'])} repositorio(s) para la próxima pasada")
    fechas = [e["fecha"] for e in repos.values() if e.get("fecha")]
    return {"fecha": min(fechas) if fechas else "", "repos_leidos": len(enteros), "repos_previstos": previstos,
            "sin_diferencias": sum(e.get("sin_diff") or 0 for e in repos.values()),
            "hallazgos": hallazgos, "consulta": estado.por_cobertura(len(enteros), previstos, "; ".join(motivos)[:300])}


# ============================================================
# Dominios propios que nadie vigila
# ============================================================
def dominios_sin_vigilar(resumen: Dict, vigilados: List[str], inventarios: List[Dict] = None) -> List[Dict]:
    """Dominios que parecen de la organización y no están entre los `vigilados`.

    Solo PROPONE: no consulta ni escanea nada. Mira el código (nombres declarados,
    certificados con su clave) y, si se dan, los inventarios (certificados que
    cubren a la vez un nombre nuestro y otro dominio). Cada fila lleva sus pruebas y una confianza:

      alta   declarado como propio, certificado con su clave, o la misma marca
      media  declarado en la infraestructura con otro nombre: puede ser un cliente
      baja   solo mencionado: probablemente un proveedor
    """
    resumen = resumen or {}
    vigilados = [d.strip().lower() for d in vigilados or [] if d and d.strip()]
    propios = sorted(set(vigilados) | {d.lower() for d in resumen.get("dominios_buscados") or []})
    marcas = {_dominio_base(d).split(".")[0] for d in propios}
    marcas = {m for m in marcas if len(m) >= 4}

    def misma_marca(etiqueta: str) -> bool:
        # Dentro de otra palabra solo cuentan las marcas de 5 letras o más.
        return any(m == etiqueta or (len(m) >= 5 and m in etiqueta) for m in marcas)

    filas: Dict[str, Dict] = {}

    def fila(dominio: str) -> Dict:
        return filas.setdefault(dominio, {"dominio": dominio, "confianza": "baja", "motivos": [],
                                          "nombres": set(), "donde": []})

    def fuera(dominio: str) -> bool:
        partes = dominio.split(".")
        return len(partes) >= 2 and not _es_de(dominio, vigilados) and dominio not in _DOMINIOS_COMUNES \
            and not es_terminacion(dominio)      # «com.es» no es de nadie

    def sube(f: Dict, confianza: str, motivo: str) -> None:
        orden = ("baja", "media", "alta")
        f["confianza"] = max(f["confianza"], confianza, key=orden.index)
        if motivo not in f["motivos"]:
            f["motivos"].append(motivo)

    for d in resumen.get("dominios_buscados") or []:
        d = d.lower()
        if fuera(d):
            hosts = {h: s for h, s in (resumen.get("hosts") or {}).items() if _es_de(h, [d])}
            f = fila(d)
            sube(f, "alta", "declarado como propio al leer el código")
            f["nombres"] |= set(hosts)
            f["donde"] += [x for s in hosts.values() for x in s[:1]]
    detalle = resumen.get("dominios_detalle") or {}
    for d, n in (resumen.get("dominios") or {}).items():
        if not fuera(d) or d.split(".")[-1] not in _TLD_REALES:
            continue
        det, f = detalle.get(d) or {}, fila(d)
        sube(f, "baja", f"{n} mención(es) en ficheros de infraestructura")
        if det.get("declarado"):
            sube(f, "media", "declarado en la configuración (nginx o Terraform)")
        f["nombres"] |= set(det.get("nombres") or [])
        f["donde"] += det.get("donde") or []
    for c in resumen.get("certificados") or []:
        if not c.get("con_clave"):
            continue
        for nombre in {c.get("cn") or "", *(c.get("nombres") or [])}:
            nombre = nombre.lower().removeprefix("*.")
            d = _dominio_base(nombre)
            if fuera(nombre) and fuera(d) and d.split(".")[-1] in _TLD_REALES:
                f = fila(d)
                sube(f, "alta", "hay un certificado suyo con la clave privada en el repositorio")
                f["nombres"].add(nombre)
                f["donde"].append(c["donde"])
    sirven: Dict[str, set] = {}
    for inv in inventarios or []:
        for a in (inv or {}).get("activos") or []:
            tls = a.get("tls") or {}
            if a.get("es_tercero") or a.get("tras_cdn"):
                continue                     # el certificado es del proveedor
            nombres = {str(n).lower().removeprefix("*.") for n in (tls.get("cn") or "", *(tls.get("nombres") or []))}
            ajenos = {_dominio_base(n) for n in nombres if fuera(n)}
            # Un certificado que no cubre ningún nombre nuestro es el que el proveedor
            # sirve por defecto, y uno con muchos dominios es de alojamiento compartido.
            if len(ajenos) > 5 or not any(_es_de(n, propios) for n in nombres):
                continue
            for nombre in nombres:
                if fuera(nombre) and _dominio_base(nombre).split(".")[-1] in _TLD_REALES:
                    sirven.setdefault(_dominio_base(nombre), set()).add(a.get("host") or "")
    for d, hosts in sirven.items():
        if fuera(d):
            sube(fila(d), "media", f"comparte certificado con nombres nuestros en {len(hosts)} máquina(s)")
    for d, f in filas.items():
        if misma_marca(d.split(".")[0]):
            sube(f, "alta", "lleva la misma marca que los dominios vigilados")
    orden = {"alta": 0, "media": 1, "baja": 2}
    salida = []
    for f in sorted(filas.values(), key=lambda x: (orden[x["confianza"]], -len(x["nombres"]), x["dominio"])):
        nombres = sorted(f["nombres"] - {f["dominio"]})
        salida.append({**f, "nombres": len(nombres), "ejemplos": nombres[:8], "donde": sorted(set(f["donde"]))[:6],
                       "propuesta": "Confirmar con Sistemas si es de la empresa. Si lo es, añadirlo a la lista de "
                                    "vigilancia y a DOMINIOS_PROPIOS; si ya no se usa, retirarlo del código."})
    return salida


def donde_se_fija(resumen: Dict, tecnologia: str, version: str) -> List[str]:
    """Ficheros del código que fijan esa versión de esa tecnología (`nginx:1.18.0`)."""
    tec, ver = ((tecnologia or "").lower().split() or [""])[0], (version or "").lower()
    if not tec or not ver:
        return []
    sitios: List[str] = []
    for imagen, donde in (resumen.get("imagenes") or {}).items():
        nombre, _, tag = imagen.rpartition(":")
        if nombre.split("/")[-1] == tec and (tag.lstrip("v") == ver or tag.lstrip("v").startswith(ver + "-")):
            sitios.extend(donde)
    return sorted(set(sitios))
