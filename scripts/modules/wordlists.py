#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Diccionarios curados para descubrimiento de activos.

COMMON_SUBDOMAIN_LABELS reúne los nombres de subdominio corporativos más
frecuentes (correo, acceso remoto, entornos de desarrollo, paneles de gestión,
infraestructura, etc.). Se usa en la fuerza bruta DNS de discovery.py para
encontrar activos vivos que NO aparecen en los registros de Certificate
Transparency ni en el DNS pasivo (p. ej. VPNs, webmail, paneles internos que
nunca emitieron un certificado público).

La lista está ordenada por valor defensivo: primero la superficie de ataque
clásica (acceso remoto, correo, auth), luego entornos no productivos (dev/test/
staging, que suelen ir menos protegidos) y paneles de administración.

Es una lista compacta y de alta señal a propósito: prioriza velocidad y ratio
de acierto frente a exhaustividad. Se puede sustituir por un diccionario propio
con la variable de entorno DNS_WORDLIST (una etiqueta por línea).
"""

from . import ajustes_locales

COMMON_SUBDOMAIN_LABELS = [
    # ── Acceso remoto / perímetro (alta prioridad ASM) ──
    "vpn", "vpn1", "vpn2", "remote", "remoto", "access", "gateway", "gw",
    "portal", "extranet", "citrix", "rdp", "ssh", "sslvpn", "anyconnect",
    "connect", "fw", "firewall", "proxy", "bastion", "jump",
    # ── Correo ──
    "mail", "mail1", "mail2", "webmail", "smtp", "imap", "pop", "pop3",
    "mx", "mx1", "mx2", "email", "correo", "exchange", "owa", "autodiscover",
    "autoconfig", "relay", "mta", "mailgw", "zimbra",
    # ── Autenticación / identidad ──
    "auth", "sso", "login", "signin", "account", "accounts", "id", "identity",
    "oauth", "idp", "adfs", "secure", "ldap", "ad", "dc",
    # ── Entornos no productivos (menos protegidos) ──
    "dev", "devel", "development", "staging", "stage", "stg", "test",
    "testing", "qa", "uat", "sandbox", "demo", "preprod", "pre", "lab",
    "beta", "alpha", "old", "new", "legacy", "temp", "tmp",
    # ── DevOps / código / CI ──
    "git", "gitlab", "github", "svn", "bitbucket", "jenkins", "ci", "cd",
    "build", "nexus", "artifactory", "registry", "docker", "harbor",
    "sonar", "vault", "argocd",
    # ── Paneles / gestión ──
    "admin", "administrator", "adm", "manage", "management", "cpanel", "whm",
    "plesk", "webdisk", "dashboard", "panel", "console", "portainer",
    "pma", "phpmyadmin", "adminer", "webmin",
    # ── Colaboración / soporte ──
    "jira", "confluence", "wiki", "docs", "doc", "help", "support",
    "helpdesk", "ticket", "tickets", "servicedesk", "intranet", "internal",
    "corp", "portal2",
    # ── Observabilidad ──
    "status", "monitor", "monitoring", "grafana", "kibana", "prometheus",
    "nagios", "zabbix", "metrics", "log", "logs", "splunk", "elastic",
    "stats", "analytics",
    # ── Datos / almacenamiento ──
    "db", "database", "sql", "mysql", "postgres", "mongo", "redis",
    "backup", "backups", "storage", "s3", "minio", "nas", "files", "share",
    # ── Web / API / CDN ──
    "www", "www1", "www2", "web", "web1", "web2", "api", "api1", "api2",
    "apis", "rest", "graphql", "ws", "app", "apps", "application",
    "cdn", "static", "assets", "img", "images", "media", "video",
    "download", "downloads", "upload", "cloud", "edge", "origin",
    # ── Negocio ──
    "shop", "store", "cart", "checkout", "pay", "payment", "payments",
    "billing", "blog", "news", "crm", "erp", "hr", "marketing",
    "partner", "partners", "client", "clients", "customer", "my",
    # ── Infra / red ──
    "ns", "ns1", "ns2", "ns3", "ns4", "dns", "dns1", "dns2", "ftp",
    "sftp", "ftps", "lb", "loadbalancer", "router", "cache",
    "prod", "production", "srv", "server", "host",
]


# ============================================================
# Permutaciones de entorno
# ============================================================
# Por qué hacen falta: la fuerza bruta por diccionario encuentra `dev.dominio`
# pero NO `k8stest.dominio`, porque ese nombre no está en ninguna lista: es la
# combinación de un componente propio de la casa (`k8s`) con un marcador de
# entorno (`devel`). Los entornos no productivos se nombran así casi siempre, y
# son justo los que acaban expuestos sin querer.
#
# La estrategia es generar candidatos combinando lo que YA se ha descubierto
# (las etiquetas reales que usa la organización) con los marcadores de entorno
# habituales, en todas las formas de unión que se ven en la práctica.

# Marcadores de entorno/versión que se combinan con las etiquetas base.
ENV_MARKERS = [
    # Ordenados por frecuencia real: con el tope de candidatos, los primeros
    # marcadores se prueban con TODAS las bases y los últimos solo si cabe.
    "devel", "dev", "pre", "preprod", "test", "demo", "staging", "prod",
    "beta", "qa", "uat", "stg", "stage", "sandbox", "v2", "old", "new", "2",
    "develop", "development", "testing", "tst", "lab", "int", "integration",
    "alpha", "legacy", "backup", "tmp", "v1", "v3", "1", "01", "02",
]

# Etiquetas base de alto valor que siempre se combinan, aunque no se hayan
# descubierto: son las que suelen colgar del entorno interno de una empresa.
CORE_PERMUTATION_BASES = [
    "k8s", "kube", "kubernetes", "cluster", "docker", "registry", "harbor",
    "api", "apis", "app", "apps", "web", "portal", "admin", "panel", "back",
    "backend", "front", "frontend", "auth", "sso", "login", "db", "data",
    "git", "gitlab", "jenkins", "ci", "argo", "argocd", "vault", "consul",
    "grafana", "kibana", "elastic", "monitor", "logs", "metrics", "minio",
    "vpn", "srv", "server", "node", "master", "worker", "ingress", "lb",
    "mail", "smtp", "ftp", "files", "static", "cdn", "shop", "crm", "erp",
]

# Formas de unión observadas en la práctica, de más a menos frecuente.
# `{base}{marker}` es la que caza los nombres pegados tipo `k8stest`.
PERMUTATION_FORMS = (
    "{base}{marker}",
    "{base}-{marker}",
    "{marker}-{base}",
    "{marker}{base}",
    "{marker}.{base}",
    "{base}.{marker}",
)


def generate_permutations(bases, markers=None, forms=PERMUTATION_FORMS, limit: int = 12000):
    """Genera etiquetas candidatas combinando bases con marcadores de entorno.

    `bases` son las etiquetas propias de la organización (descubiertas o del
    catálogo). Se devuelve una lista sin duplicados y recortada a `limit`.

    El orden importa: se recorre por MARCADOR y no por base. Antes era al revés
    y, al llegar al tope, solo se habían probado las ~20 primeras bases (las
    del catálogo fijo, como `k8s`, no llegaban nunca). Así el recorte quita los
    marcadores raros, pero todas las bases se prueban con los importantes.
    """
    markers = markers or ENV_MARKERS
    bases = [b for b in dict.fromkeys((b or "").strip().lower() for b in bases)
             if b and len(b) <= 40]
    vistos = set()
    out = []
    for marker in markers:
        for form in forms:
            for base in bases:
                cand = form.format(base=base, marker=marker)
                # Una etiqueta que ya ES el marcador (dev-dev) no aporta nada.
                if cand == base or cand == marker or cand in vistos:
                    continue
                vistos.add(cand)
                out.append(cand)
                if len(out) >= limit:
                    return out
    return out


# ============================================================
# Plantillas de nombres de la casa
# ============================================================
# Las permutaciones genéricas no bastan cuando la organización nombra por
# proyecto o sede: `app-acme`, `acme-devel`, `api-acme`… El
# patrón no está en ningún diccionario, pero sí en los nombres que ya
# conocemos. Se separan las piezas de cada nombre en dos clases:
#   · estructurales: entorno o servicio (app, devel, api, k8s…)
#   · propias: cliente, proyecto o sede (acme, initech, sede-norte…)
# y se prueban todas las piezas propias con todas las plantillas vistas.

# Las que añade cada organización (ajustes_locales.json).
_PIEZAS_PROPIAS = {p.lower() for p in ajustes_locales.lista("piezas_de_nombres")}

# Piezas que describen servicio o entorno, no un cliente.
HOUSE_STRUCT_TOKENS = set(ENV_MARKERS) | {
    "app", "apps", "api", "apis", "www", "web", "panel", "admin", "portal",
    "pwa", "k8s", "backend", "back", "front",
    "frontend", "wiki", "developer", "developers", "docs", "cdn", "static",
    "mail", "smtp", "ws", "wss", "auth", "sso", "login", "monitor", "status",
    "facturacion", "billing", "pay", "payments", "shop", "blog", "dashboard",
    "console", "manager", "gestion", "cliente", "clientes", "partner",
    "public", "private", "internal", "service", "services", "srv",
} | _PIEZAS_PROPIAS

# Plantillas base (de partida). `{c}` es la pieza propia.
# Se amplían con las que se aprenden de los nombres conocidos.
HOUSE_TEMPLATES = [
    "{c}", "app-{c}", "{c}-devel", "devel-{c}",
    "{c}-preprod", "preprod-{c}",
    "api-{c}", "{c}-api", "{c}-test",
    "{c}-demo", "demo-{c}", "app.{c}",
    "panel-{c}", "k8s{c}", "{c}-pre", "pre-{c}", "{c}-dev", "dev-{c}",
    "www.{c}", "{c}-app", "{c}-v2", "{c}-beta", "test-{c}",
    *[t.lower() for t in ajustes_locales.lista("plantillas_de_nombres") if "{c}" in t],
]

# Etiquetas que se prueban por debajo de un subdominio que ya tiene hijos
# (segundo nivel: www.app.dominio, api.cliente.dominio…).
SECOND_LEVEL_LABELS = [
    "www", "app", "api", "admin", "panel", "portal", "dev", "devel", "test",
    "pre", "preprod", "demo", "staging", "beta", "auth",
    "login", "static", "cdn", "ws", "mail", "backend", "docs", "status",
    "monitor", "dashboard", "v2", "old", "new",
    *sorted(_PIEZAS_PROPIAS),
]


def _split_label(label: str):
    """Trocea una etiqueta en piezas y separadores: 'app-acme.x' → [app,-,acme,.,x]."""
    import re
    return [p for p in re.split(r"([-.])", (label or "").strip().lower()) if p]


def _es_propia(pieza: str) -> bool:
    return (len(pieza) > 2 and not pieza.isdigit()
            and pieza not in HOUSE_STRUCT_TOKENS and pieza not in "-.")


def house_tokens(labels):
    """Piezas propias (clientes, proyectos…) de los nombres conocidos, por frecuencia."""
    freq = {}
    for label in labels:
        for pieza in _split_label(label):
            if _es_propia(pieza):
                freq[pieza] = freq.get(pieza, 0) + 1
    # Desempate alfabético: el resultado debe ser el mismo en cada ejecución.
    return [t for t, _ in sorted(freq.items(), key=lambda kv: (-kv[1], kv[0]))]


def learn_templates(labels, min_count: int = 2):
    """Aprende plantillas de los nombres conocidos: 'app-acme-devel' → 'app-{c}-devel'.

    Solo cuenta los nombres con UNA pieza propia y al menos una estructural, y
    solo se queda con las plantillas que se repiten (`min_count`): una sola
    aparición puede ser casualidad, dos ya es una convención de nombres.
    """
    freq = {}
    for label in labels:
        piezas = _split_label(label)
        propias = [p for p in piezas if _es_propia(p)]
        estructurales = [p for p in piezas if p in HOUSE_STRUCT_TOKENS]
        if len(propias) != 1 or not estructurales:
            continue
        tpl = "".join("{c}" if p == propias[0] else p for p in piezas)
        freq[tpl] = freq.get(tpl, 0) + 1
    aprendidas = [t for t, n in sorted(freq.items(), key=lambda kv: (-kv[1], kv[0]))
                  if n >= min_count]
    return list(dict.fromkeys(HOUSE_TEMPLATES + aprendidas))


def generate_house_candidates(labels, limit: int = 15000):
    """Candidatos = piezas propias × plantillas de la casa (por plantilla, luego pieza)."""
    tokens = house_tokens(labels)
    vistos = set()
    out = []
    for tpl in learn_templates(labels):
        for tok in tokens:
            cand = tpl.format(c=tok)
            if cand in vistos or len(cand) > 63:
                continue
            vistos.add(cand)
            out.append(cand)
            if len(out) >= limit:
                return out
    return out
