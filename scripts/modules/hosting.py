#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Clasificación del proveedor de hosting de una IP (AWS, Google Cloud, Azure,
Cloudflare, IONOS, OVH…).

Por qué existe: saber QUÉ activos tenemos no basta; hace falta saber DÓNDE está
cada uno. Un subdominio en AWS lo gestiona un equipo, uno en IONOS otro, y uno
detrás de Cloudflare esconde su IP de origen. Sin esa atribución no se puede
repartir la remediación cuando aparece algo expuesto.

Estrategia en tres capas, de más fiable a más genérica:

  1. RANGOS OFICIALES  · Los grandes proveedores publican sus prefijos IP en
     ficheros públicos (ip-ranges.amazonaws.com, gstatic.com/ipranges…). Es la
     fuente autoritativa: si la IP cae dentro de un prefijo, la atribución es
     exacta e incluye servicio y región. Se descargan una vez y se cachean en
     disco (7 días por defecto) para no depender de la red en cada escaneo.

  2. ASN (Team Cymru)  · Para todo lo que no publica rangos (IONOS, OVH, Hetzner,
     Akamai, operadores…) se consulta el ASN de origen por DNS contra el servicio
     gratuito de Team Cymru (origin.asn.cymru.com). Da número de AS, nombre del
     AS, país y prefijo anunciado. Sin clave API y sin límites prácticos.

  3. HEURÍSTICA POR CNAME/rDNS · Un CNAME a *.cloudfront.net o un PTR terminado
     en .compute.amazonaws.com identifican al proveedor aunque fallen las capas
     anteriores. Además el CNAME revela servicios SaaS de terceros (Shopify,
     Zendesk, Netlify…) que no tienen IP propia atribuible.

Todo el módulo degrada con elegancia: si no hay red, la clasificación devuelve
"desconocido" y el inventario se genera igual.
"""

import csv
import ipaddress
import json
import os
import threading
import re
import time
from typing import Dict, List, Optional, Tuple

import dns.resolver

from .utils import (escribir_atomico, get_logger, make_session, ocultar_secretos,
                    run_named_parallel, run_parallel)

log = get_logger()

# Directorio de caché de los feeds de rangos (relativo a outputs/).
CACHE_DIRNAME = ".hosting_cache"
# Vida útil de la caché en horas. Los proveedores actualizan sus rangos a diario,
# pero una semana es más que suficiente para una revisión semanal de activos.
DEFAULT_TTL_H = 168


# ============================================================
# Capa 3 (a): heurística por sufijo de CNAME / rDNS
# ============================================================
# Sufijo de nombre  ->  (proveedor, servicio concreto)
# Ordenado de más específico a más genérico: se evalúa en orden.
CNAME_SIGNATURES: List[Tuple[str, Tuple[str, str]]] = [
    # ── AWS ──
    (".cloudfront.net", ("AWS", "CloudFront (CDN)")),
    (".elb.amazonaws.com", ("AWS", "Elastic Load Balancer")),
    (".elb.amazonaws.com.cn", ("AWS", "Elastic Load Balancer")),
    (".s3.amazonaws.com", ("AWS", "S3")),
    (".s3-website", ("AWS", "S3 Website")),
    (".awsglobalaccelerator.com", ("AWS", "Global Accelerator")),
    (".execute-api.", ("AWS", "API Gateway")),
    (".amazonaws.com", ("AWS", "AWS (genérico)")),
    (".amazonaws.com.cn", ("AWS", "AWS (genérico)")),
    (".awsdns-", ("AWS", "Route 53 (DNS)")),
    # ── Google ──
    (".run.app", ("Google Cloud", "Cloud Run")),
    (".appspot.com", ("Google Cloud", "App Engine")),
    (".cloudfunctions.net", ("Google Cloud", "Cloud Functions")),
    (".storage.googleapis.com", ("Google Cloud", "Cloud Storage")),
    (".googleusercontent.com", ("Google Cloud", "GCP (contenido)")),
    (".googlehosted.com", ("Google Cloud", "Google Hosted")),
    (".ghs.google.com", ("Google", "Google Sites/Workspace")),
    (".firebaseapp.com", ("Google", "Firebase Hosting")),
    (".web.app", ("Google", "Firebase Hosting")),
    (".withgoogle.com", ("Google", "Google")),
    # ── Microsoft / Azure ──
    (".azurewebsites.net", ("Azure", "App Service")),
    (".cloudapp.azure.com", ("Azure", "Cloud Service/VM")),
    (".cloudapp.net", ("Azure", "Cloud Service (clásico)")),
    (".trafficmanager.net", ("Azure", "Traffic Manager")),
    (".azureedge.net", ("Azure", "Azure CDN")),
    (".azurefd.net", ("Azure", "Front Door")),
    (".blob.core.windows.net", ("Azure", "Blob Storage")),
    (".azure-api.net", ("Azure", "API Management")),
    (".azurecontainer.io", ("Azure", "Container Instances")),
    (".outlook.com", ("Microsoft 365", "Exchange Online")),
    (".office.com", ("Microsoft 365", "Office 365")),
    (".office365.com", ("Microsoft 365", "Exchange Online")),
    (".sharepoint.com", ("Microsoft 365", "SharePoint")),
    (".msappproxy.net", ("Microsoft 365", "App Proxy")),
    ("enterpriseregistration.windows.net", ("Microsoft 365", "Entra ID (registro de dispositivos)")),
    (".manage.microsoft.com", ("Microsoft 365", "Intune")),
    (".microsoftonline.com", ("Microsoft 365", "Entra ID")),
    (".lync.com", ("Microsoft 365", "Skype Empresarial")),
    # ── CDNs / edge ──
    (".cloudflare.net", ("Cloudflare", "CDN")),
    (".cdn.cloudflare.net", ("Cloudflare", "CDN")),
    (".pages.dev", ("Cloudflare", "Cloudflare Pages")),
    (".workers.dev", ("Cloudflare", "Cloudflare Workers")),
    (".akamaiedge.net", ("Akamai", "CDN")),
    (".akamaized.net", ("Akamai", "CDN")),
    (".akadns.net", ("Akamai", "GTM/DNS")),
    (".edgekey.net", ("Akamai", "CDN")),
    (".edgesuite.net", ("Akamai", "CDN")),
    (".fastly.net", ("Fastly", "CDN")),
    (".fastlylb.net", ("Fastly", "CDN")),
    (".stackpathdns.com", ("StackPath", "CDN")),
    (".cdn77.org", ("CDN77", "CDN")),
    (".incapdns.net", ("Imperva", "WAF/CDN")),
    (".sucuri.net", ("Sucuri", "WAF/CDN")),
    # ── PaaS / SaaS de despliegue ──
    (".herokudns.com", ("Heroku", "Heroku")),
    (".herokuapp.com", ("Heroku", "Heroku")),
    (".vercel-dns.com", ("Vercel", "Vercel")),
    (".vercel.app", ("Vercel", "Vercel")),
    (".netlify.app", ("Netlify", "Netlify")),
    (".netlify.com", ("Netlify", "Netlify")),
    (".github.io", ("GitHub", "GitHub Pages")),
    (".gitlab.io", ("GitLab", "GitLab Pages")),
    (".render.com", ("Render", "Render")),
    (".fly.dev", ("Fly.io", "Fly.io")),
    (".ondigitalocean.app", ("DigitalOcean", "App Platform")),
    (".readthedocs.io", ("Read the Docs", "Docs")),
    # ── SaaS de negocio (sin IP propia atribuible) ──
    (".myshopify.com", ("Shopify", "Tienda")),
    (".zendesk.com", ("Zendesk", "Soporte")),
    (".freshdesk.com", ("Freshworks", "Soporte")),
    (".hubspot.net", ("HubSpot", "Marketing")),
    (".hs-sites.com", ("HubSpot", "Landing pages")),
    (".sendgrid.net", ("SendGrid", "Correo")),
    (".mailgun.org", ("Mailgun", "Correo")),
    (".wixdns.net", ("Wix", "Web")),
    (".wpengine.com", ("WP Engine", "WordPress")),
    (".statuspage.io", ("Atlassian", "Statuspage")),
    (".atlassian.net", ("Atlassian", "Jira/Confluence Cloud")),
    (".salesforce.com", ("Salesforce", "CRM")),
    (".pardot.com", ("Salesforce", "Pardot")),
    (".typeform.com", ("Typeform", "Formularios")),
    (".surveymonkey.com", ("SurveyMonkey", "Encuestas")),
    (".zohohost.com", ("Zoho", "Zoho")),
    (".bigcommerce.com", ("BigCommerce", "Tienda")),
    (".squarespace.com", ("Squarespace", "Web")),
    (".webflow.io", ("Webflow", "Web")),
    (".ghost.io", ("Ghost", "Blog")),
    # ── Hosting europeo habitual ──
    (".kasserver.com", ("All-Inkl", "Hosting compartido")),
    (".ionos.", ("IONOS", "IONOS")),
    (".1and1.", ("IONOS", "1&1/IONOS")),
    (".hosteurope.de", ("Host Europe", "Hosting")),
    (".ovh.net", ("OVH", "OVHcloud")),
    (".ovh.", ("OVH", "OVHcloud")),
    (".hetzner.", ("Hetzner", "Hetzner")),
    (".your-server.de", ("Hetzner", "Servidor dedicado")),
    (".arsyshosting.", ("Arsys", "Hosting")),
    (".acens.", ("Acens", "Hosting")),
    (".dinaserver.com", ("Dinahosting", "Hosting")),
    (".cdmon.", ("CDmon", "Hosting")),
    (".nominalia.", ("Nominalia", "Hosting")),
    (".strato.", ("Strato", "Hosting")),
    (".siteground.", ("SiteGround", "Hosting")),
    (".godaddy.com", ("GoDaddy", "Hosting")),
    (".secureserver.net", ("GoDaddy", "Hosting")),
    (".hostgator.", ("HostGator", "Hosting")),
    (".bluehost.com", ("Bluehost", "Hosting")),
    (".digitalocean.com", ("DigitalOcean", "Droplet")),
    (".linodeusercontent.com", ("Linode", "Linode")),
    (".linode.com", ("Linode", "Linode")),
    (".vultr.com", ("Vultr", "Vultr")),
    (".contabo.", ("Contabo", "VPS")),
    (".scaleway.com", ("Scaleway", "Scaleway")),
    (".oraclecloud.com", ("Oracle Cloud", "OCI")),
    (".alicloudsec.com", ("Alibaba Cloud", "Alibaba")),
    (".aliyuncs.com", ("Alibaba Cloud", "Alibaba")),
]

# rDNS (PTR) -> proveedor. Complementa al CNAME cuando el host resuelve a IP directa.
PTR_SIGNATURES: List[Tuple[str, str]] = [
    (".compute.amazonaws.com", "AWS"),
    (".amazonaws.com", "AWS"),
    (".bc.googleusercontent.com", "Google Cloud"),
    (".googleusercontent.com", "Google Cloud"),
    (".1e100.net", "Google"),
    (".cloudapp.net", "Azure"),
    (".cloudapp.azure.com", "Azure"),
    (".azure.com", "Azure"),
    (".ovh.net", "OVH"),
    (".hetzner.com", "Hetzner"),
    (".your-server.de", "Hetzner"),
    (".clients.your-server.de", "Hetzner"),
    (".ionos.", "IONOS"),
    (".1and1.", "IONOS"),
    (".kasserver.com", "IONOS"),
    (".digitalocean.com", "DigitalOcean"),
    (".linodeusercontent.com", "Linode"),
    (".vultrusercontent.com", "Vultr"),
    (".contaboserver.net", "Contabo"),
    (".scw.cloud", "Scaleway"),
    (".oraclecloud.com", "Oracle Cloud"),
    (".arsys.", "Arsys"),
    (".acens.net", "Acens"),
    (".dinaserver.com", "Dinahosting"),
    (".telefonica.", "Telefónica"),
    (".rima-tde.net", "Telefónica"),
    (".vodafone.", "Vodafone"),
    (".orange.", "Orange"),
]

# ============================================================
# Capa 2 (b): ASN conocidos -> proveedor normalizado
# ============================================================
# Cuando el nombre del AS no basta (o para normalizarlo), se mapea el número.
ASN_PROVIDERS: Dict[int, str] = {
    16509: "AWS", 14618: "AWS", 8987: "AWS", 7224: "AWS", 38895: "AWS",
    15169: "Google", 396982: "Google Cloud", 19527: "Google", 36384: "Google",
    8075: "Azure", 8068: "Azure", 8069: "Azure", 12076: "Azure", 6584: "Azure",
    13335: "Cloudflare", 209242: "Cloudflare", 132892: "Cloudflare",
    54113: "Fastly", 394192: "Fastly",
    20940: "Akamai", 16625: "Akamai", 21342: "Akamai", 32787: "Akamai",
    14061: "DigitalOcean", 63949: "Linode", 20473: "Vultr",
    16276: "OVH", 35540: "OVH",
    24940: "Hetzner", 213230: "Hetzner",
    8560: "IONOS", 34011: "IONOS", 8972: "IONOS", 197540: "IONOS",
    12874: "Fastweb", 6939: "Hurricane Electric",
    31898: "Oracle Cloud", 7160: "Oracle Cloud",
    45102: "Alibaba Cloud", 37963: "Alibaba Cloud",
    36351: "IBM Cloud",
    3356: "Lumen", 174: "Cogent",
    3352: "Telefónica", 12956: "Telefónica", 6739: "Vodafone (ONO)",
    12430: "Vodafone", 12479: "Orange España", 15704: "Adamo",
    51265: "Arsys", 15924: "Acens", 42612: "Dinahosting", 197595: "CDmon",
    47583: "Hostinger", 60781: "LeaseWeb", 16265: "LeaseWeb",
    24961: "myLoc", 51167: "Contabo", 12876: "Scaleway",
    54825: "AWS", 199524: "G-Core", 60068: "Datacamp/CDN77",
    36459: "GitHub", 36352: "ColoCrossing",
    62044: "Zscaler", 22616: "Zscaler", 53813: "Imperva", 19551: "Imperva",
    30148: "Sucuri", 32475: "SingleHop",
}

# Palabras clave en el nombre del AS -> proveedor normalizado (último recurso).
ASNAME_KEYWORDS: List[Tuple[str, str]] = [
    ("AMAZON", "AWS"), ("AWS", "AWS"),
    ("GOOGLE", "Google"), ("GCP", "Google Cloud"),
    ("MICROSOFT", "Azure"), ("AZURE", "Azure"),
    ("CLOUDFLARE", "Cloudflare"), ("FASTLY", "Fastly"), ("AKAMAI", "Akamai"),
    ("DIGITALOCEAN", "DigitalOcean"), ("LINODE", "Linode"), ("VULTR", "Vultr"),
    ("OVH", "OVH"), ("HETZNER", "Hetzner"), ("IONOS", "IONOS"),
    ("1AND1", "IONOS"), ("ONEANDONE", "IONOS"),
    ("ORACLE", "Oracle Cloud"), ("ALIBABA", "Alibaba Cloud"),
    ("IBM", "IBM Cloud"), ("SALESFORCE", "Salesforce"),
    ("TELEFONICA", "Telefónica"), ("VODAFONE", "Vodafone"), ("ORANGE", "Orange"),
    ("ARSYS", "Arsys"), ("ACENS", "Acens"), ("DINAHOSTING", "Dinahosting"),
    ("CDMON", "CDmon"), ("HOSTINGER", "Hostinger"), ("LEASEWEB", "LeaseWeb"),
    ("CONTABO", "Contabo"), ("SCALEWAY", "Scaleway"), ("ONLINE SAS", "Scaleway"),
    ("GITHUB", "GitHub"), ("SHOPIFY", "Shopify"), ("HEROKU", "Heroku"), ("NETLIFY", "Netlify"),
    ("VERCEL", "Vercel"), ("ZSCALER", "Zscaler"), ("IMPERVA", "Imperva"),
    ("INCAPSULA", "Imperva"), ("SUCURI", "Sucuri"), ("GCORE", "G-Core"),
    ("STACKPATH", "StackPath"), ("CDN77", "CDN77"), ("DATACAMP", "CDN77"),
]

# Proveedores que actúan como CDN/WAF por delante del origen real: si la IP
# pública es suya, el servidor de verdad está OCULTO detrás.
FRONTING_PROVIDERS = {"Cloudflare", "Akamai", "Fastly", "Imperva", "Sucuri",
                      "StackPath", "CDN77", "G-Core", "Zscaler"}

# Servicios de una nube genérica que se publican desde frontales COMPARTIDOS entre
# miles de clientes (un bucket, Cloud Run, App Service…). El nombre es nuestro,
# pero la IP no es una máquina nuestra: sus puertos son los del proveedor.
SERVICIOS_COMPARTIDOS = {"S3", "S3 Website", "API Gateway", "CloudFront (CDN)",
                         "Cloud Run", "App Engine", "Cloud Functions", "Cloud Storage",
                         "Google Hosted", "Google Sites/Workspace", "Firebase Hosting",
                         "App Service", "Azure CDN", "Front Door", "Blob Storage",
                         "API Management", "App Platform",
                         # Los mismos, con el nombre que les dan los feeds de rangos. El
                         # acelerador de AWS no está: sus IP fijas son de un solo cliente.
                         "API_GATEWAY", "AzureStorage", "AzureAppService", "AzureFrontDoor",
                         "AzureApiManagement"}

# Proveedores que solo venden un servicio: en sus IP no hay máquinas de clientes,
# aunque se llegue a ellas por un registro A y ningún CNAME los delate.
PROVEEDORES_SOLO_SAAS = {"GitHub", "Heroku", "Netlify", "Vercel", "Shopify", "Salesforce"}

# Cuando dos feeds publican el MISMO prefijo, cuál describe mejor la IP. AWS
# repite cada prefijo una vez por servicio y otra bajo el paraguas «AMAZON».
_PREFERENCIA_SERVICIO = {"CLOUDFRONT": 5, "GLOBALACCELERATOR": 4, "API_GATEWAY": 4, "S3": 4, "EC2": 3}


def _preferencia(proveedor: str, servicio: str) -> Tuple[int, int]:
    # goog.json contiene todo Google, incluidos los rangos que alquila a clientes
    # (cloud.json): a igual prefijo, es de un cliente de Google Cloud.
    return (0 if proveedor == "Google" else 1,
            _PREFERENCIA_SERVICIO.get(servicio, 2) if servicio else 0)


def ip_publica(ip: str) -> bool:
    """¿Es una dirección alcanzable desde Internet? (ni privada, ni CGNAT, ni reservada)."""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# ============================================================
# Descarga y caché de los feeds oficiales de rangos IP
# ============================================================
# Una línea que empieza por un prefijo (203.0.113.0/24), en los feeds de texto.
_LINEA_CON_RANGO = r"^[0-9a-f.:]+/\d+"


class CloudRanges:
    """Descarga, cachea y consulta los rangos IP publicados por los proveedores.

    Los prefijos se indexan por su primer octeto (IPv4) o sus dos primeros
    bytes (IPv6) para que la búsqueda sea O(prefijos del bucket) y no un barrido
    lineal sobre decenas de miles de redes en cada IP.
    """

    def __init__(self, cache_dir: str, ttl_hours: float = DEFAULT_TTL_H, timeout: int = 20):
        self.cache_dir = cache_dir
        self.ttl = ttl_hours * 3600
        self.timeout = timeout
        self.session = make_session()
        # bucket -> [(red, proveedor, servicio, región)]
        self._buckets: Dict[Tuple[int, int], List[Tuple] ] = {}
        # Redes más cortas que el bucket (/8 en v4, /16 en v6): se comprueban siempre.
        self._wide: List[Tuple] = []
        self.loaded_sources: Dict[str, int] = {}
        os.makedirs(self.cache_dir, exist_ok=True)

    # ---------- caché en disco ----------
    def _cache_path(self, name: str) -> str:
        return os.path.join(self.cache_dir, f"{name}.cache")

    def _fetch(self, name: str, url: str, debe_llevar: str = "") -> Optional[str]:
        """Devuelve el contenido del feed, usando la caché si sigue fresca.

        `debe_llevar` es para los feeds que no son JSON: sin ese patrón es una página de
        error con código 200, que ni vale ni se guarda (tapaba el feed toda la semana).
        """
        path = self._cache_path(name)

        def vale(texto: str) -> bool:
            return bool(re.search(debe_llevar, texto, re.M | re.I))
        try:
            if os.path.exists(path) and (time.time() - os.path.getmtime(path)) < self.ttl:
                with open(path, encoding="utf-8") as fh:
                    guardado = fh.read()
                if vale(guardado):
                    return guardado
        except OSError:
            pass
        try:
            r = self.session.get(url, timeout=self.timeout)
            if r.status_code != 200 or not r.text:
                raise RuntimeError(f"HTTP {r.status_code}")
            if not vale(r.text):
                raise RuntimeError("la respuesta no trae rangos")
            try:
                escribir_atomico(path, r.text)
            except OSError as e:      # sin disco se sigue sin caché
                log.debug(f"    [!] Rangos {name}: no se pudo guardar la caché ({e})")
            return r.text
        except Exception as e:  # noqa: BLE001
            log.debug(f"    [!] Rangos {name}: {ocultar_secretos(e)}")
            # Caché caducada pero existente: mejor datos viejos que ninguno.
            try:
                if os.path.exists(path):
                    with open(path, encoding="utf-8") as fh:
                        guardado = fh.read()
                    return guardado if vale(guardado) else None
            except OSError:
                pass
            return None

    def _json(self, name: str, raw: str) -> Dict:
        """Interpreta un feed JSON. Si no es válido, se borra de la caché.

        Una página de error guardada como feed dejaba al proveedor sin rangos
        durante toda la vida de la caché (una semana), en silencio.
        """
        try:
            data = json.loads(raw)
            if isinstance(data, dict):
                return data
        except ValueError:
            pass
        log.warning(f"    [!] Rangos {name}: el feed no es un JSON válido; se descarta de la caché")
        try:
            os.unlink(self._cache_path(name))
        except OSError:
            pass
        return {}

    # ---------- índice ----------
    def _add(self, cidr: str, provider: str, service: str = "", region: str = "") -> bool:
        try:
            net = ipaddress.ip_network(cidr.strip(), strict=False)
        except ValueError:
            return False
        entry = (net, provider, service, region)
        if net.version == 4:
            if net.prefixlen < 8:
                self._wide.append(entry)
                return True
            first = int(net.network_address) >> 24
            self._buckets.setdefault((4, first), []).append(entry)
        else:
            if net.prefixlen < 16:
                self._wide.append(entry)
                return True
            first = int(net.network_address) >> 112
            self._buckets.setdefault((6, first), []).append(entry)
        return True

    # ---------- parsers por proveedor ----------
    def _load_aws(self) -> int:
        raw = self._fetch("aws", "https://ip-ranges.amazonaws.com/ip-ranges.json")
        if not raw:
            return 0
        n = 0
        data = self._json("aws", raw)
        for p in data.get("prefixes", []):
            # AWS repite cada prefijo por servicio; "AMAZON" es el paraguas, así
            # que se prefiere el servicio concreto (EC2, S3, CLOUDFRONT…).
            svc = p.get("service", "")
            if svc == "AMAZON":
                svc = ""
            self._add(p.get("ip_prefix", ""), "AWS", svc, p.get("region", ""))
            n += 1
        for p in data.get("ipv6_prefixes", []):
            svc = p.get("service", "")
            if svc == "AMAZON":
                svc = ""
            self._add(p.get("ipv6_prefix", ""), "AWS", svc, p.get("region", ""))
            n += 1
        return n

    def _load_gcp(self) -> int:
        n = 0
        for name, url, prov in (
            ("gcp", "https://www.gstatic.com/ipranges/cloud.json", "Google Cloud"),
            ("google", "https://www.gstatic.com/ipranges/goog.json", "Google"),
        ):
            raw = self._fetch(name, url)
            if not raw:
                continue
            data = self._json(name, raw)
            for p in data.get("prefixes", []):
                cidr = p.get("ipv4Prefix") or p.get("ipv6Prefix") or ""
                if cidr:
                    self._add(cidr, prov, p.get("service", ""), p.get("scope", ""))
                    n += 1
        return n

    def _load_azure(self) -> int:
        # Microsoft publica el JSON con una URL que cambia cada semana; la página
        # de descarga siempre enlaza a la vigente, así que se extrae de ahí.
        raw = self._fetch("azure", "https://www.microsoft.com/en-us/download/details.aspx?id=56519",
                          r"ServiceTags_Public_\d+\.json")
        url = None
        if raw:
            m = re.search(r"https://download\.microsoft\.com/download/[^\"'\s]+ServiceTags_Public_\d+\.json", raw)
            if m:
                url = m.group(0)
        if not url:
            return 0
        data_raw = self._fetch("azure_ranges", url)
        if not data_raw:
            return 0
        data = self._json("azure_ranges", data_raw)
        n = 0
        for tag in data.get("values", []):
            props = tag.get("properties", {}) or {}
            svc = props.get("systemService", "") or tag.get("name", "")
            region = props.get("region", "") or ""
            for cidr in props.get("addressPrefixes", []) or []:
                self._add(cidr, "Azure", svc, region)
                n += 1
        return n

    def _load_cloudflare(self) -> int:
        n = 0
        for name, url in (("cf_v4", "https://www.cloudflare.com/ips-v4"),
                          ("cf_v6", "https://www.cloudflare.com/ips-v6")):
            raw = self._fetch(name, url, _LINEA_CON_RANGO)
            if not raw:
                continue
            for line in raw.splitlines():
                # Una página de error con 200 no cuenta como rangos cargados.
                n += bool(self._add(line, "Cloudflare", "CDN/WAF"))
        return n

    def _load_fastly(self) -> int:
        raw = self._fetch("fastly", "https://api.fastly.com/public-ip-list")
        if not raw:
            return 0
        data = self._json("fastly", raw)
        n = 0
        for key in ("addresses", "ipv6_addresses"):
            for cidr in data.get(key, []):
                self._add(cidr, "Fastly", "CDN")
                n += 1
        return n

    def _load_digitalocean(self) -> int:
        raw = self._fetch("digitalocean", "https://digitalocean.com/geo/google.csv", _LINEA_CON_RANGO)
        if not raw:
            return 0
        n = 0
        for row in csv.reader(raw.splitlines()):
            if row and "/" in row[0]:
                region = row[2] if len(row) > 2 else ""
                n += self._add(row[0], "DigitalOcean", "", region)
        return n

    def _load_oracle(self) -> int:
        raw = self._fetch("oracle", "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json")
        if not raw:
            return 0
        data = self._json("oracle", raw)
        n = 0
        for region in data.get("regions", []):
            rname = region.get("region", "")
            for c in region.get("cidrs", []):
                self._add(c.get("cidr", ""), "Oracle Cloud", "", rname)
                n += 1
        return n

    def _load_github(self) -> int:
        raw = self._fetch("github", "https://api.github.com/meta")
        if not raw:
            return 0
        data = self._json("github", raw)
        n = 0
        # «actions» se deja fuera a propósito: son los rangos de Azure desde los que
        # SALEN los ejecutores de GitHub Actions. Ningún nombre DNS apunta ahí, y
        # con ellos una IP de Azure o Microsoft 365 aparecía como «GitHub».
        for key in ("pages", "web", "api", "hooks"):
            for cidr in data.get(key, []) or []:
                self._add(cidr, "GitHub", key)
                n += 1
        return n

    def _load_linode(self) -> int:
        raw = self._fetch("linode", "https://geoip.linode.com/", _LINEA_CON_RANGO)
        if not raw:
            return 0
        n = 0
        for line in raw.splitlines():
            if line.startswith("#") or "," not in line:
                continue
            parts = line.split(",")
            if "/" in parts[0]:
                n += self._add(parts[0], "Linode", "", parts[1] if len(parts) > 1 else "")
        return n

    # ---------- carga completa ----------
    def load(self) -> Dict[str, int]:
        """Carga todos los feeds EN PARALELO (la primera vez descarga; luego caché)."""
        tasks = {
            "AWS": self._load_aws,
            "Google Cloud": self._load_gcp,
            "Azure": self._load_azure,
            "Cloudflare": self._load_cloudflare,
            "Fastly": self._load_fastly,
            "DigitalOcean": self._load_digitalocean,
            "Oracle Cloud": self._load_oracle,
            "GitHub": self._load_github,
            "Linode": self._load_linode,
        }
        res = run_named_parallel(tasks, max_workers=len(tasks), timeout=90)
        for name, count in res.items():
            self.loaded_sources[name] = count if isinstance(count, int) else 0
        vacios = sorted(k for k, v in self.loaded_sources.items() if not v)
        if vacios:
            log.warning(f"    [!] Sin rangos oficiales de: {', '.join(vacios)} "
                        "(esas IPs se atribuyen por ASN, que es menos preciso)")
        total = sum(self.loaded_sources.values())
        log.info(f"    [+] Rangos cloud cargados: {total} prefijos de "
                 f"{sum(1 for v in self.loaded_sources.values() if v)} proveedores")
        return self.loaded_sources

    # ---------- consulta ----------
    def lookup(self, ip: str) -> Optional[Tuple[str, str, str]]:
        """Devuelve (proveedor, servicio, región) si la IP cae en un rango conocido."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr.version == 4:
            bucket = self._buckets.get((4, int(addr) >> 24), ())
        else:
            bucket = self._buckets.get((6, int(addr) >> 112), ())
        best = None
        for net, prov, svc, region in list(bucket) + self._wide:
            if addr in net:
                # Nos quedamos con el prefijo MÁS específico: describe mejor el
                # servicio concreto (p.ej. /22 de CloudFront frente al /12 global).
                # A igual prefijo manda el servicio concreto: así el resultado no
                # depende del orden en que se hayan descargado los feeds.
                clave = (net.prefixlen, _preferencia(prov, svc))
                if best is None or clave > (best[0].prefixlen, _preferencia(best[1], best[2])):
                    best = (net, prov, svc, region)
        if best:
            return best[1], best[2], best[3]
        return None


# ============================================================
# Capa 2: ASN por DNS (Team Cymru) — gratuito y sin clave
# ============================================================
_asn_cache: Dict[str, Dict] = {}
_asname_cache: Dict[str, str] = {}


def _cymru_resolver() -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver(configure=True)
    servers = os.getenv("DNS_SERVERS", "1.1.1.1,8.8.8.8,9.9.9.9")
    ns = [s.strip() for s in servers.split(",") if s.strip()]
    if ns:
        resolver.nameservers = ns
    resolver.timeout = 3.0
    resolver.lifetime = 5.0
    return resolver


def _asn_name(asn: str, resolver) -> str:
    """AS12345 -> 'IONOS-AS, DE' (consulta AS<n>.asn.cymru.com)."""
    if asn in _asname_cache:
        return _asname_cache[asn]
    name = ""
    try:
        for rdata in resolver.resolve(f"AS{asn}.asn.cymru.com", "TXT"):
            txt = str(rdata).strip('"')
            parts = [p.strip() for p in txt.split("|")]
            if len(parts) >= 5:
                name = parts[4]
            break
    except Exception:  # noqa: BLE001
        pass
    if name:                       # un fallo no se recuerda: se reintenta en la siguiente IP
        _asname_cache[asn] = name
    return name


def asn_lookup(ip: str) -> Dict:
    """Consulta el ASN de origen de una IP contra Team Cymru (DNS, sin clave).

    Devuelve {asn, as_name, prefix, country, registry}. Si falla, dict vacío.
    """
    if ip in _asn_cache:
        return _asn_cache[ip]
    out: Dict = {}
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return out
    if addr.is_private or addr.is_loopback or addr.is_reserved:
        _asn_cache[ip] = out
        return out
    resolver = _cymru_resolver()
    try:
        if addr.version == 4:
            qname = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
        else:
            nibbles = addr.exploded.replace(":", "")
            qname = ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"
        try:
            answers = resolver.resolve(qname, "TXT")
        except Exception:  # noqa: BLE001  — un timeout suelto: segundo intento
            answers = resolver.resolve(qname, "TXT")
        for rdata in answers:
            txt = str(rdata).strip('"')
            # Formato: "13335 | 104.16.0.0/12 | US | arin | 2010-07-09"
            parts = [p.strip() for p in txt.split("|")]
            if len(parts) >= 4:
                # Una IP puede anunciarse por varios ASN; el primero basta.
                asn = parts[0].split()[0]
                out = {
                    "asn": asn,
                    "prefix": parts[1],
                    "country": parts[2],
                    "registry": parts[3],
                    "as_name": _asn_name(asn, resolver),
                }
            break
    except Exception as e:  # noqa: BLE001
        log.debug(f"    [!] ASN de {ip}: {ocultar_secretos(e)}")
    # El ASN de una IP no cambia de un día para otro. Si la consulta falla se usa
    # el último valor conocido: un timeout convertía el proveedor en «desconocido»
    # y el informe anunciaba un «cambio de proveedor» que no existía.
    previo = _asn_disco().get(ip) or {}
    if out.get("asn"):
        # El nombre del AS es una segunda consulta que también puede fallar.
        if not out.get("as_name") and previo.get("asn") == out["asn"]:
            out["as_name"] = previo.get("as_name", "")
        _asn_disco_guardar(ip, out)
    else:
        out = dict(previo)
    _asn_cache[ip] = out
    return out


_ASN_FICHERO = os.path.join(os.getenv("OSINT_CACHE_DIR", "outputs"), ".asn_cache.json")
_asn_persistente: Optional[Dict[str, Dict]] = None
_asn_lock = threading.Lock()


def _asn_disco() -> Dict[str, Dict]:
    global _asn_persistente
    with _asn_lock:
        if _asn_persistente is None:
            try:
                with open(_ASN_FICHERO, encoding="utf-8") as fh:
                    _asn_persistente = json.load(fh)
            except (OSError, ValueError):
                _asn_persistente = {}
        return _asn_persistente


def _asn_disco_guardar(ip: str, datos: Dict) -> None:
    cache = _asn_disco()
    with _asn_lock:
        if cache.get(ip) == datos:
            return
        cache[ip] = datos
        try:
            os.makedirs(os.path.dirname(_ASN_FICHERO) or ".", exist_ok=True)
            tmp = _ASN_FICHERO + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(cache, fh)
            os.replace(tmp, _ASN_FICHERO)
        except OSError:
            pass


def reverse_dns(ip: str) -> str:
    """PTR de una IP (rDNS). Cadena vacía si no tiene."""
    try:
        import socket

        return socket.gethostbyaddr(ip)[0]
    except Exception:  # noqa: BLE001
        return ""


# ============================================================
# Clasificación combinada
# ============================================================
# El S3 con la región en el nombre (.s3.eu-west-1., .s3-eu-west-1., .s3.dualstack.eu-west-1.), que es lo que da hoy AWS.
_RE_S3_REGIONAL = re.compile(r"\.s3[.-](?!website)(?:dualstack\.)?[a-z0-9-]+\.amazonaws\.com(?:\.cn)?$")


def provider_from_name(name: str) -> Optional[Tuple[str, str]]:
    """Proveedor deducido de un CNAME o nombre de host de terceros."""
    if not name:
        return None
    low = "." + name.lower().rstrip(".")
    if _RE_S3_REGIONAL.search(low):
        return "AWS", "S3"
    for suffix, (prov, svc) in CNAME_SIGNATURES:
        # Un dominio completo solo vale al final: «.web.app» también está dentro de
        # www.web.apps.ejemplo.com. En medio solo cuentan las firmas que son un trozo.
        if low.endswith(suffix) or (suffix in low and (suffix.endswith((".", "-")) or suffix == ".s3-website")):
            return prov, svc
    return None


def provider_from_ptr(ptr: str) -> Optional[str]:
    if not ptr:
        return None
    low = ptr.lower().rstrip(".")
    for suffix, prov in PTR_SIGNATURES:
        if suffix in low:
            return prov
    return None


def provider_from_asn(asn_info: Dict) -> Optional[str]:
    if not asn_info:
        return None
    try:
        asn = int(asn_info.get("asn", 0))
    except (TypeError, ValueError):
        asn = 0
    if asn in ASN_PROVIDERS:
        return ASN_PROVIDERS[asn]
    as_name = asn_info.get("as_name") or ""
    for kw, prov in ASNAME_KEYWORDS:
        if kw in as_name.upper():
            return prov
    if as_name:
        # Sin normalizar, pero mejor que "desconocido": el nombre del AS suele
        # ser el del proveedor real. Team Cymru lo devuelve como
        # "HANDLE_DEL_AS - Razón Social, ES"; la razón social es lo legible,
        # así que se prefiere, y si no la hay se limpia el handle.
        crudo = as_name.split(",")[0].strip()
        if " - " in crudo:
            crudo = crudo.split(" - ", 1)[1].strip()
        else:
            crudo = crudo.replace("_", " ").replace("-", " ").title()
        return crudo or None
    return None


def classify_ip(ip: str, ranges: Optional[CloudRanges] = None,
                ptr: str = "", cname: str = "") -> Dict:
    """Clasifica una IP: proveedor, servicio, región, ASN, país y rDNS.

    Combina las tres capas en orden de fiabilidad y deja constancia de cuál
    resolvió la atribución en el campo `metodo` (útil para auditar el inventario).
    """
    info = {
        "ip": ip, "proveedor": "desconocido", "servicio": "", "region": "",
        "asn": "", "as_name": "", "pais": "", "rdns": ptr, "metodo": "",
        "es_cdn": False, "prefijo": "",
    }
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private:
            info.update(proveedor="IP privada (RFC1918)", metodo="rango reservado")
            return info
        if not addr.is_global:
            info.update(proveedor="IP no pública (rango reservado)", metodo="rango reservado")
            return info
    except ValueError:
        return info

    # Capa 2: ASN siempre (aporta país/AS aunque el proveedor lo fije la capa 1).
    asn_info = asn_lookup(ip)
    if asn_info:
        info["asn"] = asn_info.get("asn", "")
        info["as_name"] = asn_info.get("as_name", "")
        info["pais"] = asn_info.get("country", "")
        info["prefijo"] = asn_info.get("prefix", "")

    # Capa 1: rangos oficiales (la más precisa; da servicio y región).
    hit = ranges.lookup(ip) if ranges else None
    if hit:
        info["proveedor"], info["servicio"], info["region"] = hit
        info["metodo"] = "rangos oficiales"
    else:
        prov = provider_from_asn(asn_info)
        if prov:
            info["proveedor"] = prov
            info["metodo"] = f"ASN AS{info['asn']}"
        else:
            # Capa 3: heurística por rDNS o CNAME.
            if not info["rdns"]:
                info["rdns"] = reverse_dns(ip)
            prov = provider_from_ptr(info["rdns"])
            if prov:
                info["proveedor"] = prov
                info["metodo"] = "rDNS"
            else:
                hit_c = provider_from_name(cname)
                if hit_c:
                    info["proveedor"], info["servicio"] = hit_c
                    info["metodo"] = "CNAME"

    if not info["rdns"]:
        info["rdns"] = reverse_dns(ip)
    info["es_cdn"] = info["proveedor"] in FRONTING_PROVIDERS
    # CloudFront y Azure Front Door son CDN aunque pertenezcan a un proveedor
    # IaaS genérico: ocultan el origen igual que Cloudflare, así que la IP no
    # es "nuestra máquina" ni se puede barrer. El rDNS los delata.
    rdns_low = (info["rdns"] or "").lower()
    if rdns_low.endswith(".cloudfront.net") or "cloudfront" in (info["servicio"] or "").lower():
        info["servicio"] = "CloudFront (CDN)"
        info["es_cdn"] = True
    elif rdns_low.endswith((".azurefd.net", ".azureedge.net", ".t-msedge.net")):
        info["servicio"] = info["servicio"] or "Front Door / Azure CDN"
        info["es_cdn"] = True
    return info


# ============================================================
# Vista externa: Shodan InternetDB (gratis, sin clave)
# ============================================================
INTERNETDB = "https://internetdb.shodan.io"


def internetdb_activo() -> bool:
    """El contraste con InternetDB va encendido salvo INVENTARIO_INTERNETDB=0."""
    return os.getenv("INVENTARIO_INTERNETDB", "1").strip().lower() not in ("0", "no", "false")


def consultar_internetdb(ips: List[str], cache: str, plazo: float = 120.0) -> Dict[str, Dict]:
    """Qué puertos ve Shodan en cada IP. Cuesta cero créditos y no toca la máquina.

    No sustituye al barrido: lo contrasta. Si Shodan ve un puerto que nosotros no,
    o está fuera del perfil, o nos lo están filtrando a nosotros en concreto.

    Cada entrada lleva `consultado`: False significa que HOY no se pudo preguntar
    (límite, caída), no que la IP no tenga nada. En ese caso se devuelven los
    puertos de la última respuesta buena, con su `fecha`, si la hay. Los `vulns`
    son CVE deducidos por la versión del banner: pistas, no fallos confirmados.
    """
    ips = [ip for ip in dict.fromkeys(ips) if ip]
    previo: Dict[str, Dict] = {}
    try:
        with open(cache, encoding="utf-8") as fh:
            leido = json.load(fh)
        previo = leido if isinstance(leido, dict) else {}
    except (OSError, ValueError):
        previo = {}
    hoy = time.strftime("%Y-%m-%d")

    def _buena(e) -> bool:
        return isinstance(e, dict) and e.get("error", "") in ("", "sin datos") and bool(e.get("fecha"))

    resultado: Dict[str, Dict] = {}
    pendientes = []
    for ip in ips:
        e = previo.get(ip)
        # Un error guardado hoy no vale como respuesta: se vuelve a preguntar.
        if _buena(e) and e["fecha"] == hoy:
            resultado[ip] = dict(e, consultado=True)
        else:
            pendientes.append(ip)

    parar = threading.Event()
    sesion = make_session(retries=0)

    def _una(ip: str) -> Dict:
        for intento in (0, 1):
            if parar.is_set():
                return {"error": "HTTP 429 (límite de peticiones)"}
            try:
                r = sesion.get(f"{INTERNETDB}/{ip}", timeout=12)
            except Exception as exc:  # noqa: BLE001
                error = type(exc).__name__
                continue
            if r.status_code == 200:
                try:
                    d = r.json()
                except ValueError:
                    return {"error": "respuesta ilegible"}
                return {"error": "", "puertos": sorted(d.get("ports") or []),
                        "vulns": sorted(d.get("vulns") or []), "cpes": d.get("cpes") or [],
                        "etiquetas": d.get("tags") or [], "nombres": d.get("hostnames") or []}
            if r.status_code == 404:
                return {"error": "sin datos"}
            error = f"HTTP {r.status_code}"
            if r.status_code == 429:
                if intento:
                    parar.set()
                    return {"error": "HTTP 429 (límite de peticiones)"}
                try:
                    espera = float(r.headers.get("Retry-After") or 3)
                except (TypeError, ValueError):
                    espera = 3.0
                time.sleep(min(max(espera, 0.0), 10.0))
            elif r.status_code < 500:
                break
        return {"error": error}

    nuevas = False
    respuestas = dict(run_parallel(_una, pendientes, max_workers=3, label="internetdb", timeout=plazo))
    for ip in pendientes:
        d = respuestas.get(ip)
        if not isinstance(d, dict):
            d = {"error": "tiempo agotado" if d is None else type(d).__name__}
        entrada = {"fecha": hoy, "puertos": [], "vulns": [], "cpes": [], "error": "", **d}
        if _buena(entrada):
            previo[ip] = entrada
            nuevas = True
            resultado[ip] = dict(entrada, consultado=True)
        elif _buena(previo.get(ip)):
            resultado[ip] = dict(previo[ip], error=entrada["error"], consultado=False)
        else:
            resultado[ip] = dict(entrada, consultado=False)
    if nuevas:
        try:
            escribir_atomico(cache, json.dumps(previo, ensure_ascii=False, indent=1))
        except OSError as exc:
            log.debug(f"    [!] InternetDB: no se pudo guardar la caché ({exc})")
    return resultado
