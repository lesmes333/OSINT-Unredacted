#!/usr/bin/env python3
"""
Nombres de host declarados en el código de la organización de GitHub.

El código propio (Terraform de los balanceadores y del DNS, nginx, ajustes de
las apps…) nombra hosts que ninguna fuente externa ve: los que cubre un
certificado comodín no salen en CT, y los entornos de pruebas no
salen en el DNS pasivo. Aquí se buscan en los repos PRIVADOS de la organización
todos los ficheros que mencionan el dominio y se extraen los nombres.

Es opt-in: necesita GITHUB_TOKEN (PAT de solo lectura con acceso a la
organización) y GITHUB_ORG. Sin ellos no hace nada.

Los nombres NO entran tal cual en el inventario: el código arrastra ejemplos,
plantillas y restos (`mi-entorno.dominio`, `subdomain.dominio`). Se entregan al
descubrimiento, que solo se queda con los que resuelven (fuente `github_org`).

Caché en `<DNS_ZONE_DIR>/.github_org_cache.json` (datos internos, fuera del
repo): el resultado vale GITHUB_ORG_TTL_H horas (24 por defecto) y el contenido
de cada fichero se recuerda por su SHA, así que refrescar solo descarga lo que
cambió. Si GitHub falla, se usa la última copia y se avisa.

La búsqueda de código admite 10 consultas por minuto, así que refrescar tarda
minutos. Para no parar el escaneo, `en_segundo_plano(dominios)` la lanza en un
hilo y devuelve un objeto cuyo `resultado(espera)` recoge lo mismo que `hosts()`.

`consulta(dominio)` dice si la lista de un dominio está completa. Importa: que un
nombre «no aparezca en ningún repositorio» solo vale si se leyeron todos.
"""

import json
import logging
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Tuple

import requests

from . import estado
from .utils import escribir_atomico, ocultar_secretos

log = logging.getLogger("osint")

API = "https://api.github.com"
CACHE_NAME = ".github_org_cache.json"
MAX_RESULTADOS = 1000      # tope de la búsqueda de código de GitHub por consulta
MAX_FICHERO = 2_000_000    # bytes; los ficheros mayores no son configuración
VERSION_CACHE = 3          # sube cuando lo guardado por versiones anteriores no vale
# Dos refrescos a la vez gastarían el doble de cuota: en un proceso, de uno en uno.
_CANDADO = threading.RLock()


# «*.app.acme.com», «${env}.api.acme.com», «<cliente>.acme.com», «Host(`{x:.+}.tienda.acme.com`)»
_RE_COMODIN = re.compile(r"[*})\]>]\.")


def sin_comodines(texto: str) -> str:
    """El texto con el comodín o la variable que hay delante de un nombre cambiados por
    espacios (misma longitud, así las posiciones valen). Sin esto se perdía el nombre
    entero, y es donde se declaran los entornos que un certificado comodín oculta."""
    return _RE_COMODIN.sub("  ", texto)


def _rx_hosts(domain: str) -> "re.Pattern":
    return re.compile(
        r"(?<![a-z0-9_.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+" + re.escape(domain) + r")(?![a-z0-9-])",
        re.I,
    )


class GithubOrg:
    """Extrae de los repos de una organización los nombres de host de unos dominios."""

    def __init__(self, token: str = None, org: str = None, cache_dir: str = None,
                 ttl_hours: float = None, timeout: int = 30, max_segundos: float = None):
        self.token = (token if token is not None else os.getenv("GITHUB_TOKEN", "")).strip()
        self.org = (org if org is not None else os.getenv("GITHUB_ORG", "")).strip()
        cache_dir = cache_dir or os.getenv("DNS_ZONE_DIR", "dns_zones")
        self.cache_path = os.path.join(cache_dir, CACHE_NAME)
        if ttl_hours is None:
            try:
                ttl_hours = float(os.getenv("GITHUB_ORG_TTL_H", "24") or 24)
            except ValueError:
                ttl_hours = 24
        self.ttl = ttl_hours * 3600
        self.timeout = timeout
        # Tiempo máximo de un refresco entero (esperas por el límite incluidas).
        if max_segundos is None:
            try:
                max_segundos = float(os.getenv("GITHUB_ORG_MAX_S", "900") or 900)
            except ValueError:
                max_segundos = 900
        self.max_segundos = max_segundos
        self._limite = float("inf")
        self.desde_cache = False
        self.aviso = ""
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "osint-unredacted",
        })
        self._cache = self._load_cache()

    @property
    def enabled(self) -> bool:
        return bool(self.token and self.org)

    # ------------------------------------------------------------
    # Caché
    # ------------------------------------------------------------
    def _load_cache(self) -> Dict:
        try:
            with open(self.cache_path, encoding="utf-8") as f:
                data = json.load(f)
            if data.get("org") == self.org:
                data.setdefault("dominios", {})
                data.setdefault("blobs", {})
                if data.get("version", 1) < 3:
                    # Se vuelven a leer una vez todos los ficheros: hasta la versión 1, uno que no
                    # se pudo descargar se recordaba como «sin nombres» para siempre; hasta la 2
                    # se perdían los nombres con un comodín o una variable delante.
                    data["blobs"] = {}
                data["version"] = VERSION_CACHE
                return data
        except (OSError, ValueError):
            pass
        return {"org": self.org, "version": VERSION_CACHE, "dominios": {}, "blobs": {}}

    def _save_cache(self) -> None:
        try:
            escribir_atomico(self.cache_path, json.dumps(self._cache))
        except OSError as e:
            log.warning("    [!] GitHub: no se pudo guardar la caché: %s", e)

    # ------------------------------------------------------------
    # API
    # ------------------------------------------------------------
    def _get(self, url: str, params: Dict = None, raw: bool = False) -> requests.Response:
        """GET con espera cuando se agota el límite (la búsqueda de código da 10/min)."""
        headers = {"Accept": "application/vnd.github.raw+json"} if raw else None
        for intento in range(4):
            if time.time() > self._limite:
                raise RuntimeError(f"se agotó el tiempo previsto ({self.max_segundos:.0f} s)")
            r = self.session.get(url, params=params, headers=headers, timeout=self.timeout)
            limitado = r.status_code == 429 or (
                r.status_code == 403 and (r.headers.get("x-ratelimit-remaining") == "0"
                                          or "rate limit" in r.text.lower()))
            if not limitado:
                return r
            espera = r.headers.get("retry-after")
            if espera is None:
                reinicio = int(r.headers.get("x-ratelimit-reset", "0") or 0)
                # Sin ninguna pista, GitHub pide esperar al menos un minuto.
                espera = reinicio - time.time() if reinicio else 60
            espera = max(float(espera or 0), 1) + 1
            # El límite por minuto se espera; el de la hora entera, no: se avisa.
            if intento == 3 or espera > 120 or time.time() + espera > self._limite:
                break
            log.debug("github_org: límite de la API, esperando %.0f s", espera)
            time.sleep(espera)
        raise RuntimeError(f"HTTP {r.status_code}: límite de la API de GitHub agotado")

    def _buscar(self, consulta: str) -> Tuple[Dict[Tuple[str, str], str], int, bool]:
        """Ficheros que casan con la consulta: {(repo, ruta): sha}, el total que
        declara GitHub y si la búsqueda terminó (False = GitHub la cortó)."""
        ficheros: Dict[Tuple[str, str], str] = {}
        total, entera, recibidos = 0, True, 0
        for pagina in range(1, MAX_RESULTADOS // 100 + 1):
            r = self._get(f"{API}/search/code",
                          params={"q": consulta, "per_page": 100, "page": pagina})
            if r.status_code != 200:
                raise RuntimeError(f"HTTP {r.status_code} en la búsqueda de código"
                                   + (" (token sin acceso a la organización)" if r.status_code in (401, 404, 422) else ""))
            data = r.json()
            total = max(total, int(data.get("total_count") or 0))
            entera = entera and not data.get("incomplete_results")
            items = data.get("items") or []
            recibidos += len(items)
            for it in items:
                ficheros[(it["repository"]["name"], it["path"])] = it["sha"]
            # Una página corta no es siempre la última: se sigue hasta el total.
            if not items or recibidos >= total:
                break
        return ficheros, total, entera

    def _ficheros_de(self, domain: str) -> Tuple[Dict[Tuple[str, str], str], str]:
        """Todos los ficheros de la organización que mencionan el dominio, y el
        motivo por el que la lista puede no estar completa (vacío si lo está).

        La búsqueda devuelve como mucho 1000 resultados. Si hay más, se repite
        repo a repo para los que más aportan y se excluyen de la consulta
        general, hasta que el resto quepa.
        """
        base = f'"{domain}" org:{self.org}'
        ficheros, total, entera = self._buscar(base)
        desbordan: List[str] = []
        excluidos: List[str] = []
        while total > MAX_RESULTADOS and len(excluidos) < 8:
            por_repo: Dict[str, int] = {}
            for repo, _ in ficheros:
                if repo not in excluidos:
                    por_repo[repo] = por_repo.get(repo, 0) + 1
            if not por_repo:
                break
            for repo in sorted(por_repo, key=por_repo.get, reverse=True)[:2]:
                mas, n, ok = self._buscar(f'"{domain}" repo:{self.org}/{repo}')
                ficheros.update(mas)
                excluidos.append(repo)
                if n > MAX_RESULTADOS or not ok:
                    desbordan.append(repo)
            resto, total, entera = self._buscar(base + "".join(f" -repo:{self.org}/{r}" for r in excluidos))
            ficheros.update(resto)
        motivos = []
        if total > MAX_RESULTADOS:
            motivos.append(f"GitHub solo entrega {MAX_RESULTADOS} de {total} resultados")
        if desbordan:
            motivos.append(f"repositorios con más resultados de los que entrega GitHub: {', '.join(desbordan)}")
        if not entera:
            motivos.append("GitHub cortó la búsqueda antes de terminar")
        return ficheros, "; ".join(motivos)

    def _texto(self, repo: str, sha: str) -> Optional[str]:
        """Contenido del fichero. None = no se pudo leer (que NO es «sin nombres»)."""
        r = self._get(f"{API}/repos/{self.org}/{repo}/git/blobs/{sha}", raw=True)
        if r.status_code != 200:
            return None
        # Demasiado grande para ser configuración: leído, sin nombres.
        return "" if len(r.content) > MAX_FICHERO else r.text

    # ------------------------------------------------------------
    # Punto de entrada
    # ------------------------------------------------------------
    def hosts(self, domains: List[str], force: bool = False) -> Dict[str, Dict[str, List[str]]]:
        """{dominio: {fqdn: [repo:ruta, …]}} para cada dominio pedido.

        Un dominio que no se ha podido leer nunca NO aparece en el resultado: así
        «no está en el código» no se confunde con «no se ha mirado el código».
        Lanza RuntimeError si GitHub falla y no hay copia en caché de ninguno.
        """
        if not self.enabled:
            return {}
        domains = [d.lower() for d in domains]
        with _CANDADO:
            # Otro hilo puede haberla refrescado desde que se creó este objeto.
            self._cache = self._load_cache()
            ahora = time.time()
            pendientes = [d for d in domains
                          if force or ahora - self._cache["dominios"].get(d, {}).get("ts", 0) > self.ttl]
            self.desde_cache = not pendientes
            self.aviso = ""
            if pendientes:
                fallos = self._refrescar(pendientes)
                sin_copia = [d for d in fallos if d not in self._cache["dominios"]]
                if fallos:
                    motivo = next(iter(fallos.values()))
                    if len(sin_copia) == len(pendientes):
                        raise RuntimeError(motivo)
                    self.aviso = (f"GitHub no respondió para {', '.join(sorted(fallos))} ({motivo}); "
                                  "se usa la copia anterior"
                                  + (f", y no la hay de {', '.join(sin_copia)}" if sin_copia else ""))
            parciales = [d for d in domains if self._cache["dominios"].get(d, {}).get("parcial")]
            if parciales and not self.aviso:
                self.aviso = "lectura incompleta: " + "; ".join(
                    f"{d}: {self._cache['dominios'][d]['parcial']}" for d in parciales)
            return {d: self._cache["dominios"][d].get("hosts", {}) for d in domains if d in self._cache["dominios"]}

    def _refrescar(self, domains: List[str]) -> Dict[str, str]:
        """Refresca cada dominio por separado y guarda tras cada uno. {dominio: error}."""
        self._limite = time.time() + self.max_segundos
        fallos: Dict[str, str] = {}
        try:
            for d in domains:
                try:
                    self._refrescar_uno(d, domains)
                except (requests.RequestException, RuntimeError, ValueError, KeyError, TypeError) as e:
                    fallos[d] = ocultar_secretos(e)[:200]
                    previo = self._cache["dominios"].get(d)
                    if previo is not None:
                        previo["error"] = fallos[d]
        finally:
            self._limite = float("inf")
        self._olvidar_blobs()
        self._save_cache()
        return fallos

    def _refrescar_uno(self, domain: str, todos: List[str]) -> None:
        ficheros, incompleto = self._ficheros_de(domain)
        blobs = self._cache["blobs"]
        # Un mismo fichero puede mencionar varios dominios: se descarga una vez y se
        # buscan todos.
        patrones = {d: _rx_hosts(d) for d in {domain, *todos}}
        faltan = {sha: repo for (repo, _), sha in ficheros.items() if domain not in blobs.get(sha, {})}

        def _bajar(par):
            sha, repo = par
            try:
                return sha, self._texto(repo, sha)
            except (requests.RequestException, RuntimeError):
                return sha, None

        sin_leer = set()
        with ThreadPoolExecutor(max_workers=8) as ex:
            for sha, texto in ex.map(_bajar, faltan.items()):
                if texto is None:
                    sin_leer.add(sha)          # no se recuerda: se reintenta la próxima vez
                    continue
                texto = sin_comodines(texto)
                for d, rx in patrones.items():
                    blobs.setdefault(sha, {})[d] = sorted({m.lower() for m in rx.findall(texto)})

        hosts: Dict[str, List[str]] = {}
        for (repo, ruta), sha in sorted(ficheros.items()):
            for nombre in blobs.get(sha, {}).get(domain, []):
                hosts.setdefault(nombre, []).append(f"{repo}:{ruta}")
        motivos = [incompleto] if incompleto else []
        if sin_leer:
            motivos.append(f"{len(sin_leer)} fichero(s) sin descargar")
        if motivos:
            # Con la lista a medias, lo que ya se conocía no se da por desaparecido.
            for nombre, sitios in (self._cache["dominios"].get(domain, {}).get("hosts") or {}).items():
                hosts.setdefault(nombre, sitios)
        self._cache["dominios"][domain] = {
            # Con ficheros sin descargar no vale 24 h: el siguiente escaneo lo reintenta.
            "ts": 0 if sin_leer else time.time(), "leido": time.time(), "ficheros": len(ficheros),
            "hosts": hosts, "blobs": sorted(set(ficheros.values())), "parcial": "; ".join(motivos)}
        self._save_cache()

    def _olvidar_blobs(self) -> None:
        """Quita los ficheros que ya no usa ningún dominio (los que cambiaron)."""
        entradas = list(self._cache["dominios"].values())
        if not all("blobs" in e for e in entradas):
            return                              # alguna entrada es de la versión anterior
        usados = {sha for e in entradas for sha in e["blobs"]}
        self._cache["blobs"] = {sha: v for sha, v in self._cache["blobs"].items() if sha in usados}

    def consulta(self, domain: str) -> Dict:
        """Bloque «consulta» de un dominio: si su lista de nombres está completa."""
        if not self.enabled:
            return estado.consulta(estado.NO_CONFIGURADO, "faltan GITHUB_TOKEN o GITHUB_ORG")
        d = self._cache["dominios"].get(domain.lower())
        if not d:
            return estado.consulta(estado.NO_COMPROBADO, "nunca se ha podido leer el código de la organización")
        if d.get("error"):
            fecha = time.strftime("%Y-%m-%d", time.localtime(d.get("leido") or d.get("ts") or 0))
            return estado.consulta(estado.PARCIAL, f"copia del {fecha}: {d['error']}")
        if d.get("parcial"):
            return estado.consulta(estado.PARCIAL, d["parcial"])
        return estado.consulta(estado.OK)

    def resumen(self, domain: str) -> Dict:
        d = self._cache["dominios"].get(domain.lower(), {})
        return {"org": self.org, "ficheros": d.get("ficheros", 0),
                "nombres": len(d.get("hosts", {})), "ts": d.get("leido") or d.get("ts", 0),
                "consulta": self.consulta(domain)}

    def copia(self, domains: List[str]) -> Dict[str, Dict[str, List[str]]]:
        """Lo que haya en caché, sin consultar nada."""
        dominios = self._load_cache()["dominios"]
        return {d.lower(): dominios[d.lower()].get("hosts", {}) for d in domains if d.lower() in dominios}


class RefrescoEnSegundoPlano:
    """Una búsqueda de `GithubOrg` en marcha. Ver `en_segundo_plano`."""

    def __init__(self, domains: List[str], gh: GithubOrg = None):
        self.gh = gh or GithubOrg()
        self.domains = [d.lower() for d in domains]
        self.aviso = ""
        self.error = ""
        self._hosts: Optional[Dict] = None
        self._hilo = threading.Thread(target=self._leer, name="github_org", daemon=True)
        if self.gh.enabled:
            self._hilo.start()

    def _leer(self) -> None:
        try:
            self._hosts = self.gh.hosts(self.domains)
        except Exception as e:  # noqa: BLE001
            self.error = ocultar_secretos(e)[:200]

    @property
    def terminado(self) -> bool:
        return not self._hilo.is_alive()

    def resultado(self, espera: float = None) -> Dict[str, Dict[str, List[str]]]:
        """Lo mismo que `GithubOrg.hosts()`. Nunca lanza: `error` y `aviso` lo cuentan.

        `espera` = segundos que se está dispuesto a esperar (None = hasta el final).
        Si no llega a tiempo se devuelve la copia anterior y `aviso` lo dice; la
        búsqueda sigue y el siguiente dominio ya la encuentra hecha.
        """
        if not self.gh.enabled:
            return {}
        self._hilo.join(espera)
        if self._hilo.is_alive():
            self.aviso = "la búsqueda en GitHub no ha terminado; se usa la copia anterior"
            return self.gh.copia(self.domains)
        self.aviso = self.gh.aviso
        return self._hosts if self._hosts is not None else {}

    def consulta(self, domain: str) -> Dict:
        if not self.gh.enabled:
            return self.gh.consulta(domain)
        if self._hilo.is_alive():
            return estado.consulta(estado.PARCIAL, "la búsqueda en GitHub no ha terminado")
        if self.error:
            return estado.consulta(estado.NO_COMPROBADO, self.error)
        return self.gh.consulta(domain)


def en_segundo_plano(domains: List[str], gh: GithubOrg = None) -> RefrescoEnSegundoPlano:
    """Lanza la búsqueda de `hosts(domains)` en un hilo y vuelve en el acto."""
    return RefrescoEnSegundoPlano(domains, gh)
