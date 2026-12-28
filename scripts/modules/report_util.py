"""Piezas sueltas del informe técnico: textos, cifras y colores de cada estado."""
from typing import Any, Dict, List, Optional, Tuple

from . import estado
from .informe_bloques import Cod, Eti, Gris, Lin, texto_plano
from .utils import ocultar_secretos


_NIVEL = {"CRITICAL": ("CRÍTICO", "crit"), "HIGH": ("ALTO", "high"), "MEDIUM": ("MEDIO", "med"),
          "LOW": ("BAJO", "low")}
_PLAZO = {"HOY": "crit", "ESTA SEMANA": "high", "ESTE MES": "med"}
_GRAVEDAD = {"critica": ("CRÍTICO", "crit"), "alta": ("ALTO", "high"), "media": ("MEDIO", "med"),
             "info": ("INFO", "unk"), "mejora": ("MEJORA", "low")}
_RIESGO = {"CRÍTICO": "crit", "ALTO": "high", "MEDIO": "med", "BAJO": "low", "SIN EVALUAR": "med"}
_ORDEN_GRAVEDAD = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
# Estados del diagnóstico de cada API (diagnostics.py).
_API = {"ok": ("OK", "low"), "no_api_key": ("sin clave", "unk"), "invalid_key": ("inválida o caducada", "crit"),
        "quota_exceeded": ("cuota agotada", "high"), "error": ("error", "high"),
        "parcial": ("respuesta incompleta", "med"),
        "plan": ("el plan no lo permite", "unk"), "timeout": ("sin respuesta a tiempo", "high"),
        "skipped": ("no se pidió", "unk")}
_ESTADO_WEB = {
    "ok": ("ok", "low"), "redirige": ("redirige", "low"), "migrado": ("migrado", "med"),
    "redirige_fuera": ("redirige fuera", "med"), "sin_backend": ("sin servicio en el balanceador", "crit"),
    "sitio_por_defecto": ("sitio por defecto", "high"), "caido": ("caído", "high"),
    "backend_apagado": ("servicio apagado", "med"), "solo_http": ("solo HTTP", "med"),
    "restringido": ("restringido", "unk"), "sin_contenido": ("404 en la raíz", "med"),
    "sin_web": ("sin web", "unk"), "no_resuelve": ("no resuelve", "unk")}
_FUENTES = {"virustotal": "VirusTotal", "shodan": "Shodan / InternetDB (IP del dominio)",
            "shodan_domain": "Shodan (dominio)",
            "abuseipdb": "AbuseIPDB (IP del dominio)", "alienvault": "AlienVault OTX", "hunter": "Hunter.io",
            "urlscan": "urlscan.io",
            "github": "GitHub", "gitlab": "GitLab", "censys": "Censys", "ipinfo": "IPinfo"}
_RIESGO_PD = {"critical": "crítico", "high": "alto", "medium": "medio", "low": "bajo"}
_ANTIGUO = "informe antiguo: no guardaba qué fuentes contestaron"


# ============================================================
# Lectura tolerante: los JSON antiguos y las APIs no siempre traen lo esperado
# ============================================================
def _d(x: Any) -> Dict:
    return x if isinstance(x, dict) else {}


def _l(x: Any) -> List:
    return list(x) if isinstance(x, (list, tuple, set)) else [x] if isinstance(x, str) and x else []


def _dd(x: Any) -> List[Dict]:
    return [i for i in _l(x) if isinstance(i, dict)]


def _n(x: Any) -> int:
    try:
        return int(x or 0)
    except (TypeError, ValueError):
        return 0


def _corto(x: Any, n: int) -> str:
    t = " ".join(texto_plano(x).split())
    return t if len(t) <= n else t[:n].rstrip() + "..."


def _lista(xs: Any, n: int = 6) -> str:
    xs = [texto_plano(x) for x in _l(xs)]
    return ", ".join(xs[:n]) + (f" y {len(xs) - n} más" if len(xs) > n else "")


_ENTORNO = {"produccion": "producción", "preproduccion": "preproducción"}


def _entorno(x: Any) -> str:
    return _ENTORNO.get(str(x or ""), str(x or "")) or "sin determinar"


def _titulo_web(x: Dict) -> str:
    est, tit = texto_plano(x.get("status")), _corto(x.get("titulo"), 60)
    return ": ".join(t for t in (est, tit[len(est):].strip() if est and tit.startswith(est) else tit) if t)


def _cods(xs: Any, n: int = 40) -> Any:
    xs = _l(xs)
    if not xs:
        return Gris("-")
    return Lin(*[Cod(x) for x in xs[:n]], *([Gris(f"y {len(xs) - n} más")] if len(xs) > n else []))


# ============================================================
# Cifras que no mienten
# ============================================================
def consulta_de(res: Any) -> Dict:
    """`estado.leer`, sabiendo además que «no_api_key» es que falta configurarla."""
    res = _d(res)
    if "consulta" not in res and res.get("status") == "no_api_key":
        return estado.consulta(estado.NO_CONFIGURADO, str(res.get("message") or "falta la clave"))
    return estado.leer(res)


def en_texto(c: Dict) -> str:
    return ocultar_secretos(estado.texto({"consulta": c}))


def cifra(n: Any, c: Dict) -> str:
    """Un número corto (tarjetas, tablas). El cero, solo si se comprobó."""
    n = _n(n)
    if c["estado"] == estado.OK:
        return str(n)
    return f"{n} o más" if n else estado.TEXTO[c["estado"]]


def frase(n: Any, c: Dict, que: str, cero: str) -> str:
    """«3 correos», «ningún correo» o «sin comprobar (HTTP 429)», según lo que se sepa."""
    n = _n(n)
    if n:
        return f"{n} {que}" + ("" if c["estado"] == estado.OK else f" ({en_texto(c)})")
    return cero if c["estado"] == estado.OK else en_texto(c)


def _nivel(v: Any) -> Eti:
    txt, clase = _NIVEL.get(str(v or "").upper(), (str(v or "sin dato"), "unk"))
    return Eti(txt, clase)


def orden_cve(cve: Dict) -> Tuple:
    """Lo que se atiende antes: explotación activa, probabilidad (EPSS) y gravedad."""
    return (not cve.get("explotada_activamente"), -(cve.get("epss") or 0),
            _ORDEN_GRAVEDAD.get(str(cve.get("severity") or "").upper(), 4))


def puertos_barridos(inv: Dict, threat: Optional[Dict] = None) -> bool:
    """¿Este escaneo miró puertos? Si no, «0 expuestos» no significa nada."""
    if _d(threat).get("sin_portscan"):
        return False
    propia = _d(_d(inv.get("cobertura")).get("puertos"))
    if propia.get("estado") in (estado.OMITIDO, estado.NO_COMPROBADO):
        return False
    return bool(_n(inv.get("puertos_barridos")) or _l(inv.get("puertos_lista")))
