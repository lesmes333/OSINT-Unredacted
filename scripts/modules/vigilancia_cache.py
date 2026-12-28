"""Lo que la lista de vigilancia recuerda entre pasadas, para no repetir consultas ni perder lo que una fuente deja de enseñar."""
import json
import os
import threading
import time
from typing import Dict, Tuple

from .utils import escribir_atomico
from .utils import get_logger

log = get_logger()


# ============================================================
# Caché diaria (fuentes con cuota)
# ============================================================
# Cuánto se recuerda cada cosa. No es para darla por buena otro día (eso lo decide
# `vigente`): sirve para repartir entre escaneos lo que no cabe en uno solo y para
# conservar, con su fecha, lo último que se supo de un término sin volver a consultar.
_DIAS = 86400
_RETENCION = {"intelx": 365 * _DIAS, "intelx_visto": 365 * _DIAS, "ip": 90 * _DIAS, "intelx_gasto": 2 * _DIAS}
_RETENCION_FECHA = 90 * _DIAS       # solo «cuándo se consultó», sin el contenido
_CON_FECHA = ("foros", "foros_recortado", "leaksite", "telegram_termino", "hudson_termino")
_CERROJO_CACHE = threading.Lock()


class Cache:
    """Caché en disco por (fuente, clave) con caducidad. Evita repetir en el día
    las consultas a servicios con cuota (segundo pase, --pivot, reintento de una
    fuente). Nunca cruza de un día a otro: ver `vigente`."""

    def __init__(self, directorio: str = None, ttl_h: float = 20):
        self.ruta = os.path.join(directorio, ".vigilancia_cache.json") if directorio else ""
        self.ttl = ttl_h * 3600
        self.datos: Dict[str, Dict] = self._de_disco()

    def _de_disco(self) -> Dict[str, Dict]:
        if not self.ruta or not os.path.isfile(self.ruta):
            return {}
        try:
            with open(self.ruta, encoding="utf-8") as fh:
                d = json.load(fh)
        except (OSError, ValueError) as e:
            log.warning("   [!] Caché de vigilancia ilegible (%s): se empieza de cero", e)
            return {}
        return {k: v for k, v in d.items() if isinstance(v, dict)} if isinstance(d, dict) else {}

    def vigente(self, e: Dict, ttl: float = None) -> bool:
        """La caché sirve para no repetir una consulta EL MISMO DÍA (segundo pase,
        reintento de una fuente). Un escaneo de otro día vuelve a mirarlo todo:
        lo de ayer nunca se da por comprobado hoy."""
        if not e or os.getenv("VIGILANCIA_SIN_CACHE", "") in ("1", "true", "si", "sí"):
            return False
        t = e.get("t", 0)
        return (time.time() - t < (self.ttl if ttl is None else ttl)
                and time.strftime("%Y%m%d", time.localtime(t)) == time.strftime("%Y%m%d"))

    def leer(self, fuente: str, clave: str):
        e = self.datos.get(f"{fuente}|{clave.lower()}")
        return e.get("v") if self.vigente(e) else None

    def ultimo(self, fuente: str, clave: str) -> Tuple[float, object]:
        """(cuándo, qué) de la última vez que se consultó, sea del día que sea.
        (0, None) si nunca. NO vale como resultado de hoy."""
        e = self.datos.get(f"{fuente}|{clave.lower()}") or {}
        return float(e.get("t") or 0), e.get("v")

    def guardar(self, fuente: str, clave: str, valor) -> None:
        with _CERROJO_CACHE:
            self.datos[f"{fuente}|{clave.lower()}"] = {"t": time.time(), "v": valor}

    def _depurar(self) -> Dict[str, Dict]:
        ahora, vivos = time.time(), {}
        for k, e in self.datos.items():
            fuente, edad = k.split("|", 1)[0], ahora - float(e.get("t") or 0)
            if edad < _RETENCION.get(fuente, self.ttl):
                vivos[k] = e
            elif fuente in _CON_FECHA and edad < _RETENCION_FECHA:
                vivos[k] = {"t": e["t"], "v": None}
        return vivos

    def volcar(self) -> None:
        """Escribe la caché fundida con la que haya en disco: otra pasada (la diaria,
        la comprobación de correos) puede haber guardado lo suyo mientras tanto."""
        if not self.ruta:
            return
        with _CERROJO_CACHE:
            for k, e in self._de_disco().items():
                if float(e.get("t") or 0) > float((self.datos.get(k) or {}).get("t") or 0):
                    self.datos[k] = e
            try:
                escribir_atomico(self.ruta, json.dumps(self._depurar()))
            except (OSError, TypeError, ValueError) as e:
                log.warning("   [!] No se pudo guardar la caché de vigilancia: %s", e)
