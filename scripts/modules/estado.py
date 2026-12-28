"""Formato único para decir si una fuente se consultó de verdad.

El fallo más caro de una herramienta de vigilancia es leer «0 resultados» cuando
en realidad no se preguntó: la API respondió 429, el servicio .onion estaba caído
o se agotó la cuota. Aquí se separan las dos cosas con cinco estados:

    ok             se consultó todo lo previsto (haya o no resultados)
    parcial        se consultó una parte; lo hallado vale, el resto no se sabe
    no_comprobado  no se pudo consultar (error, límite, caída, tiempo agotado)
    no_configurado falta la clave o la configuración
    omitido        no se pidió (p. ej. --no-portscan)

Cada fuente añade a su resultado la clave «consulta» con lo que devuelve
`consulta(...)`. No sustituye a su «status» de siempre: lo complementa, para no
romper los informes antiguos.
"""
from __future__ import annotations

from typing import Dict, Iterable, Optional

OK = "ok"
PARCIAL = "parcial"
NO_COMPROBADO = "no_comprobado"
NO_CONFIGURADO = "no_configurado"
OMITIDO = "omitido"
ESTADOS = (OK, PARCIAL, NO_COMPROBADO, NO_CONFIGURADO, OMITIDO)

TEXTO = {
    OK: "comprobado",
    PARCIAL: "comprobado en parte",
    NO_COMPROBADO: "sin comprobar",
    NO_CONFIGURADO: "sin configurar",
    OMITIDO: "no se pidió",
}


def consulta(estado: str, motivo: str = "", hechas: Optional[int] = None,
             previstas: Optional[int] = None) -> Dict:
    """Construye el bloque «consulta» de una fuente."""
    if estado not in ESTADOS:
        raise ValueError(f"estado de consulta desconocido: {estado}")
    out: Dict = {"estado": estado, "motivo": motivo}
    if hechas is not None:
        out["hechas"] = int(hechas)
    if previstas is not None:
        out["previstas"] = int(previstas)
    return out


def por_cobertura(hechas: int, previstas: int, motivo: str = "") -> Dict:
    """Deduce el estado de cuántas consultas salieron bien sobre las previstas."""
    if previstas <= 0:
        return consulta(OMITIDO, motivo or "nada que consultar", hechas, previstas)
    if hechas <= 0:
        return consulta(NO_COMPROBADO, motivo or "ninguna consulta respondió", 0, previstas)
    if hechas < previstas:
        return consulta(PARCIAL, motivo, hechas, previstas)
    return consulta(OK, "", hechas, previstas)


def leer(resultado: Optional[Dict]) -> Dict:
    """Bloque «consulta» de un resultado, también si es de un informe antiguo.

    Sin bloque se deduce del «status». Un resultado ausente o ilegible NUNCA se
    da por comprobado.
    """
    if not isinstance(resultado, dict) or not resultado:
        return consulta(NO_COMPROBADO, "sin datos de esta fuente")
    c = resultado.get("consulta")
    if isinstance(c, dict) and c.get("estado") in ESTADOS:
        return c
    st = str(resultado.get("status") or "").lower()
    motivo = str(resultado.get("message") or resultado.get("error") or "")
    if st in ("success", "ok", "not_found", "no_results", "clean"):
        return consulta(OK)
    if st in ("partial", "parcial"):
        return consulta(PARCIAL, motivo)
    if st in ("no_api_key", "no_key", "not_configured", "sin_clave", "disabled"):
        return consulta(NO_CONFIGURADO, motivo)
    if st in ("skipped", "omitido"):
        return consulta(OMITIDO, motivo)
    return consulta(NO_COMPROBADO, motivo or (f"estado «{st}»" if st else "la fuente no indica su estado"))


def comprobado(resultado: Optional[Dict]) -> bool:
    """True solo si un «0» de este resultado significa de verdad cero."""
    return leer(resultado)["estado"] == OK


def texto(resultado: Optional[Dict]) -> str:
    """Frase corta para informes: «sin comprobar (HTTP 429)», «comprobado en parte 3/10»."""
    c = leer(resultado)
    t = TEXTO[c["estado"]]
    if c["estado"] == PARCIAL and c.get("previstas"):
        t += f" {c.get('hechas', 0)}/{c['previstas']}"
    return f"{t} ({c['motivo']})" if c.get("motivo") else t


def resumen(resultados: Iterable) -> Dict[str, int]:
    """Cuenta estados de varias fuentes."""
    out = {e: 0 for e in ESTADOS}
    for r in resultados:
        out[leer(r)["estado"]] += 1
    return out


def de_certificados(inventario: Optional[Dict]) -> Dict:
    """Si se miraron los certificados. El inventario puede estar bien y ellos no: van aparte."""
    inv = inventario if isinstance(inventario, dict) else {}
    cobertura = inv.get("cobertura")
    c = cobertura.get("tls") if isinstance(cobertura, dict) else None
    return c if isinstance(c, dict) and c.get("estado") in ESTADOS else leer(inv)
