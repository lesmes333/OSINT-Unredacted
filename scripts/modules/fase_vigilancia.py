"""La lista de vigilancia dentro del escaneo: lanzarla a la vez, esperarla y registrar lo que encuentra."""
import json
import os
import re
import threading
import time

from . import estado, tiempos, ui
from .utils import escribir_atomico
from .argumentos import PeticionIncorrecta, _limpio, _motivo


# Cómo dicen las fuentes que las cortó su propio tope de tiempo.
_RE_SIN_TIEMPO = re.compile(r"agotó (?:el|su) t(?:iempo|ope)|excedió el presupuesto|no terminó (?:en \d|a tiempo)", re.I)


def _sin_tiempo(bloques: dict) -> str:
    """Qué partes de una fase agotaron su tiempo, según ellas mismas («» si ninguna). La fase
    termina con normalidad, así que el cronómetro solo lo sabe si se le dice."""
    fuera = []
    for nombre, b in bloques.items():
        if not isinstance(b, dict):
            continue
        motivo = f"{estado.leer(b).get('motivo') or ''} {b.get('message') or ''}"
        if b.get("status") == "timeout" or _RE_SIN_TIEMPO.search(motivo):
            fuera.append(nombre)
    return ", ".join(fuera)


# ============================================================
# LISTA DE VIGILANCIA
# ============================================================
def _lista_vigilancia(args):
    """Carga la lista de vigilancia que toca (o {} si no hay o se desactivó)."""
    if getattr(args, "no_vigilancia", False):
        return {}
    from . import vigilancia
    lista = vigilancia.cargar(args.vigilancia)
    if args.vigilancia and vigilancia.vacia(lista):
        # Se ha pedido esta lista: seguir sin ella dejaría sin mirar justo lo pedido.
        motivo = lista.get("ilegible") or args.vigilancia + (" no tiene ningún elemento que se pueda buscar" if lista else " no existe")
        raise PeticionIncorrecta("Lista de vigilancia: " + "; ".join([motivo] + [_limpio(d) for d in lista.get("descartados") or []]))
    if lista.get("ilegible"):
        ui.warn(f"La lista de vigilancia NO se usa, no se puede leer: {_limpio(lista['ilegible'])}")
    for d in lista.get("descartados") or []:
        ui.warn(f"Lista de vigilancia, no se busca → {_limpio(d)}")
    return lista


def _pintar_vigilancia(res: dict) -> None:
    """Resumen en consola de una pasada de la lista de vigilancia."""
    from . import vigilancia
    if res.get("status") != "ok":
        return
    clases = vigilancia.por_clase(res.get("coincidencias") or [])
    ui.info(f"Lista de vigilancia: {len(res.get('elementos') or [])} elemento(s) · hablan de nosotros "
            f"{len(clases['propia'])} · pistas sin verificar {len(clases['pista'])} · menciones sueltas "
            f"{len(clases['mencion'])} · de actores {len(clases['actor'])} · {res.get('segundos', 0)} s")
    # Una IP o una huella de un actor que sale en otra fuente es contexto, no una fuga.
    alarman = {str(h.get("termino") or "").lower() for h in clases["propia"] + clases["pista"]}
    for r in res.get("resumen") or []:
        if r["verificadas"]:
            avisa = r["tipo"] not in ("ip", "ja3") and r["termino"].lower() in alarman
            (ui.warn if avisa else ui.info)(
                f"   «{_limpio(r['termino'])}» ({r['tipo']}): {r['verificadas']} coincidencia(s), grado {r['grado']}, "
                f"en {', '.join(r['fuentes'][:5])}" + (f" · desde {r['primera_fecha']}" if r["primera_fecha"] else "")
                + (" · INCLUYE CONTRASEÑA" if r["incluye_contrasena"] else ""))
    for c in vigilancia.sin_resultado(res):
        ui.info(f"   {c['fuente']}: {c['estado']}"
                + (f" ({_limpio(c['motivo'])})" if c["motivo"] else "")
                + f" · sin resultado {len(c['sin_resultado'])} · con resultado {len(c['con_resultado'])}"
                + (f" · SIN BUSCAR {len(c['sin_buscar'])}" if c["sin_buscar"] else "")
                + (f" · solo en mensajes recientes {len(c['solo_recientes'])}" if c["solo_recientes"] else ""))
    for ip, f in ((res.get("ips") or {}).get("fichas") or {}).items():
        r = f.get("resumen") or {}
        ui.info(f"   IP {ip}: {r.get('pais', '?')} · {_limpio(r.get('operador', '?'))} · {r.get('tipo', '')} · "
                f"denuncias: {vigilancia.texto_denuncias(f)}"
                + (f" · {len(r['campanas'])} campaña(s)" if r.get("campanas") else ""))
    reg = res.get("registro") or {}
    if reg.get("estado") == "error":
        ui.warn(f"Lista de vigilancia: no se ha podido guardar en intel.db ({_limpio(reg.get('motivo'))}): "
                f"hoy no se sabe qué coincidencias son nuevas.")


def _cerrar_vigilancia(args, res: dict) -> dict:
    """Anota qué es nuevo, deja la carpeta de la pasada y la pinta. NO la registra en
    intel.db: eso va después, con los informes escritos (`_registrar_vigilancia`). Va
    siempre en el hilo principal: ni la consola ni la base admiten dos a la vez."""
    from . import vigilancia
    res = vigilancia.anotar(res, args.output_dir)
    if res.get("status") == "ok":
        destino = os.path.join(args.output_dir, f"vigilancia_{time.strftime('%d-%m-%Y')}")
        sello = time.strftime("%Hh%M")
        escribir_atomico(os.path.join(destino, f"vigilancia_{sello}.json"),
                         json.dumps(res, ensure_ascii=False, indent=2, default=str))
        escribir_atomico(os.path.join(destino, f"vigilancia_{sello}.md"), vigilancia.a_markdown(res))
        res["destino"] = destino
        _pintar_vigilancia(res)
    return res


def _registrar_vigilancia(args, res: dict) -> None:
    """Deja lo encontrado como ya conocido. Si no se sabía qué era nuevo no se registra: es
    preferible que vuelva a salir mañana a que no salga nunca."""
    from . import vigilancia
    if res.get("status") != "ok" or (res.get("registro") or {}).get("estado") != "ok":
        return
    reg = vigilancia.registrar(res, args.output_dir).get("registro") or {}
    if reg.get("estado") != "ok":
        ui.warn(f"Lista de vigilancia: no se ha podido guardar en intel.db ({_limpio(reg.get('motivo'))}): "
                f"lo de hoy puede volver a salir como nuevo.")


class _VigilanciaEnMarcha:
    """La lista de vigilancia en un hilo, a la vez que los dominios.

    El hilo solo pregunta a las fuentes: no pinta ni escribe en intel.db. Los recursos
    que comparte con los dominios van por turnos: la sesión de Telegram tiene su propio
    cerrojo, la fuente «github» (y solo ella) espera a que acabe la búsqueda de la
    organización y lo que un dominio no consiga por esa competencia se repite al informar.
    """

    def __init__(self, args, lista: dict, github=None):
        self._args, self._lista, self._github = args, lista, github
        self._res: dict = None
        self._error = ""
        self._cerrada: dict = None
        self.sin_guardar = ""        # por qué no se pudo escribir su carpeta
        self._hilo = threading.Thread(target=self._buscar, name="vigilancia", daemon=True)
        self._hilo.start()

    def _buscar(self) -> None:
        try:
            from . import vigilancia
            extra = {} if self._github is None else {"github": self._github}
            with tiempos.fase("lista de vigilancia") as f:
                self._res = vigilancia.ejecutar(self._lista, usar_tor=self._args.tor, cache_dir=self._args.output_dir,
                                                pivot=self._args.pivot, **extra)
                cortadas = _sin_tiempo({c.get("fuente") or c.get("clave"): c for c in (self._res or {}).get("cobertura") or []
                                        if isinstance(c, dict)})
                if cortadas:
                    f.agotada(f"sin terminar: {cortadas}")
        except BaseException as e:  # noqa: BLE001
            self._error = _motivo(e)

    @property
    def terminada(self) -> bool:
        return not self._hilo.is_alive()

    @property
    def entregada(self) -> bool:
        return self._cerrada is not None

    def esperar(self, segundos: float) -> None:
        self._hilo.join(segundos)

    def recoger(self) -> dict:
        """Resultado para los informes. Si no ha terminado o falló, un bloque que lo dice
        (y que la próxima llamada vuelve a intentar si solo faltaba tiempo)."""
        if self._cerrada is not None:
            return self._cerrada
        if not self.terminada:
            return self._sin("la lista de vigilancia no terminó a tiempo")
        if self._error or not isinstance(self._res, dict):
            self._cerrada = self._sin(f"la lista de vigilancia falló: {self._error or 'sin resultado'}")
            ui.warn(f"Lista de vigilancia: {_limpio(self._error or 'sin resultado')}. No se ha comprobado.")
            return self._cerrada
        try:
            self._cerrada = _cerrar_vigilancia(self._args, self._res)
        except Exception as e:  # noqa: BLE001
            self._cerrada = self._res        # lo encontrado vale aunque no se haya podido guardar aparte
            self.sin_guardar = _motivo(e)
            ui.warn(f"Lista de vigilancia: no se ha podido guardar su carpeta: {_limpio(e)}")
        return self._cerrada

    @staticmethod
    def _sin(motivo: str) -> dict:
        c = estado.consulta(estado.NO_COMPROBADO, motivo)
        return {"status": "error", "message": motivo, "consulta": c, "coincidencias": [], "cobertura": [
            {"clave": "todas", "fuente": "todas las fuentes", "estado": "error", "motivo": motivo, "consulta": c}]}


def run_solo_vigilancia(args) -> int:
    """Solo la lista de vigilancia. 0 = hecha, 1 = falló, 2 = petición incorrecta."""
    lista = _lista_vigilancia(args)
    from . import vigilancia
    if vigilancia.vacia(lista):
        if not lista.get("ilegible"):
            ui.warn(f"{vigilancia.ruta_lista(args.vigilancia)} no tiene ningún elemento que se pueda buscar." if lista else
                    "No hay lista de vigilancia. Copia vigilancia.example.json a vigilancia.json y rellénala.")
        return 2
    fuentes = previo = None
    if args.fuentes or args.reintentar:
        previo = vigilancia.ultimo_resultado(args.output_dir)
        if args.fuentes:
            fuentes, malas = vigilancia.validar_fuentes(args.fuentes)
            if malas or not fuentes:
                ui.error(f"Fuente(s) desconocida(s): {', '.join(malas) or '(ninguna indicada)'}. "
                         f"Valores: {', '.join(vigilancia.FUENTES)}")
                return 2
        else:
            if not previo:
                ui.warn("--reintentar: no hay ninguna pasada de hoy que completar; se hace la pasada entera.")
            fuentes = vigilancia.fuentes_incompletas(previo)
            if previo and not fuentes:
                ui.info("--reintentar: la última pasada de hoy no dejó ninguna fuente a medias. Nada que hacer.")
                return 0
        if previo and fuentes:
            ui.info(f"Pasada parcial: solo {', '.join(fuentes)}; el resto se conserva de la pasada de {previo.get('fecha', '?')}.")
        elif fuentes:
            ui.warn("No hay ninguna pasada de hoy con la que fusionar: el resultado solo tendrá esas fuentes.")
        fuentes, previo = fuentes or None, (previo or None) if fuentes else None
    with ui.progress_status("Buscando la lista de vigilancia en "
                            + (", ".join(fuentes) if fuentes else "todas las fuentes") + "…"):
        res = vigilancia.ejecutar(lista, usar_tor=args.tor, cache_dir=args.output_dir, pivot=args.pivot,
                                  fuentes=fuentes, previo=previo)
    res = _cerrar_vigilancia(args, res)
    if not res.get("destino"):
        ui.error(f"La lista de vigilancia no ha dado resultado ({_limpio(res.get('message') or res.get('status'))}).")
        return 1
    _registrar_vigilancia(args, res)
    ui.info(f"Lista de vigilancia → {res['destino']}/")
    return 0
