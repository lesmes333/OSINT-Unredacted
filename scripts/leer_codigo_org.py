#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Lee TODOS los repositorios de la organización de GitHub y guarda el resumen.

    venv/bin/python3 scripts/leer_codigo_org.py                    # dominios de targets.txt
    venv/bin/python3 scripts/leer_codigo_org.py --dominios ejemplo.com,ejemplo.io

Necesita GITHUB_TOKEN (solo lectura) y GITHUB_ORG en el `.env`. No clona nada:
cada repositorio se recorre en streaming. El resumen queda en
`dns_zones/.codigo_org.json` (fuera del repo) y lo usan el siguiente escaneo
(nombres nuevos, personas a vigilar) y la carpeta de recomendaciones (dónde se
fija cada versión vulnerable, dónde hay credenciales).

La primera vez tarda unos minutos; después solo relee los repositorios que han
cambiado. Un repositorio que falla, o que no se pide con --repos, conserva lo que
se sabía de él, con su fecha.

    --completo         relee todo y busca solo los dominios indicados
    --olvidar a,b      quita del resumen repositorios que ya no existen
    --historial        además, busca secretos en los commits antiguos (gitleaks si
                       está instalado; si no, la API de GitHub). Pensado para
                       lanzarlo una vez al mes. Nunca guarda ni prueba los valores.
"""

import argparse
import os
import sys
import time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)

from scripts.modules.arranque import preparar as _cargar_env  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="Lectura completa del código de la organización")
    ap.add_argument("--dominios", default="", help="Dominios propios separados por comas (def: targets.txt)")
    ap.add_argument("--repos", default="", help="Solo estos repositorios (separados por comas)")
    ap.add_argument("--completo", action="store_true", help="Releer también los que no han cambiado")
    ap.add_argument("--olvidar", default="", help="Quitar estos repositorios del resumen (separados por comas)")
    ap.add_argument("--historial", action="store_true", help="Buscar secretos en el historial de git")
    ap.add_argument("--historial-modo", choices=("auto", "gitleaks", "api"), default="auto")
    ap.add_argument("--historial-commits", type=int, default=300,
                    help="Modo api: commits que se miran por repositorio (def: 300)")
    ap.add_argument("--max-minutos", type=float, default=0, help="Tope de tiempo de cada parte (0 = sin tope)")
    args = ap.parse_args()
    os.chdir(RAIZ)
    _cargar_env(os.path.join(RAIZ, ".env"))
    from scripts.modules.argumentos import PeticionIncorrecta, _dominios_env, _leer_lista, leer_dominio, separar_dominios
    from scripts.modules.codigo_org import MAX_FICHERO, CodigoOrg, dominios_sin_vigilar, frescura
    from scripts.modules.utils import ocultar_secretos

    def _nombres(texto: str) -> list:
        return [x.strip() for x in texto.replace(";", ",").split(",") if x.strip()]

    try:
        objetivos, malos = separar_dominios(_leer_lista(os.path.join(RAIZ, "targets.txt")))
    except PeticionIncorrecta as e:
        print(f"[!] {e}")
        return 1
    dominios, malos_pedidos = separar_dominios(map(leer_dominio, _nombres(args.dominios)))
    for origen, ds in (("targets.txt", malos), ("--dominios", malos_pedidos)):
        if ds:
            print(f"[!] {origen}: esto no es un dominio y no se busca: {', '.join(ds)}")
    if not _nombres(args.dominios):          # si se pidieron y están mal, no se cambian por otros
        dominios = sorted({*objetivos, *_dominios_env("DOMINIOS_PROPIOS")})
    lector = CodigoOrg()
    if not lector.enabled():
        print("[!] Faltan GITHUB_TOKEN y GITHUB_ORG en el .env")
        return 1
    if not dominios:
        print("[!] No hay ningún dominio válido que buscar. Indícalo con --dominios o en targets.txt")
        return 1
    if args.olvidar:
        lector.olvidar(_nombres(args.olvidar))
    tope = args.max_minutos * 60 or None
    t0 = time.time()
    try:
        r = lector.leer_todo(dominios, solo=_nombres(args.repos) or None, completo=args.completo, max_segundos=tope,
                             progreso=lambda n, c, s: print(f"    {n:<36} {c['leidos']:>6} ficheros  {s:5.1f}s", flush=True))
    except RuntimeError as e:
        print(f"[!] No se ha podido leer la organización; se conserva el resumen anterior: {ocultar_secretos(e)[:200]}")
        return 1
    por_grav = {}
    for s in r["secretos"]:
        por_grav[s.get("gravedad", "?")] = por_grav.get(s.get("gravedad", "?"), 0) + 1
    print(f"[+] {len(r['repos'])} repositorios en {time.time() - t0:.0f}s → {lector.ruta_cache}")
    print(f"    nombres propios: {len(r['hosts'])} · IPs públicas: {len(r['ips'])} · imágenes fijadas: "
          f"{len(r['imagenes'])} · certificados con clave: {sum(1 for c in r['certificados'] if c['con_clave'])} · "
          f"correos de autores: {len(r['correos'])}")
    print("    credenciales/ficheros sensibles por gravedad: "
          + ", ".join(f"{k} {v}" for k, v in sorted(por_grav.items())))
    if r["errores"]:
        print("    [!] sin leer: " + "; ".join(r["errores"]))
    for aviso in r["avisos"]:
        print(f"    [!] {aviso}")
    grandes = sum(x.get("grandes_sin_leer", 0) for x in r["repos"])
    if grandes:
        print(f"    [i] {grandes} fichero(s) de más de {MAX_FICHERO / 1e6:.1f} MB sin leer")
    print(f"    {frescura(r)['texto']}")
    # Sin la lista de vigilancia a mano, aquí solo se sabe que no son objetivos.
    propuestos = [d for d in dominios_sin_vigilar(r, objetivos) if d["confianza"] != "baja"]
    if propuestos:
        print(f"[i] {len(propuestos)} dominio(s) que parecen de la organización y no están en targets.txt (no se escanean):")
        for d in propuestos:
            print(f"    {d['dominio']:<30} confianza {d['confianza']}: {'; '.join(d['motivos'])}")
    if args.historial:
        return _historial(lector, args, tope, _nombres(args.repos))
    return 0


def _historial(lector, args, tope, solo) -> int:
    from scripts.modules.utils import ocultar_secretos
    print("[*] Historial de git: puede tardar; se guarda lo leído tras cada repositorio")

    def _avance(nombre, e):
        print(f"    {nombre:<36} {len(e.get('hallazgos') or []):>4} hallazgo(s)"
              + (f"  [!] {e['error']}" if e.get("error") else ""), flush=True)

    try:
        h = lector.leer_historial(solo=solo or None, modo=args.historial_modo, max_commits=args.historial_commits,
                                  max_segundos=tope or 6 * 3600, progreso=_avance)
    except RuntimeError as e:
        print(f"[!] Historial de git sin leer: {ocultar_secretos(e)[:200]}")
        return 1
    solo_antes = [x for x in h.get("hallazgos") or [] if x["en_version_actual"] is False]
    print(f"[+] Historial: {len(h.get('hallazgos') or [])} hallazgo(s), {len(solo_antes)} que ya no están en la última "
          f"versión pero siguen en el historial → {lector.ruta_historial}")
    if h and h["consulta"]["motivo"]:
        print(f"    [!] {h['repos_leidos']} de {h['repos_previstos']} repositorios completos: {h['consulta']['motivo']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
