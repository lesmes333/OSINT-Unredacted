# Zonas DNS autoritativas (`dns_zones/`)

Aquí va la **exportación de la zona DNS** de cada dominio que se analiza. Es la
lista exacta de registros que existen: con ella el inventario deja de ser una
aproximación desde fuera (CT logs, DNS pasivo, fuerza bruta) y cada registro se
comprueba uno a uno en la higiene DNS.

**Los ficheros de zona son datos internos: este directorio está en `.gitignore`**
(salvo este README y el `.example`).

## Nombre del fichero

`<dominio>.<lo-que-sea>` → `ejemplo.com.json`, `ejemplo.io.txt`, `ejemplo.com.route53.csv`…
La herramienta coge el fichero más reciente cuyo nombre empiece por el dominio.
También se puede pasar explícitamente con `python main.py -d dominio --zona ruta`.

## Descarga automática desde Route 53

Con `ROUTE53_ZONAS=1` en `.env`, la zona se descarga antes de cada escaneo y queda en `<dominio>.route53.json`. La
credencial (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` y, si es temporal, `AWS_SESSION_TOKEN`) solo necesita dos
permisos de lectura: `route53:ListHostedZones` y `route53:ListResourceRecordSets`. `ROUTE53_ZONE_ID` solo hace falta si
hay varias zonas con el mismo nombre.

Si la descarga falla se conserva la copia anterior y el informe lo dice.

## Formatos admitidos (se detecta por el contenido)

| Origen | Cómo obtenerlo | Aspecto |
|---|---|---|
| **Consola de Route 53** (exportar registros) | Hosted zone → *Export* (o copiar/pegar la lista) | `[{"name": "a.ejemplo.com.", "type": "A", "ttl": "300", "value": "1.2.3.4", "set_id": ""}, …]`. Los alias llegan como `"value": "ALIAS d123.cloudfront.net."` |
| **AWS CLI** | `aws route53 list-resource-record-sets --hosted-zone-id Z… > dns_zones/ejemplo.com.json` | `{"ResourceRecordSets": [...]}` |
| **BIND / cli53** | `cli53 export ejemplo.com > dns_zones/ejemplo.com.txt` | `a.ejemplo.com. 300 IN A 1.2.3.4` |
| **CSV** | Exportación con cabecera `name,type,ttl,value` (o la de la consola AWS), separada por comas, `;` (Excel en español) o tabuladores | — |

Si el JSON está **incompleto** (un copiar/pegar a medias), la herramienta rescata
los registros completos que encuentre y avisa de que la zona es parcial.

## Listas internas de nombres (`<dominio>.lista*`)

Además de la zona, aquí van los **listados de nombres que circulan por la casa**:
inventarios de limpieza DNS, exportaciones de otro DNS, hojas de Sistemas… Se
nombran `<dominio>.lista<lo-que-sea>` (`ejemplo.com.lista_limpieza_dns.tsv`) y
**no se confunden con la zona**: se toma el primer campo de cada línea que sea un
nombre del dominio (vale TSV, CSV o una columna; se ignoran cabeceras y comodines)
y entra en el rastreo como fuente `lista_interna`. Así, lo que alguien ya apuntó
se comprueba en cada escaneo aunque CT logs o el DNS pasivo no lo recuerden
(el comodín `*.ejemplo.com` hace que los nombres que cubre no salgan en CT).

## Otros ficheros que deja aquí la herramienta

`.github_org_cache.json` (nombres hallados con el buscador de GitHub) y `.codigo_org.json` (lectura del código con
`scripts/leer_codigo_org.py`). Tampoco se versionan.

## Qué se hace con la zona

1. Todos los nombres con destino (A/AAAA/CNAME/ALIAS, y los destinos MX del
   propio dominio) entran en el inventario como fuente `zona_dns`.
2. En la higiene DNS se cruza zona ↔ vivo: registros que no resuelven, registros
   cuya resolución discrepa de la zona, nombres que ninguna fuente externa conoce
   y nombres descubiertos que **no** están en la zona (gestionados en otro DNS o
   restos históricos).

## Nombres confirmados en uso (`<dominio>.lista_en_uso.tsv`)

Desde fuera un servicio puede parecer muerto (error 500 en la raíz, el 403 por
defecto del balanceador…) y estar en uso por una app o una integración. Cuando
alguien de la casa lo confirma, se apunta aquí: `nombre<TAB>motivo`, una línea por
nombre (`intranet.ejemplo.com	lo usa contabilidad`; también vale separar con
espacios, coma o `;`). La higiene DNS nunca
propone borrar lo que figure en esta lista: si iba a BORRAR pasa a ARREGLAR, y
de las demás acciones desaparece el «o borrar el DNS si ya no se usa».
