# Operación: instalación, dependencias, avisos y copias

## Dependencias

- `requirements.txt`: lo que el código importa, con el mínimo que se acepta.
- `requirements.lock.txt`: las versiones exactas probadas, con huella. Es lo que instala `install.sh`.

Hace falta Python 3.11.5 o superior: las versiones corregidas de dnspython y soupsieve no admiten uno anterior.

Actualizar un entorno que ya existe:

```bash
venv/bin/python -m pip install --require-hashes -r requirements.lock.txt
venv/bin/python scripts/pruebas.py
```

Regenerar el fichero de bloqueo (en cualquier equipo, con `pip install uv`). Parte de las versiones ya fijadas y solo
sube la que se indique; después hay que volver a poner la cabecera explicativa:

```bash
uv pip compile requirements.txt --universal --python-version 3.12 --generate-hashes \
    --no-header -o requirements.lock.txt --upgrade-package urllib3
pip-audit --require-hashes --disable-pip -r requirements.lock.txt
```

La integración continua (`.github/workflows/pruebas.yml`) pasa las pruebas en Python 3.11, 3.12 y 3.14, busca errores de
código, comprueba que no haya ficheros internos ni secretos y revisa las dependencias cada lunes. No usa secretos.

## Hooks de git

`./install.sh --solo-hooks` copia a `.git/hooks/` los tres de `scripts/hooks/`. Hay que repetirlo si cambian.

| Hook | Qué mira |
|---|---|
| `pre-commit` | Ficheros internos, secretos y términos privados en lo que se va a confirmar |
| `commit-msg` | Lo mismo en el mensaje, también en las líneas que empiezan por `#` si no se abre el editor (`git commit -m "#12 ..."`) |
| `pre-push` | Todos los commits que se van a subir, uno a uno, incluido lo que un commit posterior borró |

- Los términos privados se escriben en `.privado.txt`, uno por línea (admite expresiones regulares; no distingue
  mayúsculas). **Si el fichero falta, se bloquea.** Quien no tenga ninguno deja una línea `# sin términos`.
- Un falso positivo se exceptúa en su línea con un comentario `privado:permitir`.
- El contenido de los ficheros binarios (imágenes, Excel) no se revisa.
- Un hook se puede saltar con `--no-verify`. Es una red, no un control.

## Estado del equipo y copia de `intel.db`

```bash
venv/bin/python -m scripts.modules.salud            # disco, dependencias, claves, Tor, Docker, intel.db
venv/bin/python -m scripts.modules.salud --copia    # además, copia de seguridad de intel.db
```

De las claves solo se dice si están puestas. La copia se guarda en `outputs/copias_intel/`, se comprueba y se conservan
las 10 últimas. Si la base ha perdido más de la mitad de su contenido no se borra ninguna copia anterior.

Por defecto queda **en el mismo disco**: protege de un fichero dañado o borrado, no de perder el equipo.

| Variable | Por defecto | Para qué |
|---|---|---|
| `INTEL_COPIA_DIR` | `outputs/copias_intel` | Carpeta de las copias (mejor en otro disco montado) |
| `INTEL_COPIAS` | `10` | Cuántas se conservan |
| `OSINT_DISCO_AVISO_GB` | `3` | Avisar por debajo de estos GB libres |

Restaurar: con la herramienta parada, copiar la elegida sobre `outputs/intel.db`.

## Reanudar, cerrojo y copias a mano

- Dos ejecuciones no pueden escribir a la vez en la misma carpeta: la segunda sale con código 4. El cerrojo
  (`outputs/.escaneo.lock`) lo libera el sistema al terminar el proceso; no hay que borrar el fichero.
- Lo que se va recogiendo de cada dominio se guarda en su carpeta (`.recogido.json`) hasta que se escriben sus informes. Si
  el escaneo se corta, `main.py --reanudar outputs/<carpeta>` escribe el informe con eso durante las 24 horas siguientes.
- Un escaneo cuyo informe no llega a escribirse no cuenta como referencia: lo que tenía de nuevo sale como nuevo en el
  siguiente.
- Los topes de cada fase son `FASE_<NOMBRE>_MAX_S`, y lo que se espera a la lista de vigilancia, `VIGILANCIA_ESPERA_S`.

## Avisos por Teams y correo

Apagados hasta que se configuran. Se manda gravedad, dominio, título, equipo, plazo y ruta del informe; nunca el detalle,
la evidencia, correos, contraseñas ni términos de la lista de vigilancia.

| Variable | Por defecto | Para qué |
|---|---|---|
| `AVISOS_MODO` | vacío | Vacío: apagado. `prueba`: solo imprime. `enviar`: envía |
| `AVISOS_TEAMS_WEBHOOK` | vacío | URL del flujo de Power Automate. Es un secreto |
| `AVISOS_SMTP_HOST`, `AVISOS_SMTP_PORT` | vacío, `587` | Servidor de correo |
| `AVISOS_SMTP_SEGURIDAD` | `starttls` | `starttls` o `ssl`. Sin cifrado no se envía |
| `AVISOS_SMTP_USER`, `AVISOS_SMTP_PASSWORD` | vacío | Solo si el servidor lo pide |
| `AVISOS_CORREO_DE`, `AVISOS_CORREO_PARA` | vacío | Remitente y destinatarios (separados por comas) |
| `AVISOS_GRAVEDAD_MIN` | `alta` | `critica`, `alta` o `media` |
| `AVISOS_LATIDO_DIAS` | `7` | Mensaje de control si no hay novedades. `0`: ninguno |

Para Teams: en el canal, **Flujos de trabajo**, plantilla «Publicar en un canal cuando se reciba una solicitud de
webhook», y copiar la URL que da. Los conectores antiguos de Office 365 ya no existen.

```bash
venv/bin/python -m scripts.modules.avisos                     # qué hay configurado y un ejemplo; no envía
venv/bin/python -m scripts.modules.avisos --enviar-ejemplo    # manda el ejemplo
```

Un «entregado» en Teams significa que Power Automate aceptó el mensaje. Si el flujo falla después, solo se ve en su
historial de ejecuciones: por eso hay que comprobar el ejemplo en el canal.

Se avisa de los cambios del informe y de los puertos que antes no estaban abiertos: los de riesgo crítico salen como `critica`
y los de riesgo alto como `alta`. La primera pasada no avisa de puertos, porque no tiene con qué comparar.

Cada hecho se avisa una vez por canal; si cambia, vuelve a avisarse. Lo que no se pudo entregar, o quedó sin enviar porque la
ejecución se cortó, se reintenta en la pasada siguiente durante 30 días. El estado está en `outputs/avisos_estado.json`.

## Dominios parecidos

Opcional. Genera variantes de cada dominio propio, mira en el DNS cuáles están registradas y las ordena por riesgo.

| Variable | Por defecto | Para qué |
|---|---|---|
| `DOMINIOS_PARECIDOS` | `0` | `1` la activa. Las variantes se preguntan a los servidores de `DNS_SERVERS` |
| `DOMINIOS_PARECIDOS_PALABRAS` | vacío | Palabras propias del negocio que añadir a las habituales (login, pago…) |
| `DOMINIOS_PARECIDOS_RDAP` | `0` | `1` pide la fecha de alta al registro de cada terminación |
| `DOMINIOS_PARECIDOS_WEB` | `0` | `1` visita la portada. El dueño del dominio ve nuestra IP |
| `DOMINIOS_PARECIDOS_BUDGET_S`, `_MAX`, `_HILOS`, `_DETALLE_MAX` | `300`, `5000`, `20`, `80` | Límites |

- La primera pasada fija la referencia. Después solo se avisa de un dominio que constaba libre y ya no lo está, o de uno
  conocido que empieza a tener servidor de correo.
- Los ya revisados se apuntan en `dominios_parecidos_revisados.txt`, uno por línea.
- Que un dominio se parezca no prueba nada: con nombres cortos, la mayoría son empresas legítimas.
- Los servidores DNS que ocultan dominios maliciosos (como 9.9.9.9) se cambian por su versión sin filtro: responderían
  «no existe» justo a los que interesan.
- No se generan todas las combinaciones posibles. Algunos registros, como el de `.es`, no publican la fecha de alta.

## Tiempos

Cada escaneo deja `outputs/tiempos.json` con la duración de cada fase, las que agotaron su presupuesto y el tiempo que
ninguna fase cubre. Las fases se solapan, así que su suma no es el total.
