# Guía completa de OSINT-Unredacted

Todo lo que hace, opción por opción. Para empezar basta con el [README](../README.md).

- [Instalación](#instalación) · [Uso](#uso) · [Qué hace cada fase](#qué-hace-cada-fase) · [Resultados](#resultados)
- [Lista de vigilancia](#lista-de-vigilancia-e-incidentes) · [Pasada diaria](#pasada-diaria) · [Correos](#comprobar-una-lista-de-correos) · [Código propio](#leer-el-código-de-la-organización)
- [Configuración](#configuración) · [Problemas frecuentes](#problemas-frecuentes) · [Desarrollo](#desarrollo)
- Operación diaria, avisos por Teams y copias: [OPERACION.md](OPERACION.md)

---

## Instalación

Hace falta **Python 3.11.5 o superior** y git; en Debian y Ubuntu, también `sudo apt install python3-venv`. En macOS y Linux:

```bash
git clone https://github.com/lesmes333/OSINT-Unredacted.git
cd OSINT-Unredacted
./install.sh
```

`install.sh` crea `venv/`, instala las versiones exactas de `requirements.lock.txt` comprobando su huella, prepara `.env`
y copia los hooks de git que impiden publicar datos internos. Se puede repetir: no pisa el `.env`, y si `venv/` quedó a medias lo rehace.

A mano (también en Windows, con `venv\Scripts\activate`):

```bash
python3 -m venv venv && source venv/bin/activate
python -m pip install --upgrade pip
python -m pip install --require-hashes -r requirements.lock.txt
cp .env.example .env
```

**Cada vez que se abra una terminal** hay que activar el entorno (`source venv/bin/activate`) o llamar a
`venv/bin/python`. Con el Python del sistema sale `ModuleNotFoundError`.

### Herramientas externas (opcionales)

| Herramienta | Para qué | macOS | Debian / Ubuntu |
|---|---|---|---|
| subfinder | Más subdominios | `brew install subfinder` | `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| Docker + wappalyzer-next | Tecnologías y sus CVE | Docker Desktop | `sudo apt install docker.io` y añadir el usuario al grupo `docker` |
| searchsploit | Exploits públicos | `brew install exploitdb` | clonar `https://gitlab.com/exploit-database/exploitdb.git` y enlazar `searchsploit` en el PATH |
| Tor | Dark web (`--tor`) | `brew install tor && brew services start tor` | `sudo apt install tor` |
| gitleaks | Secretos en el historial de git | `brew install gitleaks` | [versiones publicadas](https://github.com/gitleaks/gitleaks/releases) |
| Firefox de Playwright | Páginas con JavaScript (`--browser`) | `playwright install firefox` | igual |

wappalyzer-next se usa siempre en el commit con el que se ha probado:

```bash
git clone https://github.com/s0md3v/wappalyzer-next.git scripts/wappalyzer-next
git -C scripts/wappalyzer-next checkout 6c5fa8a0032f188497e2a345288465c82282c716
(cd scripts/wappalyzer-next && docker compose build)
```

Para ver de un vistazo qué falta (disco, dependencias, claves puestas, Tor, Docker, base de datos):

```bash
python -m scripts.modules.salud
```

---

## Uso

```bash
python main.py                                  # pregunta el dominio y las fases
python main.py -d ejemplo.com -y                # descubrimiento, inventario, reputación y tecnologías
python main.py -d ejemplo.com --all --tor       # todo
python main.py -f targets.txt -y --all --tor    # varios dominios, uno por línea: la pasada semanal
```

Con `-y` no se pregunta nada: las tecnologías se miran (`--no-fingerprint` las quita; sin Docker salen a medias, y se dice)
y la dark web no, salvo que se pida. `-d` y `-f` se pueden repetir y juntar.

Opciones más usadas (la lista entera, en `python main.py -h`):

| Opción | Para qué |
|---|---|
| `--all`, `--fingerprint`, `--darkweb`, `--tor`, `--pivot`, `--browser` | Qué fases se ejecutan. `--fingerprint` y `--darkweb` tienen su contrario (`--no-...`), que también vale junto a `--all`: todo menos eso. `--tor`, `--pivot` y `--browser` amplían la dark web: sin `--darkweb` o `--all` no hacen nada, y se avisa |
| `--port-profile` | `rapido` (5 puertos), `estandar` (79, por defecto) o `completo` (104). `--extra-ports 7443,9999` añade; `--no-portscan` no barre |
| `--zona`, `--infra` | Zona DNS e infraestructura propia, si no están en su sitio habitual |
| `--socradar`, `--socradar-credits` | SOCRadar; la segunda permite gastar créditos |
| `--bevigil-credits`, `--netlas-requests` | Cuota que puede gastar esta ejecución |
| `--solo-vigilancia`, `--vigilancia RUTA`, `--no-vigilancia` | Lista de vigilancia. `--fuentes` y `--reintentar` solo valen con `--solo-vigilancia` |
| `--diario`, `--emails-file` | Pasada diaria y comprobación de correos |
| `--reanudar CARPETA` | Escribe el informe de un escaneo que se cortó, con lo que ya había recogido (hasta 24 horas después). No repite fases |
| `--formats`, `-o`, `-q`, `-v` | Formatos de informe (`json`, `csv`, `md`, `html`; el JSON se escribe siempre, porque con él se compara la pasada siguiente), carpeta de salida y nivel de detalle. Con otra carpeta (`-o`) no se hace el inventario unificado del día |

**Códigos de salida**

| Código | Significado |
|---|---|
| 0 | Terminado y con todos los informes escritos |
| 1 | Terminado, pero falló o no acabó a tiempo un dominio, una fase o un informe, o había un dominio mal escrito y no se ha mirado |
| 2 | Petición incorrecta: un valor no vale, una opción necesita otra que no está, no hay ningún dominio válido o no se puede leer el fichero de `-f` o el `.env` |
| 3 | No se ha empezado: falta disco, permiso para escribir en la carpeta de salida, dependencias o salida a internet, el DNS de la red miente o ningún dominio existe |
| 4 | No se ha empezado: hay otra ejecución en marcha sobre la misma carpeta |
| 130 | Interrumpido con Ctrl+C |

El dominio se puede pegar como venga (`https://ejemplo.com/ruta`, `*.ejemplo.com`, con eñes); de `www.ejemplo.com` se analiza
`ejemplo.com`. Las listas (`targets.txt`, `vigilancia.json`, `infra_conocida.json`, `dns_zones/`) se leen de la carpeta desde la
que se lanza: en un cron, primero `cd`.
Si la ruta que se da en `--zona`, `--infra`, `--higiene-base` o `--vigilancia` no existe, no empieza (código 2).

Una fuente que no contesta no cambia el código: sale en el informe como «sin comprobar». `--diario` usa además 10 y 20
(ver [Pasada diaria](#pasada-diaria)).

Los dominios se recogen en serie y la lista de vigilancia va a la vez en segundo plano. Cada fase tiene un tope de tiempo
(`FASE_..._MAX_S`): si se agota, el informe sale igual y dice qué faltó.

---

## Qué hace cada fase

| Fase | Qué hace |
|---|---|
| **1. Descubrimiento** | Nombres del dominio con unas quince fuentes pasivas (certificados, DNS pasivo, archivos web), DNS y WHOIS. Después, solo con consultas DNS: histórico, diccionario, cruce entre dominios propios, plantillas de la casa y permutaciones de entorno |
| **1.5. Inventario** | Dónde está cada nombre, qué puertos expone, a qué entorno pertenece, qué responde su web y cómo está su certificado |
| **1.6. Higiene DNS** | Qué registros borrar, arreglar o confirmar, y si alguien puede enviar correo en nombre del dominio |
| **2. Reputación** | Shodan, VirusTotal, AbuseIPDB (todas las IP propias), OTX, Hunter, urlscan, IPinfo, Censys... |
| **2.5. Tecnologías y CVE** | Versiones detectadas, sus CVE (NVD), si se explotan (CISA KEV), con qué probabilidad (EPSS), exploits públicos e INCIBE-CERT |
| **4. Exposición** | Brechas, infostealers, buscadores .onion, foros, leak sites, pastes, GitHub y Telegram |
| **3. Informes** | JSON, CSV, Markdown, HTML y Excel; carpeta de recomendaciones e inventario unificado |

### Dominios secundarios: modo ligero

Con `DOMINIOS_LIGEROS="ejemplo.org,ejemplo.net"` en `.env`, esos dominios se escanean en poco tiempo cuando se piden (`-d`,
`-f` o `targets.txt`): se resuelven los nombres ya conocidos (zona DNS, listas, histórico y código), se miran sus certificados
y sus puertos y, si se pide la dark web, los infostealers del dominio.

No se buscan nombres nuevos, tecnologías, CVE, reputación ni menciones, y el informe lo dice en «Qué NO se pudo comprobar»:
que no haya hallazgos en uno de ellos no significa que esté limpio. Conviene un escaneo completo de vez en cuando, quitándolo
de la variable. Sin configurarla, todos se escanean enteros.

### Descubrimiento

- Netlas y BeVigil van por cuota, así que tienen caché y tope de gasto. BeVigil saca los hosts que llevan dentro las apps
  móviles; con `BEVIGIL_PACKAGES` se analizan las propias.
- Los certificados nuevos se comparan con los de la pasada anterior: uno de una autoridad que no es la habitual es un aviso.
- Con `GITHUB_ORG` y un token de solo lectura, los nombres que declara el código propio entran como candidatos. El informe
  dice en qué fichero está cada uno y cuáles ya no existen en el DNS. Ni el descubrimiento ni la lista de vigilancia esperan
  a esa búsqueda para empezar.
- Los nombres que aparecen cuando el inventario ya está hecho (certificados que sirven los equipos propios, VirusTotal,
  Shodan, SOCRadar) se guardan y entran en la pasada siguiente.

### Inventario de activos

El proveedor se decide, por este orden, con los rangos de IP que publican los propios proveedores, el ASN y el nombre
inverso o el CNAME. El entorno (producción, preproducción, desarrollo) sale del nombre, incluso pegado (`k8stest`).

| Nivel | Cuándo |
|---|---|
| **CRÍTICO** | Base de datos o plano de control (Docker, Kubernetes, etcd) accesible desde Internet |
| **ALTO** | Administración expuesta, entorno no productivo con servicios que no son web, o nombre que un tercero podría reclamar |
| **MEDIO** | Servicio legítimo que amplía superficie (SSH, correo), o desarrollo publicado por web |
| **BAJO** | Solo web pública |
| **SIN EVALUAR** | No se han mirado sus puertos y no hay histórico: no se sabe |

- Si hoy no se barren los puertos de una máquina, valen los últimos conocidos, con su fecha.
- Antes del barrido, las IP propias se contrastan con Shodan InternetDB, sin clave (`INVENTARIO_INTERNETDB=0` lo evita).
  Lo que ve Shodan y no confirma nuestro barrido se lista aparte; sus CVE sin verificar son indicios, no hallazgos.
- `INVENTARIO_FICHEROS_EXPUESTOS=1` pide `/.git/HEAD` y `/.env` a las webs propias, usen el 443 u otro puerto, y mira si
  publican `security.txt`. Apagado: puede hacer saltar el WAF.
  Un fichero hallado solo se da por retirado cuando se vuelve a pedir: sin la opción activa, la ficha sigue abierta.

**Si tu red se mete por medio.** Antes de empezar se conecta con tres webs públicas (`www.iana.org`,
`www.wikipedia.org` y `letsencrypt.org`). Si no llega a ninguna, no empieza. Si les firma el certificado alguien
que ningún navegador conoce, es que la red inspecciona el HTTPS: los certificados que lleguen firmados por ese mismo
nombre se dan por no comprobados, en vez de avisar de caducidades que no son del dominio. Y si un dominio no existe (una errata, uno caducado), se
avisa y no se analiza; los demás de la lista siguen. `COMPROBAR_RED=0` lo apaga todo.

### Higiene DNS

Con dos ficheros internos la herramienta pasa de aproximar a comprobar. Ninguno se sube al repositorio.

| Fichero | Qué es |
|---|---|
| `dns_zones/<dominio>.json` | Exportación de la zona DNS, o descarga automática desde Route 53. Ver [dns_zones/README.md](../dns_zones/README.md) |
| `infra_conocida.json` | IP de los balanceadores y máquinas propias, con su entorno. Formato en `infra_conocida.example.json` |

Cada nombre recibe una sola respuesta:

| Respuesta | Cuándo |
|---|---|
| **BORRAR** | El balanceador contesta lo mismo que a un nombre inventado (y no es una caída, ni un servidor que responde igual a todos sus nombres), o el alias apunta a algo que no existe, y el nombre no consta en uso en el código ni en `<dominio>.lista_en_uso.tsv` |
| **ARREGLAR** | En uso, pero con el certificado mal, caído, sin HTTPS o publicando una IP interna |
| **REVISAR** | Dudoso: hay que preguntar a su responsable |
| **MIGRADO** | Redirige a otro dominio propio |
| **OK** / **INACTIVO** | Correcto / ya no existe en el DNS |

Antes de dar un nombre por borrado se vuelve a resolver en vivo; si el DNS no contesta, queda «sin comprobar».

**Protección del correo.** Se leen SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC y CAA y se dice, en claro, si alguien puede
hacerse pasar por el dominio. De DKIM solo se prueban selectores habituales (más los de `DKIM_SELECTORES`): no
encontrarlo no demuestra que no exista.

**Dominios parecidos** (`DOMINIOS_PARECIDOS=1`): variantes del dominio que alguien ha registrado. Ver
[docs/OPERACION.md](OPERACION.md#dominios-parecidos).

### Tecnologías y vulnerabilidades

- Con inventario se sondean todos los hosts y se analiza una vez cada aplicación distinta, hasta `--max-fp-urls` (25). Las
  que no se analizan salen listadas con su motivo.
- A NVD se le pregunta por **producto y rango de versiones**, no por palabra. Las versiones salen del análisis, de las
  cabeceras de todos los hosts y de Shodan. Si falta parte de la versión, los CVE salen como «posibles» y no se suman.
- El orden es: lo que se está explotando, lo más probable según EPSS y la gravedad.
- Sin Docker se siguen buscando los CVE de las versiones que dan las cabeceras, y el resultado sale como parcial.

### Exposición y dark web

| Capa | Fuentes | Necesita |
|---|---|---|
| Brechas | XposedOrNot (por correo; por dominio con `XON_API_KEYS`), HIBP, LeakCheck, Dehashed | nada, o la clave de cada una |
| Buscadores .onion | Ahmia, Haystak, Torch y otros | `--tor` |
| Fuentes abiertas | urlscan, GitHub, Pastebin Pro, IntelX | sus claves |
| Pastes | GitHub Gist, apagado de serie: su `robots.txt` pide que los programas no usen el buscador. Que un paste nombre el dominio no sube el riesgo; que lleve una contraseña al lado, sí | `PASTES_GIST=1` |
| Ransomware | ransomware.live, RansomLook y las portadas de los leak sites | `--tor` para las portadas |
| Foros | Los de `darkweb_onions.json` que se pueden leer sin cuenta | `--tor` |
| Infostealers | Hudson Rock, por dominio y por correo | nada |
| Telegram | Canales públicos de filtraciones | nada; con cuenta propia, bastante más |

- **Buscadores y foros se ponen a prueba** con una palabra común y otra inventada. El que «encuentra» la inventada repite la
  consulta y se descarta; el que no encuentra la común no está buscando.
- Los foros con registro no se consultan: su contenido solo se cubre, en parte, con IntelX y SOCRadar. XSS.is, Cracked.io y
  Nulled.to están incautados y ya no se consultan.
- Las direcciones `.onion` cambian a menudo. Se escriben en `darkweb_onions.json` (hay un `.example`). `--heal-onions` busca
  sustitutas y las deja en `darkweb_onions.suggested.json`; `--heal-onions-apply` las aplica, con copia previa.
- `--pivot` repite la búsqueda con lo encontrado como semilla. Nunca manda credenciales.
- **Contraseñas**: no se guardan ni se prueban. En los extractos salen tapadas. Se puede pedir [una pista de las propias](#configuración).

**Telegram.** Sin configurar nada se lee la vista web de los canales públicos. Con una cuenta propia (`TELEGRAM_API_ID`,
`TELEGRAM_API_HASH`, `TELEGRAM_PHONE` y una vez `python main.py --telegram-setup`) se lee el historial y se descubren
canales. Cada pasada lee solo lo nuevo; el historial entero se repasa cada 30 días y la búsqueda de canales cada 7. Solo
lectura: no se une a ningún canal. El fichero de sesión (`outputs/.telegram/`) da acceso total a la cuenta.

**SOCRadar** (`--socradar`): activos, dark web, vulnerabilidades e incidentes de la empresa a la que va ligada la cuenta.
Solo usa lo gratuito salvo que se añada `--socradar-credits`: gasta un crédito por dominio en buscar identidades
filtradas, con un tope de `SOCRADAR_MAX_CREDITS` por ejecución. Las pasadas
sin esa opción siguen enseñando el resultado 90 días, sin pagar; con ella se vuelve a pagar si han pasado más de 24 horas.

---

## Resultados

Cada escaneo crea `outputs/<dominio>_<dd-mm-aaaa_HHhMM>/`:

| Fichero | Contenido |
|---|---|
| `*_informe_*.html` y `.md` | El informe. Empieza por qué hacer hoy, qué ha cambiado y qué no se pudo comprobar |
| `*_resumen_dns_*.xlsx` | Qué hacer con cada nombre, en lenguaje llano |
| `*_higiene_dns_*.txt` | Lista para Sistemas, para pegar en un tique |
| `*_inventario_activos_*.csv` y `.json` | Un activo por fila: proveedor, IP, puertos, entorno, estado web, certificado |
| `*_subdominios_*.csv` | Solo si el inventario no los trae todos |
| `*_iocs_*.json` y `.csv` | Indicadores hallados en la dark web, si los hay |
| `*_activos_*.json` | Todos los datos, para automatizar |

Y por cada día, con todos los dominios juntos:

| Carpeta | Contenido |
|---|---|
| `informe_<fecha>/` | **Lo primero que hay que abrir** (`INFORME.html`): todos los dominios en una página, con las tareas, las pruebas y un enlace a cada fuente. `PARA_LA_IA.md` es lo mismo, corto y con los correos tapados, para dárselo a un asistente; `para_la_ia.json` son los datos completos |
| `recomendaciones_<fecha>/` | Las mismas tareas para repartir: el Excel de tareas, una ficha por acción, un fichero por equipo, `PERSONAS_A_AVISAR.md` y las guías generales |
| `inventario_unificado_<fecha>/` | Inventario de todos los dominios por máquina, `puertos_servicios`, higiene y mapa DNS conjuntos |
| `vigilancia_<fecha>/`, `diario_<fecha>/`, `correos_<fecha>/`, `incidente_<fecha>/` | Lo de cada modo |

`outputs/ULTIMO_INFORME.html` abre siempre el informe más reciente.

Los informes solo enlazan a sitios conocidos (la lista está en `scripts/modules/enlaces.py`). La dirección de un volcado, un
foro o la web de un atacante se queda en texto, para que nadie llegue ahí con un clic.

En la raíz de `outputs/` quedan `intel.db` (memoria entre escaneos), `hallazgos.json` y `tiempos.json` (duración de cada
fase). Todo se escribe con permisos solo para el propietario.

### Seguimiento de los hallazgos

Cada recomendación tiene un estado en `outputs/hallazgos.json`: **abierto**, **en curso** (alguien está en ello; sigue en la
lista), **aceptado** (con motivo y fecha de caducidad; al vencer se reabre), **falso positivo** (con motivo; no caduca y solo
vuelve si aparece algo distinto) o **resuelto**. El escaneo solo da algo por resuelto si ese día volvió a comprobar la fuente que lo
vio. Si lo vieron varias fuentes o está en varios dominios, se sigue cada parte: la que hoy no se ha mirado queda «en parte
sin comprobar» y no se cierra hasta mirarla. Lo aceptado también vuelve a la lista si empeora: sube la gravedad, se acorta el
plazo, empieza a explotarse, se confirma o afecta a más nombres. Que un día no se vea no gasta la
aceptación: si reaparece igual, sigue aceptado. Ocultar la versión de un programa no cierra su ficha.

La fecha límite se fija al encargar la tarea. Si el plazo se acorta (un certificado que se acerca a su fecha, un fallo que
empieza a explotarse), el nuevo cuenta desde ese día y nunca pasa de la fecha que ya tenía.

El aviso a una persona (`credencial:…`) que se cierra a mano no vuelve a salir por la misma alarma, aunque siga abierta en la
fuente. Vuelve si aparece una alarma nueva suya o un equipo infectado.

Se puede editar a mano (`estado`, `motivo`, `caduca` en DD-MM-AAAA, `responsable`, `nota`, `tique`) o por consola. Si una
entrada queda mal escrita, se avisa y se siguen usando las demás; la que no se puede leer pasa a `apartados`:

```bash
python -m scripts.modules.hallazgos listar
python -m scripts.modules.hallazgos asignar "puerto:203.0.113.5" --a "Ana"
python -m scripts.modules.hallazgos en-curso "puerto:203.0.113.5" --a "Ana"
python -m scripts.modules.hallazgos anotar "puerto:203.0.113.5" --nota "cambio pedido para el jueves"
python -m scripts.modules.hallazgos falso-positivo "puerto:203.0.113.5" --motivo "es un señuelo"
python -m scripts.modules.hallazgos aceptar "puerto:203.0.113.5" --motivo "acceso del proveedor" --hasta 31-03-2027
python -m scripts.modules.hallazgos cerrar  "puerto:203.0.113.5" --motivo "regla retirada"
python -m scripts.modules.hallazgos reabrir "puerto:203.0.113.5"
python -m scripts.modules.hallazgos evolucion      # abiertos, nuevos y resueltos por fecha
```

La carpeta de recomendaciones trae la evolución por fechas en cuanto hay dos escaneos de días distintos, y los Excel,
el estado, el responsable y el comentario de cada tarea. Los Excel solo los enseñan: se cambian en `hallazgos.json`.

### Cuándo se propone borrar un nombre

Un nombre sobra si su balanceador contesta lo mismo que a uno inventado, en la raíz y en `/robots.txt`, y no hay nada en contra
(otro puerto abierto, otro registro que dependa de él, el código). La segunda prueba separa los nombres sin dar de alta de las
API, que tampoco sirven web en la raíz. Un 403 o un 404 no retira el nombre: sigue en la lista hasta que se borra del DNS.

Un `www.` que da error mientras la misma dirección sin `www.` funciona no va a borrar, sino a arreglar: hay que redirigirlo o
retirarlo. Algún navegador salta solo a la buena, así que conviene comprobarlo con `curl`.

### El Excel de tareas

`recomendaciones_<fecha>/TAREAS_SISTEMAS_Y_DESARROLLO_<fecha>.xlsx` es para repartir el trabajo:

- **Resumen**: cuántas tareas tiene cada equipo y por dónde empezar.
- **Sistemas** y **Desarrollo**: una fila por tarea, con prioridad, qué hacer, fecha límite, estado y responsable.
- **Limpieza de DNS**: los nombres para quitar o revisar, con el motivo, qué comprobar antes, a dónde apuntan y dónde están alojados; lista para quien lleve el DNS.
- **Alojamiento**: cada máquina, balanceador o servicio, con los nombres que tiene.
- **Mapa DNS** y **Certificados**: todos los nombres y todos los certificados, para buscar y filtrar. Lo que toca con cada certificado:
  - *Renovar*: ha caducado o le queda poco, y no hay otro nuevo.
  - *Instalar el certificado nuevo*: ya hay uno renovado en otros servidores y en este no se cambió.
  - *Poner otro certificado*: el servidor entrega el de otro nombre; renovarlo no lo arregla.
  - *Completar el certificado*: es válido, pero el servidor no entrega el intermedio.
- **Detalle**: una fila por cada máquina, nombre o fichero que hay que tocar.
- **Vulnerabilidades**: los fallos de los programas antiguos y a qué versión subir.
- **Paso a paso**: cómo comprobar, arreglar y dar por hecha cada tarea.

La versión a la que subir sale de [endoflife.date](https://endoflife.date). Solo se le pide la ficha pública del programa por su
nombre (`nginx`), nunca la versión vista ni la máquina; se guarda tres días. Si no contesta o no conoce el programa, el Excel dice
«una versión con soporte».

Los plazos (HOY, ESTA SEMANA, ESTE MES, CUANDO SE PUEDA) dependen de la gravedad. Los certificados avisan a 45 días, pasan a
ESTA SEMANA a 21 y a HOY a 7.

### Qué ha cambiado

Cada sección se compara con el último escaneo **de otro día** en el que esa sección se comprobó. Repetir el escaneo no borra
los cambios de la semana, y uno sin dark web no convierte todo en «nuevo» al siguiente. Si no hay con qué comparar, se dice.
Si la comparación del inventario falla, esa pasada no queda como referencia y la ejecución termina con código 1.

### Regenerar sin volver a escanear

`main.py` lo hace solo al terminar. A mano, por ejemplo para otro día:

```bash
python scripts/recomendaciones.py --fecha 01-02-2026                      # carpeta de recomendaciones
python scripts/recomendaciones.py --fecha 01-02-2026 --destino /tmp/prueba  # sin tocar hallazgos.json
python scripts/inventario_unificado.py --fecha 01-02-2026                 # --sin-internetdb para no usar la red
python scripts/resumen_dns.py --fecha 01-02-2026
```

### Barrido profundo con nmap

El barrido propio mira 79 puertos TCP y no distingue «cerrado» de «filtrado». Para una foto a fondo, el inventario unificado
deja la lista de máquinas propias y lee cualquier XML de nmap que encuentre en `outputs/nmap_<dd-mm-aaaa>/`:

```bash
F=01-02-2026
mkdir -p outputs/nmap_$F
sudo nmap -sS -p- -sV --max-rate 200 -iL outputs/inventario_unificado_$F/maquinas_a_escanear.txt -oX outputs/nmap_$F/tcp.xml
python scripts/inventario_unificado.py --fecha $F
```

Si hay un WAF delante, conviene un ritmo bajo y avisar antes al equipo de red. Un nmap de otro día se aprovecha con su fecha.

---

## Lista de vigilancia e incidentes

El escaneo responde a «qué hay ahí fuera sobre `ejemplo.com`». En un incidente la pregunta es si aparece **algo concreto**:
el nombre de la herramienta de ataque, un correo, una IP, una huella TLS.

```bash
cp vigilancia.example.json vigilancia.json      # está fuera del repositorio
python main.py --solo-vigilancia --tor
```

| Clave del fichero | Qué es |
|---|---|
| `terminos`, `correos`, `usuarios`, `ips`, `ja3`, `dominios` | Lo que se busca |
| `contexto_obligatorio` | Para un término que también es una palabra corriente: sin una de esas palabras al lado, es una mención suelta |
| `descartar` | Resultados ya revisados que no interesan (canal, dirección...), con motivo y fecha |
| `nombre`, `desde`, `contexto` | Texto para el informe |

Si `vigilancia.json` existe, cualquier escaneo con dark web la ejecuta una vez. Se busca en Telegram, buscadores .onion,
foros, pastes, GitHub, urlscan, IntelX (solo correos, dominios, IP y otros identificadores: no admite palabras), leak sites
e infostealers. Las IP se enriquecen con AbuseIPDB, IPinfo, OTX e InternetDB, y las JA3 con la lista de abuse.ch.

Las coincidencias se reparten en cuatro clases:

| Clase | Qué es |
|---|---|
| **propia** | Verificada y sobre nosotros |
| **pista** | Sin verificar, pero con motivo para abrirla |
| **mención** | El nombre sale sin nada que lo relacione con nosotros ni con un ataque |
| **actor** | Sobre los atacantes: dónde se citan sus IP y huellas |

Cada una lleva un grado de A a D según cuántas fuentes independientes la sostienen, y la fecha en que se vio por primera vez.
El informe dice también qué términos se buscaron sin resultado y cuáles no se llegaron a buscar.

Si solo falló una parte, no hace falta repetirlo todo: `--reintentar` relanza las fuentes que quedaron a medias y
`--fuentes foros,telegram` las que se indiquen; el resto se conserva de la última pasada del día. `--sin-cache` vuelve a
preguntar a todas y gasta cuota.

**Rastro de una identidad.** Los correos y alias vigilados se buscan en Gravatar, GitHub y otros servicios con API pública,
nunca en formularios de registro o de recuperación, que avisarían al titular. `VIGILANCIA_IDENTIDAD=0` lo desactiva.

**Informe del incidente.** `python scripts/informe_incidente.py` reúne lo del día en `outputs/incidente_<fecha>/`: qué se ha
encontrado, qué no, qué no se pudo buscar y a quién avisar. No busca nada nuevo.

### Pasada diaria

`--diario` mira en unos minutos lo que cambia de un día para otro: la lista de vigilancia, infostealers por punto de acceso,
Telegram y la reputación de las IP propias. No mira nombres, puertos, certificados ni CVE.

```cron
30 7 * * * cd /ruta/OSINT-Unredacted && mkdir -p outputs && venv/bin/python main.py --diario --tor -f targets.txt >> outputs/diario.log 2>&1
```

Sale con **0** si no hay novedades, **10** si las hay y **20** si no las hay pero algo quedó sin comprobar, como un dominio mal escrito en la lista. Escribe
`outputs/diario_<fecha>/`, con `NOVEDADES.txt` solo si hay algo.

### Comprobar una lista de correos

```bash
python main.py --emails-file cuentas.csv --fecha-corte 15/01/2026 --tor
```

Admite un CSV o un correo por línea; de un CSV solo se queda con el correo y los datos de la cuenta, nunca con contraseñas. Por cada uno dice si está comprometido, por qué (equipo infectado, credencial publicada
o brecha de un tercero), desde cuándo y si es anterior a la fecha de corte. «Sin concluir» no es «limpio»: alguna fuente no
contestó para ese correo. Con cabecera se mira la columna `correo`, `email`, `e-mail`, `mail` o `correo electrónico`. Escribe `outputs/correos_<fecha>/`.

Las personas afectadas salen en una sola lista, `PERSONAS_A_AVISAR.md`, con un mensaje listo para enviar. Solo se puede
comprobar a quien la herramienta conoce: para cubrir a toda la plantilla, ponla en `MONITOR_EMAILS`. Las fuentes gratuitas
dicen cuántos **clientes** tienen robadas las credenciales y en qué dirección, pero no quiénes son.

### Leer el código de la organización

```bash
python scripts/leer_codigo_org.py                 # cada semana: solo relee lo que ha cambiado
python scripts/leer_codigo_org.py --historial     # cada mes: secretos en commits antiguos
```

Necesita `GITHUB_TOKEN` (de solo lectura) y `GITHUB_ORG`. Saca nombres de host, versiones fijadas, certificados con su clave
al lado, dónde hay credenciales (tipo, fichero y línea; **nunca el valor**) y dominios propios que no se vigilan. Lo guarda
en `dns_zones/.codigo_org.json`, que usan los escaneos siguientes. Busca los dominios de `targets.txt` y `DOMINIOS_PROPIOS`, o
los de `--dominios a,b`.

| Opción | Para qué |
|---|---|
| `--repos a,b` | Solo esos repositorios |
| `--completo` | Releer también lo que no ha cambiado |
| `--olvidar a,b` | Quitar del resumen repositorios que ya no existen |
| `--historial-modo` | `gitleaks` (clona en una carpeta temporal), `api` o `auto`. Solo habla con GitHub y no prueba ningún secreto |
| `--historial-commits N` | En modo `api`, cuántos commits se miran por repositorio (300) |
| `--max-minutos N` | Tope de tiempo de cada parte |

Con `CODIGO_ORG_AUTO=1` la lectura incremental se lanza sola al empezar un escaneo.

---

## Configuración

Todo va en `.env`, guardado en UTF-8. También lo leen los programas de `scripts/` cuando se lanzan a mano. [.env.example](../.env.example) es la referencia: dónde conseguir cada clave, qué cuesta y todos los ajustes
con su valor por defecto. Nada es obligatorio.

**Si se actualiza desde una versión anterior**, conviene quitar del `.env` los presupuestos y topes que no se hayan cambiado a
propósito: lo que está escrito ahí manda sobre los valores nuevos del código.

**Lo propio de cada organización** (puertos de sus servicios, palabras de su sector y piezas con las que nombra sus máquinas) va
en `ajustes_locales.json`, que se suma a los catálogos generales y no se sube al repositorio. El formato está en
[ajustes_locales.example.json](../ajustes_locales.example.json).

**Una pista de las contraseñas filtradas.** De serie, toda contraseña encontrada se tapa entera. Con `"pista_contrasena": true` en
`ajustes_locales.json`, los informes que lee Seguridad dicen además en qué página se usaba, si la fuente la da, y enseñan un trozo:
`Ve••••••6 (9 caracteres)`. Sirve para que el dueño de la cuenta reconozca si es la suya.

- **Cuánto enseña.** Las dos primeras letras y la última; con ocho caracteres, solo las dos primeras; con menos, solo la primera.
  Nunca más de un tercio. SOCRadar ya las manda a medias (`a****z`): salen así, también sin pasar de un tercio.
- **De quién.** Solo de cuentas propias: un correo de un dominio propio o vigilado, o la contraseña de una página de esos dominios.
  De las demás que salgan en el mismo volcado, nunca. Si no se sabe con certeza de quién es, no hay pista.
- **Qué formatos lee.** Una línea que sea solo `correo:contraseña`, con la dirección delante o detrás; una ficha de líneas `campo: valor` con una
  sola cuenta y una sola contraseña; un objeto JSON con las dos cosas; la recopilación de 2021, y los registros y alarmas de SOCRadar. En una frase,
  en una lista con la contraseña delante, en el resumen de un buscador o en un texto cortado no la hay, aunque la contraseña esté.
- **Dónde sale.** En `INFORME.html`, el informe de cada dominio, el diario (`diario_<fecha>/`) y los de vigilancia, correos e incidente. No sale en el Excel de
  tareas, en los ficheros para una IA, en los avisos ni en la consola. Los JSON de resultados de cada pasada sí la llevan, porque de ahí se rehacen los informes.
- **Qué hacer con ella.** No hay que probar la contraseña entrando en la cuenta. Se pregunta al dueño si la reconoce o se mira si la
  cambió después de la filtración. Ante la duda, se cambia.

Lo que ya estaba guardado de antes no tiene pista hasta que se vuelva a buscar. Al apagar la opción deja de enseñarse en los informes nuevos, pero
los ficheros ya escritos no cambian: hay que borrarlos a mano. En la carpeta de resultados también la guardan `.vigilancia_cache.json`, la carpeta
`.socradar_cache/` y, si un escaneo se cortó, el `.recogido.json` de su carpeta. El programa ya no la enseña al leerlos, pero sigue escrita en ellos.
Se pueden borrar: la siguiente pasada vuelve a preguntar. Lo pagado en SOCRadar se pierde hasta que se consulte otra vez con `--socradar-credits`.

Las claves gratuitas que más aportan son Shodan, VirusTotal, AbuseIPDB, OTX, urlscan, DNSdumpster y NVD. De las de pago, la de
HIBP (Core 1, 4,39 USD al mes con pago anual) da los correos filtrados de un dominio verificado.

---

## Problemas frecuentes

| Síntoma | Causa o solución |
|---|---|
| `ModuleNotFoundError` | No está activado el entorno: `source venv/bin/activate` |
| Código 4, «otra ejecución en marcha» | Hay otro escaneo sobre la misma carpeta. El cerrojo se libera solo al terminar |
| Código 3 | `python -m scripts.modules.salud` dice qué falta |
| Un escaneo se cortó a medias | `python main.py --reanudar outputs/<carpeta>` en las 24 horas siguientes |
| Detección de tecnologías sin comprobar | Docker parado o wappalyzer-next sin construir |
| Tor no contesta | Comprobar que escucha en `127.0.0.1:9050` (`nc -z 127.0.0.1 9050`) |
| Censys da 403 | El plan gratuito no permite buscar por API |
| LeakCheck da 403 | La búsqueda por dominio exige plan de pago |
| Shodan con pocos datos | Con el plan gratuito se usa InternetDB. Si no hay nada, es que no conoce esa IP |
| Los CVE tardan mucho | Falta `NVD_API_KEY` |
| Registros DNS vacíos | La red bloquea la salida por el puerto 53 |
| `git commit` bloqueado | Falta `.privado.txt` o hay un dato interno. Ver [docs/OPERACION.md](OPERACION.md#hooks-de-git) |

---

## Desarrollo

```bash
python scripts/pruebas.py              # todas; no usan red, Tor ni claves
python scripts/pruebas.py informes     # solo un fichero
```

La integración continua pasa lo mismo en Python 3.11, 3.12 y 3.14, busca secretos en el repositorio y revisa las dependencias.

| Dónde | Qué hay |
|---|---|
| `main.py`, `scripts/modules/argumentos.py` | Orden de las fases y opciones |
| `scripts/modules/estado.py` | Cómo se representa «comprobado», «en parte» y «sin comprobar». Lo usan todos |
| `scripts/modules/discovery.py`, `dns_async.py`, `dns_zone.py`, `correo_dns.py`, `dominios_parecidos.py`, `wordlists.py` | Descubrimiento y DNS |
| `scripts/modules/asset_inventory.py`, `entornos.py`, `certificados.py`, `riesgo_activos.py`, `hosting.py`, `nmap_import.py`, `dns_hygiene.py`, `mapa_dns.py` | Inventario e higiene |
| `scripts/modules/threat_intel.py`, `shodan_intel.py`, `netlas_intel.py`, `bevigil.py`, `socradar.py` | Reputación y plataformas |
| `scripts/modules/fingerprint.py`, `cve_exploit.py`, `incibe.py` | Tecnologías y CVE |
| `scripts/modules/exposure.py`, `darkweb_sources.py`, `menciones.py`, `pastes.py`, `telegram_web.py`, `darkweb_forums.py`, `darkweb_monitor.py`, `telegram_mtproto.py`, `pivot.py`, `ioc_extractor.py` | Exposición y dark web |
| `scripts/modules/vigilancia.py`, `vigilancia_clases.py`, `vigilancia_ip.py`, `vigilancia_cache.py`, `vigilancia_texto.py`, `fase_vigilancia.py`, `diario.py`, `comprobar_correos.py`, `identidad.py`, `personas.py`, `pista_contrasena.py`, `rotacion.py` | Vigilancia y correos |
| `scripts/modules/github_org.py`, `codigo_org.py` | Código de la organización |
| `scripts/modules/diffing.py`, `cambios_amenazas.py`, `intel_store.py`, `entities.py` | Memoria y cambios |
| `scripts/modules/recomendaciones.py`, `guias.py`, `cobertura_fuentes.py`, `recomendaciones_texto.py`, `hallazgos.py`, `informe_unico.py`, `enlaces.py`, `report.py`, `report_util.py`, `informe_bloques.py`, `ui.py` | Recomendaciones e informes |
| `scripts/modules/arranque.py`, `salud.py`, `diagnostics.py`, `avisos.py`, `tiempos.py` | Operación |
| `scripts/hooks/`, `.github/workflows/` | Hooks de git e integración continua |

El diseño a largo plazo está en [docs/ARQUITECTURA_CTI.md](ARQUITECTURA_CTI.md).
