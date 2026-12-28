"""Qué hacer con cada tipo de hallazgo: a quién le toca, por qué importa, cómo se comprueba y cuándo está cerrado."""
from typing import Dict


EQUIPOS = ("Seguridad", "Sistemas", "Desarrollo", "Operador de la herramienta")
PLAZOS = ("HOY", "ESTA SEMANA", "ESTE MES", "CUANDO SE PUEDA")

# ============================================================
# Catálogo de guías (genéricas: valen para cualquier organización)
# ============================================================
GUIAS: Dict[str, Dict] = {
    "ip_atacante": {
        "titulo": "Una máquina propia aparece denunciada como origen de ataques",
        "equipo": "Sistemas", "apoyo": "Seguridad", "plazo": "HOY",
        "por_que": "Terceros sin relación entre sí han registrado ataques que salen de una IP "
                   "nuestra. Un servidor normal no ataca a nadie: lo más probable es que alguien "
                   "haya entrado y lo use para escanear o atacar a otros. Mientras dure, la IP "
                   "acaba en listas negras (correo rechazado, bloqueos de clientes) y todo lo que "
                   "guarde la máquina debe darse por expuesto.",
        "verificar": [
            "Hacer una instantánea del disco ANTES de tocar nada (panel del proveedor). Reiniciar o limpiar primero destruye la evidencia.",
            "Conexiones salientes y procesos: `ss -tupn`, `ps auxf`, `lsof -i`. Buscar procesos del usuario web (www-data, apache, nginx, psacln) que abran conexiones hacia fuera.",
            "Tareas programadas de TODOS los usuarios: `for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u $u 2>/dev/null; done`, más /etc/cron.* y `systemctl list-timers`.",
            "Ficheros web modificados en las últimas semanas: `find /var/www -type f -name '*.php' -mtime -30 -ls` (ajustar la ruta). Fijarse en nombres aleatorios y en directorios de subidas.",
            "Cuentas que nadie reconozca: administradores del gestor de contenidos, usuarios del panel de hosting, claves en ~/.ssh/authorized_keys.",
            "Registros de acceso del servidor web y del panel alrededor de las horas de las denuncias (están en la evidencia, en UTC).",
            "Preguntar al responsable de la máquina: ¿qué servicio corre ahí y sigue en uso, o está en migración o retirada?",
            "Preguntar: ¿alguien lanza desde ella un escáner, un monitor, un simulador o una prueba de carga hacia Internet? ¿A qué horas? Compararlas con las de las denuncias. Que nadie de dentro ataque NO descarta la intrusión: una máquina comprometida ataca sola.",
            "Preguntar: ¿hubo despliegues, cambios o despliegues fallidos en los días de las denuncias?",
            "Preguntar: ¿qué credenciales guarda (base de datos, claves de API, clave SSH de despliegue) y a qué otros sistemas da acceso?",
            "Preguntar: ¿quién entra por SSH o por el panel, y se reconocen todos los accesos recientes?",
            "Preguntar: ¿tiene esa IP excepciones en otros sistemas (listas blancas, reglas del cortafuegos o del WAF, límites de peticiones)? Si la máquina está comprometida, el intruso hereda esa confianza.",
        ],
        "contener": [
            "Limitar el tráfico SALIENTE en el cortafuegos del proveedor a lo imprescindible (DNS, actualizaciones, las APIs que use la aplicación).",
            "Restringir el panel de administración y SSH a las IPs de la oficina o de la VPN.",
            "No apagar la máquina si se va a investigar: se pierde la memoria. Aislarla por red es mejor.",
        ],
        "corregir": [
            "Si se confirma la intrusión: reconstruir desde cero (imagen limpia + despliegue + datos desde una copia anterior al incidente). Limpiar a mano nunca garantiza que no quede una puerta trasera.",
            "Cambiar TODAS las credenciales que vivían en la máquina: base de datos, administradores de la aplicación, panel de hosting, claves de API y de envío de correo, claves SSH.",
            "Reemitir los certificados TLS cuya clave privada estuviera instalada allí (un comodín vale para todos los subdominios: hay que revocarlo y emitir otro).",
            "Actualizar sistema, gestor de contenidos, plugins y panel antes de volver a exponer el servicio.",
            "Valorar con el responsable de protección de datos si había datos personales: el plazo de notificación a la autoridad es de 72 horas desde que se confirma.",
        ],
        "cerrado_cuando": [
            "Se conoce la causa (o se ha descartado con evidencia) y está documentada.",
            "Pasan 7 días sin SUCESOS nuevos contra la IP (que alguien reenvíe la misma línea de registro no cuenta) y se ha pedido la retirada de las denuncias antiguas.",
        ],
    },
    "credencial_empleado": {
        "titulo": "Credenciales de un empleado publicadas",
        "equipo": "Seguridad", "apoyo": "Sistemas", "plazo": "HOY",
        "por_que": "El correo corporativo de una persona aparece con contraseña en una lista que "
                   "circula entre atacantes. Aunque la contraseña sea de otro servicio, se prueba "
                   "de forma automática contra el correo, la VPN y las aplicaciones de la empresa.",
        "verificar": [
            "Abrir la alarma en la plataforma que la detectó: da la fecha, la fuente y parte de la contraseña para que la persona la reconozca. No hace falta (ni conviene) buscar el volcado original.",
            "Preguntar a la persona si reconoce la contraseña y dónde la usa o la usó.",
            "Revisar los inicios de sesión de esa cuenta en el proveedor de identidad de los últimos 30 días: países, dispositivos y horas inusuales, reglas de reenvío de correo nuevas.",
        ],
        "contener": [
            "Forzar el cambio de contraseña y cerrar todas las sesiones abiertas de la cuenta.",
            "Comprobar que tiene doble factor activo; si no, activarlo hoy.",
        ],
        "corregir": [
            "Cambiar esa contraseña en cualquier otro sitio donde se reutilice (también personal).",
            "Si aparece más de una persona en poco tiempo: campaña breve de recordatorio y revisar que el doble factor sea obligatorio para todos.",
        ],
        "cerrado_cuando": [
            "Contraseña cambiada, sesiones cerradas, doble factor confirmado y sin accesos anómalos en el registro.",
        ],
    },
    "infostealer_empleados": {
        "titulo": "El equipo de un empleado está o estuvo infectado con un infostealer",
        "equipo": "Seguridad", "apoyo": "Sistemas", "plazo": "HOY",
        "por_que": "Un infostealer copia del navegador todas las contraseñas guardadas y las "
                   "cookies de sesión. Con las cookies se entra sin contraseña y sin doble factor. "
                   "Es el origen más habitual de las intrusiones con credenciales válidas.",
        "verificar": [
            "Identificar a la persona y el equipo (la fuente suele dar nombre del equipo, fecha de infección y URLs).",
            "Comprobar si es un equipo corporativo o personal usado para trabajar.",
        ],
        "contener": [
            "Cerrar todas las sesiones de esa persona y revocar tokens (correo, VPN, repositorios, nube).",
            "Aislar el equipo de la red hasta revisarlo.",
        ],
        "corregir": [
            "Reinstalar el equipo: un infostealer rara vez viene solo.",
            "Cambiar TODAS las contraseñas que estuvieran guardadas en ese navegador, empezando por las corporativas.",
            "Rotar claves de API o de nube que la persona tuviera en ficheros locales.",
        ],
        "cerrado_cuando": ["Equipo reinstalado, credenciales rotadas y sin accesos anómalos posteriores a la fecha de infección."],
    },
    "infostealer_clientes": {
        "titulo": "Clientes con las credenciales de nuestra aplicación robadas",
        "equipo": "Desarrollo", "apoyo": "Seguridad", "plazo": "ESTA SEMANA",
        "por_que": "No es una brecha nuestra: son usuarios cuyos equipos están infectados y de los "
                   "que se han copiado las contraseñas de nuestra web. Pero esas cuentas se pueden "
                   "usar ya, y si hay saldo, datos personales o medios de pago detrás, el fraude "
                   "se nos atribuirá a nosotros.",
        "verificar": [
            "Las fuentes gratuitas dan el NÚMERO de cuentas y las URLs afectadas, no los usuarios. Para saber quiénes son hace falta el plan de pago de la fuente o cruzar con inicios de sesión anómalos propios.",
            "Buscar en los registros de la aplicación inicios de sesión desde países o dispositivos nuevos en las cuentas con actividad reciente.",
        ],
        "contener": [
            "Si se identifican las cuentas: invalidar sus sesiones y forzar cambio de contraseña en el siguiente acceso.",
        ],
        "corregir": [
            "Ofrecer (o exigir en paneles de administración) doble factor.",
            "Avisar por correo al usuario cuando se inicia sesión desde un dispositivo nuevo.",
            "Limitar intentos de inicio de sesión por IP y por cuenta; detectar relleno de credenciales.",
            "Comprobar las contraseñas nuevas contra listas de contraseñas filtradas al registrarse o cambiarlas.",
            "Poner tiempo de caducidad razonable a las sesiones y atarlas al dispositivo.",
        ],
        "cerrado_cuando": ["Hay aviso de dispositivo nuevo y límite de intentos en producción; el número se sigue en cada escaneo."],
    },
    "software_vulnerable": {
        "titulo": "Software con vulnerabilidades conocidas expuesto a Internet",
        "equipo": "Sistemas", "apoyo": "Desarrollo", "plazo": "ESTE MES",
        "por_que": "La versión que anuncia el servidor tiene vulnerabilidades públicas. Los "
                   "atacantes buscan versiones concretas de forma automática: anunciar una versión "
                   "antigua es ponerse en la lista. Si alguna está en el catálogo de explotación "
                   "activa, el plazo es inmediato; si nadie la explota y no se sabe la versión exacta, lo primero "
                   "es mirar cuál es.",
        "verificar": [
            "Confirmar la versión real en la máquina (no fiarse solo de la cabecera): `nginx -v`, `apache2 -v`, `php -v`, versión del gestor de contenidos en su panel.",
            "Comprobar si el fallo aplica a NUESTRA configuración: muchos CVEs solo afectan si se usa un módulo o directiva concretos (está en la descripción de cada CVE).",
            "Si es una imagen de contenedor: localizar qué imagen base la trae y en cuántos despliegues se usa.",
        ],
        "contener": [
            "Si hay explotación activa o exploit público y no se puede actualizar hoy: aplicar la mitigación que indique el fabricante o restringir el acceso por IP mientras tanto.",
        ],
        "corregir": [
            "Actualizar a la última versión estable de la rama con soporte (no solo a la que corrige el CVE más grave).",
            "En contenedores: reconstruir con la imagen base actualizada y fijar una política de reconstrucción periódica.",
            "Ocultar la versión en las cabeceras (`server_tokens off;` en nginx, `ServerTokens Prod` en Apache, `expose_php = Off`). No arregla nada, pero deja de anunciarlo.",
            "Si el servicio ya no se usa: apagarlo y borrar su DNS en vez de parchearlo.",
        ],
        "cerrado_cuando": ["El siguiente escaneo ya no detecta la versión vulnerable en ninguno de los hosts listados."],
    },
    "puerto_expuesto": {
        "titulo": "Puerto que no debería estar abierto a Internet",
        "equipo": "Sistemas", "apoyo": "Seguridad", "plazo": "HOY",
        "por_que": "Una base de datos, un protocolo industrial o un panel de administración accesible desde "
                   "cualquier sitio se encuentra en minutos: hay buscadores que recorren Internet entero "
                   "apuntando qué responde en cada puerto. Muchos de estos servicios no piden contraseña o "
                   "arrastran fallos conocidos, y desde ellos se llega al resto de la red.",
        "verificar": [
            "Mirar en la evidencia si el servicio está CONFIRMADO (se le habló en su protocolo) o SUPUESTO (solo se sabe que el puerto está abierto; el nombre sale del número). Si es supuesto, el primer paso es averiguar qué escucha ahí: `ss -ltnp` en la máquina.",
            "Desde fuera de la oficina y de la VPN: `nc -vz IP PUERTO`. Desde dentro puede salir abierto porque la regla permite esa red.",
            "Buscar la regla que lo abre (security group, cortafuegos del proveedor, balanceador) y quién la pidió.",
            "Revisar en los registros del cortafuegos quién se ha conectado a ese puerto desde que está abierto.",
        ],
        "contener": [
            "Limitar el origen de la regla a las direcciones que lo necesiten (oficina, VPN, el proveedor concreto). Es un cambio de minutos y no requiere tocar el servicio.",
        ],
        "corregir": [
            "Cerrar el puerto a Internet y dar acceso por VPN o por un túnel. Si nadie lo usa, apagar el servicio.",
            "Si tiene que estar publicado (un servicio para terceros), exigir autenticación y cifrado, y dejarlo anotado como aceptado con su motivo y fecha de revisión.",
            "Poner la regla en el código de infraestructura para que no vuelva a abrirse a mano.",
        ],
        "cerrado_cuando": ["El siguiente barrido de puertos vuelve a mirar esa IP y el puerto ya no responde."],
    },
    "panel_expuesto": {
        "titulo": "Panel de administración o exposición crítica accesible desde Internet",
        "equipo": "Sistemas", "apoyo": "Desarrollo", "plazo": "ESTA SEMANA",
        "por_que": "La página de acceso de una herramienta interna no tiene por qué verla todo Internet: permite "
                   "probar contraseñas y, si la herramienta tiene un fallo conocido, entrar sin ellas.",
        "verificar": [
            "Abrir la dirección desde fuera de la VPN y comprobar qué se ve sin iniciar sesión.",
            "Confirmar con el dueño quién necesita entrar y desde dónde.",
        ],
        "contener": ["Restringir el acceso por IP o ponerlo detrás de la VPN."],
        "corregir": [
            "Publicarlo solo en la red interna; si tiene que ser externo, inicio de sesión único con doble factor.",
            "Mantener la herramienta actualizada y sin usuarios de fábrica.",
        ],
        "cerrado_cuando": ["Desde Internet la dirección ya no responde o exige la VPN, y el siguiente escaneo no lo lista."],
    },
    "fichero_expuesto": {
        "titulo": "Fichero con datos sensibles descargable desde Internet",
        "equipo": "Sistemas", "apoyo": "Desarrollo", "plazo": "HOY",
        "por_que": "Cualquiera puede bajarse ese fichero sin contraseña. Si es una configuración, una copia de seguridad o un "
                   "repositorio, dentro suele haber claves de bases de datos y de servicios. Hay programas que prueban esas "
                   "direcciones en todo Internet, así que hay que dar por hecho que alguien ya lo tiene.",
        "verificar": [
            "Abrir la dirección de la evidencia desde fuera de la red y ver si se descarga.",
            "Mirar qué claves, contraseñas o datos personales lleva dentro.",
            "Buscar en los registros del servidor quién lo ha descargado y desde cuándo está publicado.",
        ],
        "contener": [
            "Quitar el fichero de la carpeta pública, o bloquear esa dirección en el servidor, ahora mismo.",
            "Cambiar todas las claves y contraseñas que contenga: retirarlo no sirve a quien ya lo tiene.",
        ],
        "corregir": [
            "Sacar los ficheros de configuración y las copias de la carpeta que sirve la web, y bloquear por regla los que empiezan por punto.",
            "Si llevaba datos personales, avisar a quien lleve la protección de datos: puede haber plazo para notificarlo.",
            "Revisar el despliegue para que no vuelva a subirlo.",
        ],
        "cerrado_cuando": ["La dirección ya no lo entrega, las claves que contenía están cambiadas y se han revisado los accesos."],
    },
    "activo_en_riesgo": {
        "titulo": "Máquina con riesgo alto que hay que revisar",
        "equipo": "Sistemas", "apoyo": "Desarrollo", "plazo": "ESTA SEMANA",
        "por_que": "Por lo que se ve desde Internet, esta máquina junta señales de riesgo que ninguna otra tarea explica. "
                   "El motivo concreto está en la evidencia.",
        "verificar": [
            "Leer el motivo en la evidencia y comprobar en la propia máquina si es así.",
            "Confirmar con el dueño para qué sirve, qué entorno es y quién necesita entrar.",
        ],
        "contener": ["Si no tiene que verse desde Internet, limitar el acceso a la VPN o a las IP que la usan."],
        "corregir": ["Corregir lo que indica el motivo. Si es normal que esté así, anotarlo como aceptado con su motivo y una fecha de revisión."],
        "cerrado_cuando": ["El siguiente escaneo ya no la da por riesgo alto, o está aceptada con su motivo."],
    },
    "cert_por_caducar": {
        "titulo": "Certificado TLS a punto de caducar",
        "equipo": "Sistemas", "apoyo": "", "plazo": "ESTE MES",
        "por_que": "El día que caduque, todos los nombres que lo sirven darán aviso de seguridad y las "
                   "aplicaciones móviles e integraciones dejarán de conectar a la vez. Es la avería más fácil de "
                   "evitar: se sabe la fecha exacta.",
        "verificar": [
            "Ver si la renovación es automática y por qué no se ha hecho ya: los certificados ACME se renuevan a falta de unos 30 días.",
            "Localizar TODOS los sitios donde está instalado (la evidencia lista nombres e IP): un comodín suele estar en varios balanceadores y máquinas.",
        ],
        "contener": [],
        "corregir": [
            "Renovarlo e instalarlo en todos los sitios de la lista con la cadena completa («fullchain»).",
            "Si es un comodín instalado a mano, valorar pasarlo a certificados gestionados por el proveedor o a ACME.",
        ],
        "cerrado_cuando": ["El siguiente escaneo ve en todos los nombres un certificado con otra fecha de caducidad."],
    },
    "dominio_por_caducar": {
        "titulo": "El registro de un dominio propio está a punto de caducar",
        "equipo": "Sistemas", "apoyo": "", "plazo": "ESTE MES",
        "por_que": "Si el dominio se pierde se caen a la vez la web, el correo y las aplicaciones, y cualquiera "
                   "puede registrarlo y recibir el correo de la empresa.",
        "verificar": [
            "Entrar en el registrador y comprobar la fecha, que la renovación automática está activa y que la tarjeta no ha caducado.",
            "Comprobar que los avisos del registrador llegan a un buzón que alguien lee.",
        ],
        "contener": [],
        "corregir": ["Renovarlo por varios años y dejar activa la renovación automática y el bloqueo de transferencia."],
        "cerrado_cuando": ["El WHOIS muestra la fecha nueva."],
    },
    "cert_caducado": {
        "titulo": "Certificado TLS caducado en un servicio en uso",
        "equipo": "Sistemas", "apoyo": "", "plazo": "ESTA SEMANA",
        "por_que": "El navegador muestra un aviso de seguridad y las integraciones entre sistemas "
                   "fallan. Además acostumbra a los usuarios a saltarse avisos, que es justo lo "
                   "que necesita quien quiera suplantar el servicio.",
        "verificar": [
            "`echo | openssl s_client -connect HOST:443 -servername HOST 2>/dev/null | openssl x509 -noout -subject -enddate`.",
            "Ver si es un certificado propio del host o un comodín instalado en varias máquinas: un comodín renovado hay que instalarlo en TODAS.",
        ],
        "contener": [],
        "corregir": [
            "Instalar el certificado vigente (si el comodín ya se renovó, suele bastar con copiarlo a la máquina que quedó atrás y recargar el servidor).",
            "Los nombres que la evidencia marca como NO CUBIERTOS no se arreglan renovando ese certificado: necesitan uno que incluya su nombre.",
            "Automatizar la renovación (ACME) o apuntar la fecha con aviso a 30 días.",
            "Si el nombre ya no se usa: borrar el registro DNS en vez de renovar.",
        ],
        "cerrado_cuando": ["El host sirve un certificado válido y el escaneo deja de listarlo."],
    },
    "cert_cadena": {
        "titulo": "Certificado TLS mal instalado (cadena incompleta o nombre que no coincide)",
        "equipo": "Sistemas", "apoyo": "", "plazo": "ESTE MES",
        "por_que": "La fecha no es el problema: el servidor no envía el certificado intermedio, sirve uno que no "
                   "cubre ese nombre o uno que no ha emitido ninguna autoridad reconocida. Unos navegadores lo arreglan solos y otros "
                   "clientes (aplicaciones móviles, integraciones, monitores) lo rechazan.",
        "verificar": [
            "`openssl s_client -connect HOST:443 -servername HOST` y mirar «Verify return code»: 21 = falta el intermedio; 62 o «hostname mismatch» = el nombre no está en el certificado; 18 o 19 = autofirmado.",
        ],
        "contener": [],
        "corregir": [
            "Cadena incompleta: no hace falta renovarlo. Instalar el fichero «fullchain» (certificado + intermedios), no solo el certificado; en Plesk, rellenar la casilla «Certificado CA».",
            "Nombre que no coincide: emitir un certificado que incluya ese nombre, o corregir a qué servicio apunta el DNS.",
            "Autofirmado o de una autoridad desconocida: cambiarlo por uno de una autoridad reconocida (Let's Encrypt es gratis).",
            "La conexión segura no llega a establecerse: revisar en el servidor qué versiones de TLS y qué certificado tiene puestos para ese nombre.",
        ],
        "cerrado_cuando": ["`openssl s_client` devuelve «Verify return code: 0 (ok)» para el nombre."],
    },
    "dns_borrar": {
        "titulo": "Registros DNS muertos que hay que borrar",
        "equipo": "Sistemas", "apoyo": "", "plazo": "ESTE MES",
        "por_que": "Un nombre que apunta a un recurso que ya no existe es deuda y, según el caso, "
                   "riesgo: si apunta a un servicio externo dado de baja, otra persona puede "
                   "registrarlo y servir contenido bajo nuestro dominio (secuestro de subdominio).",
        "verificar": [
            "`dig +short NOMBRE` y comprobar el destino.",
            "Buscar el nombre en la configuración de balanceadores y en los repositorios de infraestructura antes de borrar.",
            "Los marcados como «seguro» apuntan a un destino que ya no existe; los «probables» conviene confirmarlos con el equipo dueño.",
        ],
        "contener": ["Si es un CNAME hacia un servicio de terceros dado de baja y registrable: borrarlo hoy, no esperar."],
        "corregir": [
            "Borrar el registro en la zona DNS (y en el código de infraestructura si está declarado allí).",
            "Añadir al proceso de baja de un servicio el paso «borrar su DNS».",
        ],
        "cerrado_cuando": ["El nombre da NXDOMAIN y desaparece de la lista en el siguiente escaneo."],
    },
    "www_sin_destino": {
        "titulo": "Un nombre con www que no lleva a la web",
        "equipo": "Sistemas", "apoyo": "", "plazo": "ESTE MES",
        "por_que": "La web funciona sin las www, pero con ellas da error. Quien la escriba así, o la tenga guardada, "
                   "verá un aviso de seguridad o una página de error.",
        "verificar": ["`curl -sI https://NOMBRE` da error de certificado o un 403/404, y sin «www.» funciona. En el navegador puede "
                      "parecer que va bien: alguno salta solo a la dirección buena."],
        "contener": [],
        "corregir": [
            "Si se quiere mantener: dar de alta el nombre en el balanceador con una redirección 301 a la web, y un certificado que lo "
            "incluya (un comodín *.ejemplo.com no cubre www.app.ejemplo.com).",
            "Si no se usa: borrar el registro DNS.",
        ],
        "cerrado_cuando": ["`curl -sI https://NOMBRE` devuelve un 301 a la web buena sin error de certificado, o el nombre da NXDOMAIN."],
    },
    "ip_privada_dns": {
        "titulo": "El DNS público publica direcciones de la red interna",
        "equipo": "Sistemas", "apoyo": "", "plazo": "ESTE MES",
        "por_que": "No funciona desde fuera y enseña a cualquiera cómo está numerada la red "
                   "interna y qué servicios existen en ella.",
        "verificar": ["`dig +short NOMBRE` devuelve una dirección 10.x, 172.16-31.x o 192.168.x."],
        "contener": [],
        "corregir": ["Mover el registro a una zona DNS privada (interna) o borrarlo de la pública."],
        "cerrado_cuando": ["El nombre ya no resuelve desde Internet."],
    },
    "servicio_caido": {
        "titulo": "Servicio publicado que devuelve error",
        "equipo": "Desarrollo", "apoyo": "Sistemas", "plazo": "ESTA SEMANA",
        "por_que": "El nombre existe y llega a nuestra infraestructura, pero la aplicación responde "
                   "con un error de servidor. O hay clientes afectados, o es un servicio abandonado "
                   "que sigue publicado.",
        "verificar": [
            "`curl -sI https://NOMBRE` y leer el código y el cuerpo del error.",
            "Confirmar con el dueño del servicio si debe estar en marcha.",
        ],
        "contener": [],
        "corregir": [
            "Si debe funcionar: revisar el despliegue y los registros de la aplicación.",
            "Si ya no se usa: retirar el despliegue y borrar el DNS.",
        ],
        "cerrado_cuando": ["Responde correctamente o el nombre se ha dado de baja."],
    },
    "leaksite": {
        "titulo": "La organización aparece en el sitio de filtraciones de un grupo de ransomware",
        "equipo": "Seguridad", "apoyo": "Sistemas", "plazo": "HOY",
        "por_que": "Si es cierto, alguien afirma tener datos nuestros y va a publicarlos. Si no lo "
                   "es (coincidencia de nombre, mención de un tercero), hay que descartarlo con "
                   "evidencia antes de que llegue por otro lado.",
        "verificar": [
            "Leer el contexto de la mención en el informe: ¿habla de nosotros o es otra empresa con nombre parecido, o un proveedor que nos nombra?",
            "Contrastar en una segunda fuente de seguimiento de víctimas de ransomware.",
            "Preguntar a Sistemas por señales compatibles: cifrados, cuentas nuevas, salida de datos inusual.",
        ],
        "contener": ["Si es verosímil: activar el plan de respuesta a incidentes y avisar a dirección; no negociar ni contactar por cuenta propia."],
        "corregir": ["Lo que determine la investigación: alcance, vector de entrada, notificaciones legales."],
        "cerrado_cuando": ["Descartado con evidencia, o incidente gestionado y cerrado formalmente."],
    },
    "incidente_externo": {
        "titulo": "Alarmas abiertas en la plataforma de inteligencia externa",
        "equipo": "Seguridad", "apoyo": "", "plazo": "ESTA SEMANA",
        "por_que": "La plataforma ha detectado algo que nos nombra y nadie lo ha revisado: las "
                   "alarmas siguen abiertas. Una alarma sin dueño no protege de nada.",
        "verificar": ["Abrir cada alarma en la plataforma, leer la evidencia y decidir: cierta, falso positivo o ya resuelta."],
        "contener": [],
        "corregir": ["Actuar sobre las ciertas (hay guía para credenciales y para DNS) y CERRAR en la plataforma las revisadas, con una nota de lo hecho."],
        "cerrado_cuando": ["No quedan alarmas abiertas sin revisar."],
    },
    "subdominio_nuevo": {
        "titulo": "Nombres nuevos en nuestro dominio",
        "equipo": "Sistemas", "apoyo": "", "plazo": "ESTE MES",
        "por_que": "Lo normal es que sea un despliegue legítimo. Pero un nombre que nadie reconoce "
                   "puede ser un entorno de pruebas publicado por error o un registro creado por "
                   "alguien que no debía.",
        "verificar": ["Confirmar quién lo creó y para qué; comprobar a qué IP apunta y qué responde."],
        "contener": [],
        "corregir": ["Si es legítimo: darlo de alta en el inventario con su dueño y entorno. Si no: borrarlo."],
        "cerrado_cuando": ["Cada nombre nuevo tiene dueño conocido."],
    },
    "ip_sin_declarar": {
        "titulo": "Máquinas propias que no están en el inventario de infraestructura",
        "equipo": "Sistemas", "apoyo": "", "plazo": "CUANDO SE PUEDA",
        "por_que": "Sirven certificados de nuestro dominio pero no figuran en la lista de "
                   "infraestructura conocida: nadie las vigila, las parchea ni sabría decir de "
                   "quién son si un día dan problemas.",
        "verificar": ["Identificar en la consola de la nube a qué proyecto y a quién pertenece cada IP."],
        "contener": [],
        "corregir": ["Añadirlas a `infra_conocida.json` con nombre, entorno y tipo, o darlas de baja si sobran."],
        "cerrado_cuando": ["El apartado «IPs sin declarar» sale vacío."],
    },
    "clave_privada_en_codigo": {
        "titulo": "La clave privada de un certificado en uso está subida al repositorio de código",
        "equipo": "Sistemas", "apoyo": "Desarrollo", "plazo": "HOY",
        "por_que": "Quien tenga la clave privada de un certificado puede hacerse pasar por cualquiera de "
                   "los nombres que cubre y descifrar el tráfico que intercepte. En un repositorio la clave "
                   "la tiene todo el que pueda leerlo, hoy y en el pasado: cada persona del equipo, cada "
                   "portátil con una copia, cada sistema de integración y cada token que se haya filtrado. "
                   "Borrar el fichero no la retira: sigue en el historial de git.",
        "verificar": [
            "Comprobar que el certificado del repositorio es el que se sirve: comparar la huella de `openssl x509 -in FICHERO -noout -fingerprint -sha256` con la de `openssl s_client -connect HOST:443 -servername HOST </dev/null | openssl x509 -noout -fingerprint -sha256`.",
            "Listar quién tiene o ha tenido acceso de lectura al repositorio (miembros, colaboradores externos, aplicaciones y tokens).",
            "`git log --follow -- RUTA` para saber desde cuándo está la clave en el historial.",
        ],
        "contener": [
            "Dar la clave por comprometida: no hace falta demostrar que alguien la ha usado.",
        ],
        "corregir": [
            "Emitir un certificado NUEVO con una clave nueva generada fuera del repositorio, instalarlo en todos los frontales y REVOCAR el anterior en la autoridad de certificación.",
            "Sacar los certificados del código: guardarlos en el gestor de secretos de la nube (o en secretos de Kubernetes) y montarlos en el despliegue. En balanceadores gestionados, usar certificados gestionados por el proveedor.",
            "Borrar las claves del repositorio y añadir `*.key`, `*.pem` y `.env*` al `.gitignore`. Limpiar el historial solo tiene sentido DESPUÉS de rotar: lo que importa es que la clave vieja ya no valga.",
            "Activar la detección de secretos del repositorio (secret scanning / push protection) para que no vuelva a entrar.",
        ],
        "cerrado_cuando": [
            "Los hosts sirven un certificado con otra huella, el anterior figura como revocado y el siguiente escaneo no encuentra claves privadas de certificados vigentes en el código.",
        ],
    },
    "secretos_en_codigo": {
        "titulo": "Credenciales y ficheros sensibles subidos al repositorio de código",
        "equipo": "Desarrollo", "apoyo": "Sistemas", "plazo": "ESTA SEMANA",
        "por_que": "Una clave en el código la conoce todo el que pueda leer el repositorio y se queda en el "
                   "historial para siempre. Las claves de nube (AWS, cuentas de servicio) son las que más "
                   "se explotan: con una se puede leer almacenamiento, enviar correo o levantar máquinas a "
                   "nuestro cargo.",
        "verificar": [
            "Abrir cada ubicación listada (fichero y línea) y decidir: clave real y vigente, clave ya caducada, o falso positivo. La herramienta señala el SITIO, no guarda ni muestra el valor.",
            "Para cada clave real, mirar en la consola del proveedor a qué da acceso y cuándo se usó por última vez.",
        ],
        "contener": [
            "Claves de nube y de pasarelas de pago: rotarlas primero y preguntar después.",
        ],
        "corregir": [
            "Rotar cada clave real (crear una nueva, desplegarla, desactivar la vieja) y dejarla fuera del código: variables de entorno inyectadas en el despliegue o gestor de secretos.",
            "Sustituir los ficheros `.env.<entorno>` subidos por un `.env.example` sin valores y añadir `.env*` al `.gitignore`.",
            "Las claves de API de Google de las apps móviles son públicas por diseño: no se rotan, se RESTRINGEN en la consola (por aplicación y por API).",
            "Activar la detección de secretos del repositorio y un gancho de pre-commit (gitleaks o similar).",
        ],
        "cerrado_cuando": [
            "Las claves reales están rotadas y el siguiente escaneo solo encuentra ubicaciones ya revisadas.",
        ],
    },
    "vigilancia_hallazgo": {
        "titulo": "Algo de la lista de vigilancia ha aparecido fuera",
        "equipo": "Seguridad", "apoyo": "Desarrollo", "plazo": "HOY",
        "por_que": "La lista de vigilancia contiene lo que solo debería conocer un atacante: el nombre de la "
                   "herramienta con la que nos atacan, una huella, cuentas concretas. Si aparece en un canal, un "
                   "foro o un repositorio, alguien lo está repartiendo o vendiendo: el ataque se puede repetir "
                   "desde otras manos y a mayor escala.",
        "verificar": [
            "Abrir cada coincidencia de la sección «Vigilancia e incidentes» y confirmar que habla de nosotros (no de otra empresa con nombre parecido).",
            "Anotar la fecha más antigua: dice desde cuándo circula y hasta dónde hay que mirar hacia atrás en los registros.",
            "Si es una herramienta o una configuración: sacar de la descripción qué dirección ataca, qué cabeceras envía y qué respuesta da por buena. No descargarla ni ejecutarla fuera de un entorno aislado.",
            "Si son cuentas: NO probar ninguna credencial. Pasar la lista de correos a Desarrollo para que la cruce con los hashes y con los accesos recientes.",
        ],
        "contener": [
            "Bloquear o retar (captcha, límite de ritmo) las peticiones que coincidan con lo que describe la herramienta: ruta, agente de usuario, huella TLS.",
            "Invalidar las sesiones y forzar el cambio de contraseña de las cuentas que aparezcan.",
        ],
        "corregir": [
            "Hacer que la respuesta del inicio de sesión no distinga «usuario no existe» de «contraseña incorrecta»: es lo que usa un comprobador para validar cuentas.",
            "Límite de intentos por cuenta, por IP y por dispositivo; aviso al usuario cuando se entra desde un dispositivo nuevo.",
            "Mantener el término en la lista de vigilancia y la comprobación diaria activa mientras dure el incidente.",
        ],
        "cerrado_cuando": ["Las coincidencias están revisadas una a una, las cuentas afectadas tienen contraseña nueva y la comprobación diaria lleva dos semanas sin coincidencias nuevas."],
    },
    "dominio_en_volcados": {
        "titulo": "Nuestro dominio aparece en datos robados de equipos infectados que no podemos leer",
        "equipo": "Seguridad", "apoyo": "Desarrollo", "plazo": "ESTA SEMANA",
        "por_que": "Un archivo de volcados indexa lo que roban los infostealers. En los ficheros de contraseñas y las "
                   "listas «dirección:usuario:contraseña» cada línea es la cuenta de un cliente o de un empleado: son la "
                   "materia prima de un relleno de credenciales. Unas cookies pueden llevar una sesión abierta. Un "
                   "historial solo dice que alguien infectado visitó la página. Con el plan gratuito se ve el nombre "
                   "del fichero y la fecha: sabemos que existen, no de quién son.",
        "verificar": [
            "Mirar las fechas: las anteriores a un incidente dicen de dónde pudieron salir las credenciales; las posteriores, que el goteo sigue.",
            "Empezar por los que han aparecido desde la búsqueda anterior y por los de contraseñas; los historiales pueden esperar.",
            "Cruzar con las cuentas que SÍ tienen nombre en la sección de infostealers y en `comprobacion_correos.md`.",
            "NO descargar los volcados de sitios de terceros ni probar ninguna credencial.",
        ],
        "contener": [
            "Tratar como comprometida cualquier cuenta con accesos anómalos en las fechas de los ficheros, aunque no sepamos su nombre.",
            "Límite de intentos y reto (captcha) en el inicio de sesión mientras no se sepa qué cuentas son.",
        ],
        "corregir": [
            "Decidir si se contrata una fuente que dé las cuentas por dominio (tabla de fuentes de pago del informe): es la única forma de ponerles nombre.",
            "Comprobar las contraseñas contra listas de contraseñas filtradas al registrarse, al cambiarlas y al iniciar sesión.",
            "Doble factor o aviso al titular en cada acceso desde un dispositivo nuevo.",
        ],
        "cerrado_cuando": ["Se sabe qué cuentas hay en esos ficheros (o se ha decidido no pagarlo y queda anotado) y el inicio de sesión resiste una lista de credenciales válidas."],
    },
    "cuentas_clientes_comprobadas": {
        "titulo": "Cuentas de clientes de una lista comprobada: ya estaban comprometidas",
        "equipo": "Desarrollo", "apoyo": "Seguridad", "plazo": "HOY",
        "por_que": "No es una hipótesis: son cuentas concretas cuyo correo aparece con contraseña en filtraciones "
                   "de terceros o en registros de infostealers. Si la fecha es anterior al incidente, explica cómo "
                   "entraron (contraseña reutilizada) y dice que el problema no era nuestra base de datos. Y mientras "
                   "no cambien la contraseña, cualquiera que tenga la lista puede volver a entrar.",
        "verificar": [
            "Fichero `comprobacion_correos.md`: qué correo, en qué fuente, con qué fecha y si es anterior al corte.",
            "Desarrollo comprueba contra los hashes si la contraseña actual de esas cuentas es una de las filtradas (la herramienta no guarda ni prueba contraseñas).",
            "Revisar en los registros los accesos de esas cuentas desde países o dispositivos nuevos.",
        ],
        "contener": [
            "Cerrar todas las sesiones de esas cuentas y forzar el cambio de contraseña en el siguiente acceso.",
            "Si hay saldo, medios de pago o consumo asociado: revisar movimientos y bloquear el uso hasta que el titular cambie la contraseña.",
            "A quien salga con el equipo infectado (infostealer): avisarle de que limpie el equipo ANTES de poner la contraseña nueva.",
        ],
        "corregir": [
            "Avisar al titular por un canal que reconozca (ver `PERSONAS_A_AVISAR.md`).",
            "Comprobar las contraseñas contra listas de contraseñas filtradas al registrarse y al cambiarlas.",
            "Ofrecer doble factor y avisar de cada inicio de sesión desde un dispositivo nuevo.",
        ],
        "cerrado_cuando": ["Todas las cuentas de la lista tienen contraseña nueva y sesiones cerradas, y el titular está avisado."],
    },
    "ip_actores": {
        "titulo": "IP de los actores de un incidente: qué se sabe de ellas",
        "equipo": "Seguridad", "apoyo": "Sistemas", "plazo": "ESTA SEMANA",
        "por_que": "Una IP de proxy residencial no identifica a nadie y cambia cada hora; bloquearla sirve de poco. "
                   "Las IP que NO son de proxy (las del autor, las de los operadores, las del reconocimiento previo) "
                   "sí son estables: sirven para encontrar el resto de su actividad en nuestros registros y para "
                   "una denuncia.",
        "verificar": [
            "Tabla «IP de los actores»: país, operador, tipo de red (residencial, móvil, centro de datos, VPN, Tor) y denuncias de terceros.",
            "Buscar cada IP y cada red en TODOS los registros propios (web, API, panel, correo) en los 90 días anteriores: el reconocimiento suele empezar semanas antes.",
            "Si varias comparten operador y red, tratar la red entera como del mismo actor.",
        ],
        "contener": [
            "Bloquear en el WAF las IP estables y vigilar (no bloquear a ciegas) las redes residenciales o móviles compartidas.",
        ],
        "corregir": [
            "Reglas por comportamiento y no por IP: ritmo de intentos de inicio de sesión, proporción de fallos, huella TLS, agente de usuario.",
            "Conservar los registros del incidente fuera de la rotación normal: hacen falta para la denuncia.",
        ],
        "cerrado_cuando": ["Las IP estables están bloqueadas, se ha revisado su actividad previa y los registros están preservados."],
    },
    "relleno_credenciales": {
        "titulo": "Relleno de credenciales contra el inicio de sesión",
        "equipo": "Desarrollo", "apoyo": "Seguridad", "plazo": "HOY",
        "por_que": "Alguien prueba en nuestro inicio de sesión millones de pares correo:contraseña robados en otros "
                   "sitios. No explota un fallo nuestro: explota que la gente repite contraseña. Cada acierto es una "
                   "cuenta de cliente en manos de un tercero, y las cuentas válidas se revenden.",
        "verificar": [
            "En los registros: muchos intentos de inicio de sesión con muy pocos aciertos, desde miles de IP distintas y con la misma huella TLS o el mismo agente de usuario.",
            "Sacar la lista de cuentas con inicio de sesión CORRECTO desde esas IP o con esa huella: son las comprometidas.",
            "Pasar sus correos por la comprobación de correos (`--emails-file`) con la fecha del ataque como corte.",
        ],
        "contener": [
            "Límite de ritmo y reto (captcha) en la ruta de inicio de sesión atacada; bloquear la huella TLS y el agente de usuario del programa.",
            "Cerrar sesiones y forzar cambio de contraseña en las cuentas con acierto.",
            "Añadir a la lista de vigilancia el nombre del programa, la huella y las IP estables, y activar la comprobación diaria.",
        ],
        "corregir": [
            "Respuestas idénticas para usuario inexistente y contraseña incorrecta, en contenido y en tiempo.",
            "Bloqueo progresivo por cuenta y detección de contraseñas ya filtradas.",
            "Doble factor y aviso de dispositivo nuevo.",
        ],
        "cerrado_cuando": ["El ritmo de intentos vuelve a lo normal con las defensas activas y todas las cuentas con acierto tienen contraseña nueva."],
    },
    "servicio_abandonado": {
        "titulo": "Un nombre nuestro apunta a un recurso externo que ya no existe",
        "equipo": "Sistemas", "apoyo": "Desarrollo", "plazo": "HOY",
        "por_que": "El registro DNS lleva a un almacén, una página o una aplicación de un proveedor externo que se "
                   "borró. Si otra persona crea allí un recurso con el mismo nombre, publica lo que quiera bajo "
                   "nuestro dominio: páginas falsas con certificado válido, robo de cookies y de sesiones.",
        "verificar": [
            "`dig +short CNAME NOMBRE` y abrir la dirección: debe salir la página de error del proveedor que dice que el recurso no existe.",
            "No crear el recurso en una cuenta personal para probarlo: eso es ya reclamarlo.",
            "Preguntar al dueño del servicio si se sigue usando.",
        ],
        "contener": ["Borrar el registro DNS hoy: es inmediato, y se puede volver a crear."],
        "corregir": [
            "Si se usa: volver a crear el recurso en la cuenta de la empresa ANTES de restaurar el registro.",
            "Al retirar un servicio externo, borrar primero el DNS y después el recurso, en ese orden.",
        ],
        "cerrado_cuando": ["El registro ya no existe, o lleva a un recurso que controla la empresa."],
    },
    "correo_dns": {
        "titulo": "El dominio no está bien protegido contra la suplantación por correo",
        "equipo": "Sistemas", "apoyo": "Seguridad", "plazo": "ESTA SEMANA",
        "por_que": "SPF, DKIM y DMARC son lo que permite a quien recibe un correo saber si lo hemos enviado "
                   "nosotros. Si faltan, fallan o solo vigilan, un correo falso con nuestro dominio llega a la "
                   "bandeja de entrada de empleados, clientes y proveedores.",
        "verificar": [
            "`dig +short TXT _dmarc.DOMINIO` y `dig +short TXT DOMINIO`: comparar con lo que dice la evidencia.",
            "Listar todos los servicios que envían correo en nombre del dominio (facturación, soporte, marketing…) antes de endurecer nada.",
        ],
        "contener": [],
        "corregir": [
            "Aplicar el cambio que indica la evidencia.",
            "Si no hay DMARC o está en p=none, se sube por pasos: p=none con informes, después quarantine y al final reject, revisando en los informes que el correo legítimo pasa.",
            "Si ya está en quarantine o reject, no se baja: lo demás se arregla sin tocar esa política.",
        ],
        "cerrado_cuando": ["El siguiente escaneo lee el registro corregido y no se ha perdido correo legítimo."],
    },
    "certificado_emisor_nuevo": {
        "titulo": "Certificado nuevo de una autoridad que no se había usado nunca",
        "equipo": "Sistemas", "apoyo": "Seguridad", "plazo": "ESTA SEMANA",
        "por_que": "Los certificados se publican en un registro abierto. Uno de un emisor desconocido suele ser un "
                   "servicio nuevo que alguien contrató, pero también es lo que se ve cuando un tercero ha "
                   "conseguido controlar un nombre nuestro.",
        "verificar": [
            "Preguntar en Sistemas y Desarrollo quién lo pidió y para qué servicio.",
            "Comprobar a dónde apuntan hoy los nombres que cubre y si alguien cambió su DNS en esa fecha.",
        ],
        "contener": ["Si nadie lo reconoce: pedir su revocación a la autoridad que lo emitió y revisar los accesos al DNS."],
        "corregir": ["Publicar un registro CAA con las únicas autoridades que se usan."],
        "cerrado_cuando": ["Se sabe quién lo pidió, o está revocado y se conoce cómo se obtuvo."],
    },
    "dominio_parecido": {
        "titulo": "Dominios parecidos al nuestro que pueden enviar correo",
        "equipo": "Seguridad", "apoyo": "", "plazo": "ESTA SEMANA",
        "por_que": "Un dominio que se confunde con el nuestro y tiene servidor de correo sirve para pedir pagos o "
                   "contraseñas haciéndose pasar por la empresa. También puede ser de una empresa legítima: el "
                   "parecido por sí solo no demuestra nada.",
        "verificar": [
            "Ver a quién pertenece y desde cuándo (WHOIS o RDAP) y qué muestra su portada, desde un equipo aislado.",
            "Buscar en el correo recibido mensajes de ese dominio.",
        ],
        "contener": ["Si suplanta a la empresa: bloquearlo en el filtro de correo y en la navegación, y avisar a los equipos de pagos."],
        "corregir": [
            "Pedir la retirada al registrador y al proveedor de alojamiento con las pruebas.",
            "Si es inofensivo, apuntarlo en el fichero de dominios revisados para que no vuelva a salir.",
        ],
        "cerrado_cuando": ["Está retirado, bloqueado o apuntado como revisado."],
    },
    "dominio_sin_vigilar": {
        "titulo": "Dominios que parecen de la empresa y nadie vigila",
        "equipo": "Seguridad", "apoyo": "Sistemas", "plazo": "ESTE MES",
        "por_que": "Aparecen en nuestro código o en nuestros certificados, pero no están entre los dominios que se "
                   "escanean. Lo que haya publicado en ellos no lo está mirando nadie.",
        "verificar": ["Confirmar con Sistemas si es de la empresa, de un cliente o de un proveedor, y si sigue en uso."],
        "contener": [],
        "corregir": [
            "Si es nuestro y se usa: añadirlo a los dominios que se escanean y a la lista de vigilancia.",
            "Si es nuestro y no se usa: quitarlo del código, pero conservar el registro para que no lo compre otro.",
            "Si no es nuestro: marcarlo como falso positivo en `hallazgos.json` diciendo de quién es.",
        ],
        "cerrado_cuando": ["Se sabe de quién es cada uno y los propios están en la vigilancia."],
    },
    "secretos_en_historial": {
        "titulo": "Credenciales borradas del código que siguen en el historial de git",
        "equipo": "Desarrollo", "apoyo": "Seguridad", "plazo": "ESTA SEMANA",
        "por_que": "Borrar una clave de un fichero no la borra de los commits anteriores: la ve cualquiera que "
                   "pueda clonar el repositorio. Mientras no se cambie, hay que darla por conocida.",
        "verificar": [
            "Abrir el commit indicado y ver a qué servicio daba acceso la credencial.",
            "Preguntar si se cambió en el servicio cuando se retiró del código. No probarla.",
        ],
        "contener": ["Cambiar la credencial en el servicio y revisar sus registros de uso."],
        "corregir": [
            "Guardar los secretos en un gestor y no en el repositorio.",
            "Reescribir el historial no sustituye a cambiar la clave: quien ya clonó el repositorio la conserva.",
        ],
        "cerrado_cuando": ["La credencial está cambiada. El historial no cambia, así que hay que cerrarla a mano: aceptarla en `hallazgos.json` con el motivo «ya cambiada»."],
    },
    "claves_herramienta": {
        "titulo": "Fuentes de la herramienta que no están funcionando",
        "equipo": "Operador de la herramienta", "apoyo": "", "plazo": "ESTA SEMANA",
        "por_que": "Una fuente con la clave caducada o la cuota agotada no devuelve «nada»: "
                   "devuelve que no ha mirado. Lo que esa fuente habría encontrado no está en el informe.",
        "verificar": ["Sección «Diagnóstico del escaneo» del informe."],
        "contener": [],
        "corregir": ["Renovar la clave en el `.env`, o quitar la fuente si ya no se va a usar para que no aparezca como fallo cada semana.",
                     "Las que paran por la cuota o porque el plan no incluye la consulta no se arreglan renovando la clave: "
                     "salen marcadas y no cuentan para cerrar la ficha."],
        "cerrado_cuando": ["No queda ninguna fuente con la clave mal, caída o a medias por algo que se pueda arreglar."],
    },
}
