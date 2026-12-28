#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Recomendaciones: qué hacer con cada hallazgo y a quién le toca.

El informe dice QUÉ se ha encontrado. Este módulo convierte cada hallazgo en una
ficha accionable para el equipo que tiene que resolverlo:

    por qué importa → cómo comprobarlo → cómo contenerlo → cómo corregirlo →
    cuándo se da por cerrado

Hay dos cosas distintas:

  - GUÍAS (`GUIAS`): el catálogo fijo de procedimientos, uno por tipo de hallazgo.
    Sirven aunque hoy no haya pasado nada («qué hacemos si un día pasa»).
  - RECOMENDACIONES: las guías que el escaneo de hoy ha disparado, con la
    evidencia concreta (hosts, IPs, CVEs, fechas) y una prioridad.

No hace peticiones de red: trabaja sobre el dict del informe ya generado.
"""

import copy
import datetime as _dt
import html
import ipaddress
import os
import re
from typing import Dict, List, Optional, Tuple

from . import enlaces, estado
from .informe_bloques import Cod, md
from .utils import escribir_atomico, get_logger

log = get_logger()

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
        "por_que": "El certificado es válido pero el servidor no envía el certificado intermedio, "
                   "o sirve uno que no cubre ese nombre. Unos navegadores lo arreglan solos y otros "
                   "clientes (aplicaciones móviles, integraciones, monitores) lo rechazan.",
        "verificar": [
            "`openssl s_client -connect HOST:443 -servername HOST` y mirar «Verify return code»: 21 = falta el intermedio; 62 o «hostname mismatch» = el nombre no está en el certificado.",
        ],
        "contener": [],
        "corregir": [
            "Cadena incompleta: instalar el fichero «fullchain» (certificado + intermedios), no solo el certificado.",
            "Nombre que no coincide: emitir un certificado que incluya ese nombre, o corregir a qué servicio apunta el DNS.",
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
            "DMARC se sube por pasos: p=none con informes, después quarantine y al final reject, revisando en los informes que el correo legítimo pasa.",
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

_ORDEN_PLAZO = {p: i for i, p in enumerate(PLAZOS)}
# Dentro del mismo plazo, lo que puede ser una intrusión va antes que lo demás.
_PESO = ["ip_atacante", "puerto_expuesto", "servicio_abandonado", "vigilancia_hallazgo", "cuentas_clientes_comprobadas", "leaksite", "clave_privada_en_codigo",
         "infostealer_empleados", "credencial_empleado"]
_PESO += [t for t in GUIAS if t not in _PESO]


# ============================================================
# De los datos del escaneo a recomendaciones concretas
# ============================================================
def _rec(tipo: str, clave: str, resumen: str, evidencia: List[str], dominio: str,
         plazo: str = None, equipo: str = None, origen: Dict = None, elementos: List = None,
         niveles: Dict[str, int] = None, marcas: List[str] = None, no_nueva: str = "") -> Dict:
    """Una recomendación. `origen` dice qué fuente la vio (y sobre qué), para saber
    mañana si su ausencia significa «resuelto» o «no se ha mirado». Lo demás sirve para
    notar si empeora después de aceptarla: `elementos` son sus piezas (puertos, CVE,
    alarmas…), `niveles` la gravedad de cada una (0 bajo a 3 crítico) y `marcas` lo que
    la agrava («CVE-… se está explotando», «16379 confirmado», «afecta a host»). `no_nueva`:
    por qué verla hoy por primera vez no significa que haya aparecido ahora."""
    g = GUIAS[tipo]
    return {"tipo": tipo, "clave": clave, "titulo": g["titulo"], "resumen": resumen,
            "equipo": equipo or g["equipo"], "apoyo": g.get("apoyo", ""),
            "plazo": plazo or g["plazo"], "evidencia": [e for e in evidencia if e],
            "dominios": [dominio] if dominio else [], "origen": [origen] if origen else [],
            "elementos": sorted({str(e) for e in elementos or []}),
            "niveles": dict(niveles or {}), "marcas": sorted(set(marcas or [])),
            **({"no_nueva": no_nueva} if no_nueva else {})}


def _dias_entre(desde, hasta) -> Optional[int]:
    from .hallazgos import a_fecha
    a, b = a_fecha(desde), a_fecha(hasta)
    return (b - a).days if a and b else None


def _tipo_fuente(fuente: str) -> str:
    """Describe de dónde salió una credencial SIN dar la dirección del volcado:
    quien recibe la ficha tiene que cambiar la contraseña, no ir a buscar la lista."""
    f = (fuente or "").lower()
    if "t.me/" in f or "telegram" in f:
        return "canal de Telegram de listas de credenciales"
    if f.startswith("http"):
        return "página web de listas de credenciales"
    if f:
        return "fichero de credenciales publicado en un foro"
    return "no consta"


def _lista(items, n=12, donde: str = "") -> List[str]:
    """Los primeros `n`; si se recorta, cuántos faltan y (`donde`) en qué fichero están."""
    items = list(items)
    return items[:n] + ([f"… y {len(items) - n} más" + (f" (todos en {donde})" if donde else "")] if len(items) > n else [])


def _corto(texto, n: int) -> str:
    """Recorta por palabra y lo dice con «…»: media palabra parece un error del dato."""
    t = " ".join(str(texto or "").split())
    return t if len(t) <= n else t[:n].rsplit(" ", 1)[0].rstrip(" ,;:·") + "…"


def _fichero(dominio: str, cual: str) -> str:
    """Nombre del fichero del escaneo donde está la lista completa."""
    return f"{dominio.replace('.', '_')}_{cual}"


# Días a partir de los cuales una lectura del código se avisa como vieja.
CODIGO_VIEJO_DIAS = 7


def lectura_codigo(codigo: Dict, hoy: str = "") -> List[str]:
    """Con qué fecha se leyó el código y qué quedó sin leer. La lectura se lanza
    aparte del escaneo: sin decirlo, una clave ya corregida parecería de hoy."""
    if not codigo:
        return []
    # Con lectura por repositorio cuenta la más antigua, que es la que puede engañar.
    por_repo = [str(r.get("comprobado_el") or r.get("leido_el") or r.get("fecha") or "")[:10]
                for r in codigo.get("repos") or [] if isinstance(r, dict) and not r.get("desaparecido")]
    fecha = min([f for f in por_repo if f] or [str(codigo.get("fecha") or "")[:10]])
    if not fecha:
        return ["No consta cuándo se leyó el código: confirmar que lo que sigue continúa ahí."]
    dias = _dias_entre(fecha, hoy or _dt.date.today().isoformat())
    out = [f"Código leído el {fecha}" + (f" (hace {dias} días)" if dias else "")
           + (": puede haberse corregido, o haber algo nuevo, desde entonces. Repetir la lectura con "
              "scripts/leer_codigo_org.py antes de darlo por bueno" if (dias or 0) > CODIGO_VIEJO_DIAS else "") + "."]
    if codigo.get("errores"):
        out.append(f"No se pudieron leer {len(codigo['errores'])} repositorio(s) o consultas: de ellos no se sabe nada.")
    return out


def desde_codigo(codigo: Dict, inventario: Dict, dominio: str, hoy: str = "") -> List[Dict]:
    """Recomendaciones que salen de la lectura completa del código de la
    organización (`codigo_org.py`), cruzada con lo que se sirve hoy."""
    if not codigo:
        return []
    from .codigo_org import certificados_en_uso
    recs: List[Dict] = []
    for c in certificados_en_uso(codigo, [inventario or {}]):
        if not (c["hosts"] and c["vigente"]):
            continue
        r = _rec("clave_privada_en_codigo", f"clave_cert:{c['cn']}:{c['caduca_el']}", "",
                 [f"Certificado «{c['cn']}», válido hasta el {c['caduca_el']}; es el mismo que se sirve hoy "
                  f"(misma huella)"]
                 + [f"Clave privada en: {d}" for d in _lista(c.get("claves") or c["donde"], 10)]
                 + lectura_codigo(codigo, hoy), dominio,
                 origen={"fuente": "codigo", "dominio": dominio, "hosts": list(c["hosts"])},
                 elementos=c.get("claves") or c["donde"])
        r["hosts"] = list(c["hosts"])
        r["plantilla"] = (f"La clave privada del certificado «{c['cn']}» (vigente hasta {c['caduca_el']}) "
                          f"está en el repositorio y lo usan {{n}} nombre(s).")
        _recomponer(r)
        recs.append(r)

    graves = [s for s in codigo.get("secretos") or [] if s.get("gravedad") in ("alta", "media")]
    if graves:
        por_tipo: Dict[str, List[str]] = {}
        for s in graves:
            por_tipo.setdefault(s["tipo"], []).append(s["donde"] + (f":{s['linea']}" if s.get("linea") else ""))
        ev = []
        for tipo, sitios in sorted(por_tipo.items(), key=lambda kv: -len(kv[1])):
            unicos = sorted(set(sitios))
            repos = sorted({x.split(":")[0] for x in unicos})
            ev.append(f"{tipo}: {len(unicos)} ubicación(es) en {len(repos)} repositorio(s) ({', '.join(repos[:8])})")
            ev += [f"   {x}" for x in unicos[:12]]
            if len(unicos) > 12:
                ev.append(f"   … y {len(unicos) - 12} más (lista completa en CODIGO_DE_LA_ORGANIZACION.md)")
        # Una lectura incremental mezcla repositorios leídos en días distintos.
        leidos: Dict[str, set] = {}
        for s in graves:
            if s.get("leido_el"):
                leidos.setdefault(str(s["leido_el"])[:10], set()).add(s["donde"].split(":")[0])
        if len(leidos) > 1:
            ev.append("Fecha en que se leyó cada repositorio: " + "; ".join(
                f"{d}: {', '.join(_lista(sorted(rs), 6))}" for d, rs in sorted(leidos.items())))
        info = sum(1 for s in codigo.get("secretos") or [] if s.get("gravedad") == "info")
        if info:
            ev.append(f"Además, {info} claves de API de Google dentro de apps móviles (públicas por diseño: restringirlas, no rotarlas)")
        ficheros = {s["donde"] for s in graves}
        recs.append(_rec("secretos_en_codigo", "secretos_en_codigo",
                         f"{len(ficheros)} ficheros con credenciales o datos sensibles en "
                         f"{len({f.split(':')[0] for f in ficheros})} repositorios.",
                         lectura_codigo(codigo, hoy) + ev, "", origen={"fuente": "codigo"}, elementos=ficheros))
        recs[-1]["visto"] = _momento_de(codigo.get("fecha"))
    recs += _de_historial(codigo.get("historial") or {})
    return recs


def _momento_de(texto) -> str:
    """Fecha y hora en el formato que se compara (AAAA-MM-DD HH:MM:SS)."""
    return str(texto or "")[:19].replace("T", " ")


def _de_historial(historial: Dict) -> List[Dict]:
    """Credenciales graves que ya no están en el código pero sí en los commits. Solo
    las que consta que se retiraron: si siguen en la versión actual ya tienen su ficha,
    y si no se ha podido comparar no se afirma nada."""
    hs = [h for h in historial.get("hallazgos") or []
          if h.get("gravedad") == "alta" and h.get("en_version_actual") is False]
    if not hs:
        return []
    ev = [f"{h.get('repo')}:{h.get('ruta')} — {h.get('tipo')} · commit {str(h.get('commit') or '?')[:10]}"
          f" del {str(h.get('fecha') or '?')[:10]}"
          + (f" · retirada el {str(h['retirado_el'])[:10]}" if h.get("retirado_el") else "") for h in hs]
    leido = f"Historial leído el {str(historial.get('fecha'))[:10]}." if historial.get("fecha") else ""
    rec = _rec("secretos_en_historial", "secretos_en_historial",
               f"{len(hs)} credencial(es) retiradas del código siguen visibles en el historial de "
               f"{len({h.get('repo') for h in hs})} repositorio(s).", [leido] + _lista(ev, 25), "",
               origen={"fuente": "historial"},
               elementos=[f"{h.get('repo')}:{h.get('ruta')}:{h.get('tipo')}" for h in hs])
    rec["visto"] = _momento_de(historial.get("fecha"))
    return [rec]


# ------------------------------------------------------------
# Qué se ha consultado de verdad
# ------------------------------------------------------------
_NOMBRE_FUENTE = {
    "inventario": "Inventario de activos", "puertos": "Barrido de puertos", "fingerprinting": "Detección de tecnologías",
    "vulnerabilities": "Vulnerabilidades (CVE)", "abuseipdb": "Reputación de IP (AbuseIPDB)",
    "incidentes": "Alarmas de SOCRadar", "darkweb": "Fuentes de la dark web", "brechas": "Correos en brechas",
    "infostealer": "Infostealers (Hudson Rock)", "leaksites": "Sitios de filtraciones (ransomware)",
    "forum_hits": "Foros", "foros": "Foros", "pastes": "Pastes", "tor": "Buscadores .onion (Ahmia y otros)", "telegram": "Telegram",
    "intelx": "IntelX", "pulsedive": "Pulsedive", "ransomware": "Víctimas de ransomware",
    "hudson_rock": "Infostealers (Hudson Rock)", "vigilancia": "Lista de vigilancia", "higiene_dns": "Higiene DNS",
    "correo_dns": "Protección del correo (SPF, DKIM, DMARC)", "dominios_parecidos": "Dominios parecidos",
    "certificados_ct": "Certificados emitidos (registro público)", "historial": "Historial de git",
    "shodan": "Shodan", "virustotal": "VirusTotal", "censys": "Censys",
    "hunter": "Correos públicos (Hunter)", "urlscan": "urlscan.io", "alienvault": "AlienVault OTX", "ipinfo": "IPinfo",
    "github": "Menciones en GitHub", "gitlab": "Menciones en GitLab", "apis_de_reputacion": "Fuentes de reputación",
    "entities": "Grafo de entidades", "whois": "WHOIS", "netlas": "Netlas",
    "bevigil": "Apps móviles (BeVigil)", "route53": "Zona DNS de Route 53", "dns_records": "Registros DNS del dominio",
    "github_org": "Nombres en el código de la organización (GitHub)", "socradar": "SOCRadar",
}


# La misma fuente se pregunta por varios caminos (por el dominio, por cada correo, con la
# lista de vigilancia…): {clave de la fila: (fuente, por qué camino)}. En la tabla sale una vez.
_DOMINIO, _VIGIL = "por el dominio", "lista de vigilancia"
_MISMA_FUENTE = {
    "tor_engines": ("tor", _DOMINIO), "ahmia": ("tor", _DOMINIO), "tor": ("tor", _DOMINIO),
    "paste_sites": ("pastes", "sitios de pastes"), "pastes": ("pastes", "otros archivos"),
    "pastes:pastebin": ("pastes", "Pastebin"), "pastes:urlscan": ("urlscan", "historial de páginas"),
    "pastes:github": ("github", "código público"), "pastes:intelx": ("intelx", _DOMINIO),
    "ransomlook": ("ransomware", _DOMINIO), "infostealer": ("hudson_rock", _DOMINIO),
    "infostealer_correos": ("hudson_rock", "correo a correo"), "forum_hits": ("foros", _DOMINIO),
    "shodan_domain": ("shodan", "búsqueda del dominio"), "netlas_hosts": ("netlas", "IP propias"),
    "dns": ("inventario", "resolución de nombres"), "http": ("inventario", "servicios web"),
    "tls": ("inventario", "certificados"),
    "vigilancia:infostealers": ("hudson_rock", _VIGIL), "vigilancia:buscadores_onion": ("tor", _VIGIL),
    **{f"vigilancia:{k}": (k, _VIGIL) for k in ("telegram", "foros", "pastes", "github", "intelx", "urlscan", "leaksites")},
}


def fuente_unica(clave: str) -> str:
    """La fuente a la que pertenece una fila («vigilancia:foros» → «foros»)."""
    return _MISMA_FUENTE.get(clave, (clave, ""))[0]


def _sumar_estados(partes_: List[Tuple[str, Dict]]) -> Dict:
    """Un solo estado para una fuente consultada por varios caminos. Está bien solo si lo
    están todos, y el motivo dice cuál falló: ni se tapa un fallo ni se cuenta dos veces."""
    juntas: Dict[Tuple, List[str]] = {}
    for nombre, c in partes_:
        nombres = juntas.setdefault((c["estado"], c.get("motivo") or "", c.get("hechas"), c.get("previstas")), [])
        if nombre not in nombres:
            nombres.append(nombre)
    if len(juntas) == 1:
        return {k: v for k, v in partes_[0][1].items() if k not in ("clave", "fuente")}
    estados = {e for e, *_ in juntas}
    pedidas = estados & {estado.OK, estado.PARCIAL, estado.NO_COMPROBADO}
    final = (pedidas.pop() if len(pedidas) == 1 else estado.PARCIAL) if pedidas else \
        estado.NO_CONFIGURADO if estado.NO_CONFIGURADO in estados else estado.OMITIDO
    trozos = []
    for (e, motivo, hechas, previstas), nombres in juntas.items():
        if e != estado.OK:
            cuanto = f", {hechas or 0}/{previstas}" if e == estado.PARCIAL and previstas else \
                "" if e == estado.PARCIAL else f", {estado.TEXTO[e]}"
            trozos.append(f"{' y '.join(nombres)}{cuanto}" + (f": {motivo}" if motivo else ""))
    return estado.consulta(final, "; ".join(trozos))


def una_por_fuente(filas: List[Dict]) -> List[Dict]:
    """La tabla de cobertura con una fila por fuente. Vale también para las que se
    guardaron antes de unirlas."""
    grupos: Dict[str, List[Dict]] = {}
    for f in filas:
        grupos.setdefault(fuente_unica(f["clave"]), []).append(f)
    inventario = next((f for f in grupos.get("inventario") or [] if f["clave"] == "inventario"), {})
    if inventario.get("estado") not in (None, estado.OK):
        # Sus partes ya dicen qué falta, y la higiene que solo hereda ese hueco no es otra fuente.
        detalle = [f for f in grupos["inventario"] if f is not inventario]
        if any(f["estado"] == inventario["estado"] for f in detalle):
            grupos["inventario"] = detalle
        heredada = grupos.get("higiene_dns") or [{}]
        if str(heredada[0].get("motivo") or "").startswith("inventario"):
            del grupos["higiene_dns"]
    out = []
    for clave, fs in grupos.items():
        if len(fs) == 1 and fs[0]["clave"] == clave:
            out.append(fs[0])
            continue
        c = _sumar_estados([(_MISMA_FUENTE.get(f["clave"], ("", _DOMINIO))[1], f) for f in fs])
        out.append({"clave": clave, "fuente": _NOMBRE_FUENTE.get(clave, clave), **c})
    return out


_SIN_ESTADO = estado.leer({"x": 1})["motivo"]      # lo que dice estado.py de un resultado sin «status»


def _de_seccion(ds: Dict, *nombres: str) -> Optional[Dict]:
    """Bloque «consulta» de una parte de la dark web, venga donde venga: dentro del
    resultado de la fuente o en el bloque común `cobertura`. None si no lo hay."""
    for n in nombres:
        for sitio in (ds.get("cobertura") or {}).get(n), (ds.get(n) or {}).get("consulta") if isinstance(ds.get(n), dict) else None, \
                ds.get(f"{n}_consulta"):
            if isinstance(sitio, dict) and sitio.get("estado") in estado.ESTADOS:
                return sitio
    return None


def _consulta_fingerprint(threat: Dict) -> Dict:
    fp = threat.get("fingerprinting")
    c = estado.leer(fp)
    # En los informes antiguos, un lote entero perdido por tiempo se guardaba como
    # «success» con cero tecnologías: eso no es haber mirado.
    if c["estado"] == estado.OK and "consulta" not in (fp or {}) and not (fp or {}).get("results") and (fp or {}).get("urls_scanned"):
        return estado.consulta(estado.NO_COMPROBADO, f"0 tecnologías en {fp['urls_scanned']} direcciones: el análisis no terminó")
    return c


def _consulta_puertos(disc: Dict) -> Dict:
    inv = disc.get("inventario") or {}
    c = estado.leer(inv)
    if c["estado"] in (estado.OK, estado.PARCIAL):
        propia = (inv.get("cobertura") or {}).get("puertos")
        if isinstance(propia, dict) and propia.get("estado") in estado.ESTADOS:
            return propia
        if not inv.get("puertos_lista"):
            return estado.consulta(estado.OMITIDO, "este escaneo no barrió puertos")
    return c


def _consulta_vulnerabilidades(threat: Dict) -> Dict:
    vuln = threat.get("vulnerabilities")
    c, fp = estado.leer(vuln), _consulta_fingerprint(threat)
    # Los informes antiguos daban por buena la búsqueda de CVE aunque la detección de
    # tecnologías no hubiera terminado: sin saber qué hay no se han buscado sus fallos.
    if c["estado"] == estado.OK and "consulta" not in vuln and fp["estado"] != estado.OK:
        if fp["estado"] == estado.PARCIAL or vuln.get("results"):
            return estado.consulta(estado.PARCIAL, "no se analizaron todas las tecnologías")
        return estado.consulta(estado.NO_COMPROBADO, "no se pudieron detectar las tecnologías")
    return c


def _bloque(data: Dict, clave: str) -> Dict:
    """Un resultado que puede venir en `threat_intel` o en `discovery` ({} si no está)."""
    for sitio in ("threat_intel", "discovery"):
        v = (data.get(sitio) or {}).get(clave)
        if isinstance(v, dict) and v:
            return v
    return {}


def cobertura(data: Dict) -> List[Dict]:
    """Qué se buscó y qué no en un informe: [{clave, fuente, estado, motivo, hechas?,
    previstas?}]. Una sola tabla, con una fila por fuente, para la consola, los informes y
    la recomendación de fuentes sin datos. Lo que no aparece en el informe no se lista."""
    threat = data.get("threat_intel") or {}
    disc = data.get("discovery") or {}
    dw = threat.get("darkweb") or {}
    ds = dw.get("dark_sources") or {}
    filas: Dict[str, Dict] = {}

    def _pon(clave: str, c: Dict, nombre: str = "") -> None:
        if clave == "intelx" and c["estado"] == estado.PARCIAL and str(c.get("motivo")).startswith("reutilizado"):
            # Que saliera de la caché no explica que falte algo: es que hay más de lo que da.
            c = {**c, "motivo": f"solo los {c.get('hechas', '')} primeros registros"}
        filas.setdefault(clave, {"clave": clave, "fuente": nombre or _NOMBRE_FUENTE.get(clave, clave), **c})

    if disc.get("inventario"):
        inv = disc["inventario"]
        _pon("inventario", estado.leer(inv))
        _pon("puertos", _consulta_puertos(disc))
        for clave, nombre in (("dns", "Resolución de nombres"), ("http", "Servicios web"), ("tls", "Certificados")):
            c = (inv.get("cobertura") or {}).get(clave)
            if isinstance(c, dict) and c.get("estado") in estado.ESTADOS:
                _pon(clave, c, nombre)
    if threat.get("sin_portscan") and _consulta_puertos(disc)["estado"] != estado.NO_COMPROBADO:
        # Si el barrido se pidió y falló, manda su motivo: no es lo mismo que no pedirlo.
        filas.pop("puertos", None)
        _pon("puertos", estado.consulta(estado.OMITIDO, "se pidió el escaneo sin barrido de puertos"))
    for clave in ("correo_dns", "certificados_ct"):
        c = _bloque(data, clave)
        if isinstance(c.get("consulta"), dict):
            _pon(clave, estado.leer(c))
    caidas = disc.get("source_status")
    if isinstance(caidas, dict) and caidas:
        total = len(disc.get("source_counts") or {}) or len(caidas)
        hechas = max(0, total - len(caidas))
        _pon("descubrimiento", estado.consulta(estado.PARCIAL if hechas else estado.NO_COMPROBADO, "; ".join(
            f"{k}: {str(v)[:60]}" for k, v in sorted(caidas.items())), hechas, total), "Descubrimiento de nombres")
    for clave in ("whois", "netlas", "bevigil", "higiene_dns", "route53"):
        v = disc.get(clave)
        # Los informes antiguos sin ningún estado no se listan: no se sabe qué pasó.
        if isinstance(v, dict) and (isinstance(v.get("consulta"), dict) or v.get("status") or v.get("error")):
            c = estado.leer(v)
            if clave != "route53" or c["estado"] != estado.OMITIDO:
                _pon(clave, c)
    for clave, c in (("netlas_hosts", (disc.get("netlas") or {}).get("consulta_hosts")),
                     ("github_org", disc.get("github_consulta"))):
        if isinstance(c, dict) and c.get("estado") in estado.ESTADOS:
            _pon(clave, c)
    if disc.get("dns_records_fallidos"):
        _pon("dns_records", estado.consulta(estado.PARCIAL, "; ".join(
            f"{k}: {v}" for k, v in sorted(disc["dns_records_fallidos"].items()))))
    if threat.get("fingerprinting"):
        _pon("fingerprinting", _consulta_fingerprint(threat))
    if threat.get("vulnerabilities"):
        _pon("vulnerabilities", _consulta_vulnerabilidades(threat))
    if threat.get("abuseipdb"):
        _pon("abuseipdb", estado.leer(threat["abuseipdb"]))
    sr = threat.get("socradar") or {}
    if sr.get("incidents"):
        _pon("incidentes", _consulta_incidentes(threat))
    elif sr:
        _pon("incidentes", estado.leer(sr))
    if dw:
        if dw.get("status") not in ("success", "partial"):
            _pon("darkweb", estado.leer(dw))
        br = dw.get("breaches") or {}
        if br:
            sin = int(br.get("unchecked_emails") or 0)
            hechos = int(br.get("checked_emails") or 0)
            if br.get("status") == "timeout":
                _pon("brechas", estado.consulta(estado.NO_COMPROBADO, "no terminó (sin datos en este escaneo)"))
            elif "consulta" in br or br.get("status"):
                _pon("brechas", estado.leer(br))
            elif sin:
                _pon("brechas", estado.por_cobertura(hechos, hechos + sin, "límite del servicio"))
            else:
                _pon("brechas", estado.consulta(estado.OK))
        comunes = ds.get("cobertura") if isinstance(ds.get("cobertura"), dict) else {}
        if ds.get("infostealer") and "hudson_rock" not in comunes:
            _pon("infostealer", estado.leer(ds["infostealer"]))
        for clave, c in comunes.items():
            if isinstance(c, dict) and c.get("estado") in estado.ESTADOS:
                _pon(clave, c)
        for origen in (ds, dw):
            for clave, v in origen.items():
                if comunes and origen is ds:
                    continue
                if clave == "pastes" and isinstance(v, dict) and isinstance(v.get("consultas"), dict):
                    # Es un resumen de otras fuentes: cada una a su fila.
                    for k, c in v["consultas"].items():
                        # La consulta de IntelX del dominio es una sola: la segunda es la misma.
                        if isinstance(c, dict) and c.get("estado") in estado.ESTADOS and not (k == "intelx" and k in filas):
                            _pon(f"pastes:{k}", c)
                    continue
                if isinstance(v, dict) and isinstance(v.get("consulta"), dict) and clave not in ("breaches", "dark_sources"):
                    _pon(clave, estado.leer(v))
    for clave, v in threat.items():
        if not isinstance(v, dict) or clave in ("darkweb", "socradar", "vigilancia"):
            continue
        # Sin bloque «consulta» solo cuenta el fallo: es lo que no se puede callar.
        if isinstance(v.get("consulta"), dict) or ((clave in _NOMBRE_FUENTE or clave in _MISMA_FUENTE) and v.get("status") in ("error", "timeout")):
            _pon(clave, estado.leer(v))
    from .vigilancia import consulta_fuente
    v = threat.get("vigilancia") or {}
    for c in v.get("cobertura") or []:
        nombre = f"Vigilancia · {c.get('fuente', c.get('clave', ''))}"
        _pon(f"vigilancia:{c.get('clave', '')}", consulta_fuente(c), nombre)
    return una_por_fuente(list(filas.values()))


def _consulta_incidentes(threat: Dict) -> Dict:
    sr = threat.get("socradar") or {}
    inc = sr.get("incidents") or {}
    c = estado.leer(inc)
    vistos = len(inc.get("incidents") or [])
    if c["estado"] == estado.OK and int(inc.get("total") or 0) > vistos:
        return estado.consulta(estado.PARCIAL, "no se han leído todas las alarmas", vistos, int(inc["total"]))
    return c


def comprobado_hoy(hallazgo: Dict, informes: Dict[str, Dict], codigo: Dict = None) -> Tuple[Optional[bool], str]:
    """¿Se ha mirado hoy lo que vio este hallazgo? (True, por qué se da por resuelto),
    (False, qué falta por mirar) o (None, en qué sigue) si se ha mirado y el problema
    continúa aunque hoy no salga en la lista. `informes`: {dominio: informe de hoy}.

    Ante la duda, False: un hallazgo abierto de más molesta; uno cerrado en falso
    hace creer que el problema se arregló.
    """
    origenes = hallazgo.get("origen") or []
    if not origenes:
        return False, "no consta qué fuente lo vio"
    motivos = []
    for o in origenes:
        ok, motivo = _origen_comprobado(o, informes, codigo or {}, hallazgo)
        if not ok:
            return ok, motivo
        motivos.append(motivo)
    return True, next((m for m in motivos if m), "")


# El DNS ha contestado que ese nombre ya no lleva a ningún sitio. «sin_respuesta» no
# está aquí: ahí no se sabe.
_DNS_BAJA = ("nxdomain", "sin_registro_a", "cname_sin_ip", "cname_colgante")


def _hosts_revisados(o: Dict, disc: Dict, mirar) -> str:
    """"" si todos los nombres del hallazgo se han vuelto a mirar hoy (o se han dado de
    baja en el DNS); si no, qué falta."""
    inv = disc.get("inventario") or {}
    c = estado.leer(inv)
    if c["estado"] not in (estado.OK, estado.PARCIAL):
        return f"inventario {estado.texto(inv)}"
    activos = {a.get("host"): a for a in inv.get("activos") or [] if isinstance(a, dict)}
    faltan = []
    for h in o.get("hosts") or []:
        a = activos.get(h)
        baja = a is not None and not a.get("resuelve") and a.get("estado_dns") in _DNS_BAJA
        if not baja and (a is None or not mirar(a)):
            faltan.append(h)
    return f"hoy no se ha podido revisar {', '.join(_lista(faltan, 3))}" if faltan else ""


# Cómo tiene que responder un servicio que daba error para decir que se ha arreglado.
_WEB_RESPONDE = ("ok", "redirige", "migrado", "redirige_fuera", "restringido", "sin_contenido", "solo_http")


def _siguen(o: Dict, disc: Dict, mal) -> List[str]:
    """Nombres del hallazgo que hoy existen en el DNS y siguen mal según `mal(activo)`."""
    activos = {a.get("host"): a for a in (disc.get("inventario") or {}).get("activos") or [] if isinstance(a, dict)}
    return [h for h in o.get("hosts") or [] if h in activos
            and not (not activos[h].get("resuelve") and activos[h].get("estado_dns") in _DNS_BAJA) and mal(activos[h])]


def _mismo_certificado(a: Dict, hallazgo: Dict) -> bool:
    """¿Este activo sigue sirviendo el certificado (o el fallo) del hallazgo?"""
    tls, clave = a.get("tls") or {}, str(hallazgo.get("clave") or "")
    problema = str(tls.get("problema") or "")
    if clave.startswith("cert_cadena:"):
        return bool(_RE_CADENA.search(problema)) and "CADUCADO" not in problema.upper()
    if clave.partition(":")[2] == f"{tls.get('cn')}:{tls.get('caduca_el')}":
        return True
    return hallazgo.get("tipo") == "cert_caducado" and clave.endswith(f":{problema}") and bool(problema)


def _sin_version(o: Dict, threat: Dict, disc: Dict, hallazgo: Dict) -> List[str]:
    """Nombres donde el producto sigue ahí pero ya no dice su versión: ocultarla no lo
    actualiza, así que no se puede dar por corregido."""
    producto = re.sub(r"\s+\S+$", "", str(hallazgo.get("clave") or "").partition(":")[2]).lower()
    if not producto:
        return []
    vistas: Dict[str, List[str]] = {}
    for t in (threat.get("fingerprinting") or {}).get("results") or []:
        if isinstance(t, dict) and str(t.get("technology") or "").lower() == producto:
            host = re.sub(r"^https?://", "", str(t.get("url") or "")).split("/")[0].split(":")[0].lower()
            vistas.setdefault(host, []).append(str(t.get("version") or ""))
    for a in (disc.get("inventario") or {}).get("activos") or []:
        for h in (a.get("http") or []) if isinstance(a, dict) else []:
            for campo in ("server", "powered_by"):
                m = re.search(rf"(?<![\w-]){re.escape(producto)}(?![\w-])(?:[/ ]v?(\d[\w.]*))?", str(h.get(campo) or "").lower())
                if m:
                    vistas.setdefault(a.get("host"), []).append(m.group(1) or "")
    return [h for h in o.get("hosts") or [] if h in vistas and not any(re.search(r"\d", v) for v in vistas[h])]


def _ip_comprobada(o: Dict, data: Dict) -> Tuple[bool, str]:
    """¿Este informe ha vuelto a mirar la IP del hallazgo (sus puertos o su reputación)?"""
    threat, disc = data.get("threat_intel") or {}, data.get("discovery") or {}
    if o.get("fuente") == "abuseipdb":
        ab = threat.get("abuseipdb") or {}
        ficha = (ab.get("ips") or {}).get(o.get("ip")) or (ab if ab.get("ip") == o.get("ip") else None)
        ok = ab.get("status") == "ok" and bool(ficha) and estado.comprobado({"status": "ok", **(ficha or {})})
        return ok, "la IP ya no tiene denuncias vigentes" if ok else "hoy no se ha consultado la reputación de esa IP"
    c = _consulta_puertos(disc)
    inv = disc.get("inventario") or {}
    ip, barrido = o.get("ip"), inv.get("barrido") or {}
    mirados = set(inv.get("puertos_lista") or [])
    if barrido:
        # El informe dice IP por IP qué se barrió: vale aunque otras quedaran a medias.
        if ip not in (barrido.get("ips_barridas") or []):
            return False, "hoy no se ha barrido esa IP: " + str((barrido.get("ips_no_barridas") or {}).get(
                ip, "ya no sale en el inventario; comprobar a mano si sigue siendo nuestra"))
        if (barrido.get("errores") or {}).get(ip):
            return False, "el barrido de esa IP tuvo errores"
        mirados |= set((barrido.get("puertos_extra") or {}).get(ip) or [])
    elif c["estado"] != estado.OK:
        return False, c.get("motivo") or "el barrido de puertos no terminó"
    elif not any(ip in (a.get("ips") or []) + (a.get("ipv6") or []) for a in inv.get("activos") or []):
        return False, "esa IP ya no sale en el inventario y no se ha vuelto a barrer: comprobar a mano si sigue siendo nuestra"
    if not {int(p) for p in o.get("puertos") or []} <= mirados:
        return False, "hoy no se han barrido esos puertos"
    return True, "el barrido ha vuelto a mirar los puertos y están cerrados"


def _es_ip(texto) -> bool:
    try:
        ipaddress.ip_address(str(texto))
        return True
    except ValueError:
        return False


def _fichas_shodan(threat: Dict, ip: str) -> List[Dict]:
    """Lo que Shodan ha dicho hoy de una IP; [] si no se le ha preguntado o no contestó."""
    una, varias = threat.get("shodan") or {}, threat.get("shodan_domain") or {}
    return [h for h in [una] * (una.get("status") == "ok") + list(varias.get("hosts") or [])
            if isinstance(h, dict) and h.get("ip") == ip and isinstance(h.get("services"), list)]


def _versiones_shodan(threat: Dict, ip: str) -> Optional[set]:
    """{(producto, versión)} que Shodan ve en una IP, o None si hoy no se sabe."""
    from .shodan_intel import tecnologias_de_shodan
    fichas = _fichas_shodan(threat, ip)
    return {(t["technology"].lower(), t["version"]) for t in tecnologias_de_shodan({"hosts": fichas})} if fichas else None


def _servicios_shodan(threat: Dict, ip: str) -> Dict[int, str]:
    """{puerto: qué contesta}, según Shodan, para no dejar en «sin identificar» lo que él sabe."""
    out: Dict[int, str] = {}
    for f in _fichas_shodan(threat, ip):
        for sv in f["services"]:
            web = sv.get("http") or {}
            que = " ".join(str(x) for x in (sv.get("product"), sv.get("version")) if x) or str(web.get("server") or "")
            if que and sv.get("port"):
                visto = str(sv.get("visto") or f.get("last_update") or "")[:10]
                out[int(sv["port"])] = f"Shodan{f' (visto el {visto})' if visto else ''} ve en el puerto {sv['port']} de {ip}: «{que[:80]}»" \
                    + (f", respuesta HTTP {web['status']}" if web.get("status") else "")
    return out


def novedad(rec: Dict, previos: Dict[str, Dict], codigo: Dict = None, claves: Dict[str, str] = None) -> str:
    """"" si consta que lo de `rec` ha aparecido desde el escaneo anterior; si no, por qué
    no se puede afirmar. Que la herramienta aprenda a mirar algo no es una novedad del
    problema: solo lo es si antes se miró y no estaba.

    `previos`: {dominio: su último informe de otro día}; `claves`: {clave de lo que esos
    informes habrían dado con la versión de hoy: fecha}."""
    if rec.get("no_nueva"):
        return rec["no_nueva"]
    if (claves or {}).get(rec["clave"]):
        return f"los datos del {claves[rec['clave']]} ya lo traían"
    origenes = rec.get("origen") or []
    if origenes and all(o.get("fuente") == "puntual" for o in origenes):
        return ""                    # ya sale de comparar con el escaneo anterior
    if not previos:
        return "no hay un escaneo anterior con el que comparar"
    if "ultimo_fichero" in rec:
        antes = min(str(d.get("timestamp") or "")[:10] for d in previos.values())
        if not rec["ultimo_fichero"] or rec["ultimo_fichero"] < antes:
            return "los ficheros son anteriores a la última búsqueda o no tienen fecha: puede que la herramienta lea ahora más resultados"
    motivos, alguna = [], False
    for o in origenes:
        if o.get("fuente") == "codigo" and not o.get("hosts") or o.get("fuente") in ("historial", "lista_de_correos"):
            motivos.append("no se guarda la lectura anterior con la que comparar")
            continue
        ok, motivo = comprobado_hoy({**rec, "origen": [o], "primera_vez": ""}, previos, codigo)
        if ok is None:
            return "en el escaneo anterior ya estaba"
        alguna = alguna or ok
        motivos += [] if ok else [re.sub(r"\bhoy\b", "entonces", motivo)]
    return "" if alguna else "en el escaneo anterior no se miró" + (f": {motivos[0]}" if motivos else "")


def comparador(outputs: str, momento: str, dominios: List[str], codigo: Dict = None, historico: Dict = None):
    """Función rec -> `novedad(rec)` contra el último informe de otro día de cada dominio."""
    from .diffing import _cargar, _previous_reports
    from .hallazgos import a_fecha
    previos = {}
    for d in dominios:
        rutas = _previous_reports(outputs, d.replace(".", "_"), hoy=a_fecha(momento))
        data = next((x for x in map(_cargar, rutas) if x), None)
        if data:
            previos[d] = data
    claves: Dict[str, str] = {}
    for data in previos.values():
        try:
            for x in desde_informe(data, codigo=None, historico_puertos=historico):
                if any(o.get("fuente") != "puntual" for o in x["origen"]):
                    claves[x["clave"]] = _bonita_fecha(data.get("timestamp"))
        except (KeyError, TypeError, ValueError, AttributeError):
            continue                 # un informe de otra versión: basta con la otra comprobación
    return lambda r: novedad(r, previos, codigo, claves)


def _bonita_fecha(texto) -> str:
    from .hallazgos import _bonita
    return _bonita(str(texto or "")[:10])


def _origen_comprobado(o: Dict, informes: Dict[str, Dict], codigo: Dict, hallazgo: Dict) -> Tuple[Optional[bool], str]:
    fuente, dominio = o.get("fuente", ""), o.get("dominio", "")
    if fuente == "puntual":
        return True, "aviso puntual: se da una sola vez"
    if fuente == "lista_de_correos":
        return False, "la lista de correos solo se comprueba cuando se lanza a mano: cerrarlo a mano"
    if fuente == "vigilancia":
        v = next((d["threat_intel"]["vigilancia"] for d in informes.values()
                  if (d.get("threat_intel") or {}).get("vigilancia")), {})
        return _vigilancia_comprobada(o, v)
    if fuente == "codigo":
        if not codigo:
            return False, "no hay lectura del código"
        if codigo.get("errores") or ("consulta" in codigo and not estado.comprobado(codigo)):
            return False, "la última lectura del código quedó incompleta"
        # Que hoy no salga con la MISMA lectura no dice nada del repositorio, salvo que
        # el certificado haya dejado de servirse (eso lo dice el inventario).
        if str(codigo.get("fecha") or "")[:19] <= str(hallazgo.get("primera_vez") or "") and not o.get("hosts"):
            return False, "el código no se ha vuelto a leer"
        if not o.get("hosts"):
            return True, "la nueva lectura del código ya no lo encuentra"
    if fuente == "socradar":
        # La cuenta es de la organización: vale el informe de cualquier dominio.
        cs = [_consulta_incidentes(d.get("threat_intel") or {}) for d in informes.values()]
        ok = any(c["estado"] == estado.OK for c in cs)
        return ok, "la alarma ya no figura como abierta" if ok else "hoy no se han podido leer todas las alarmas"
    if fuente == "diagnostico":
        ok = any(d.get("diagnostics") or (d.get("threat_intel") or {}).get("diagnostics") for d in informes.values())
        return ok, "no queda ninguna fuente con algo que arreglar" if ok else "sin diagnóstico"

    if fuente == "historial":
        hist = codigo.get("historial") or {}
        if not estado.comprobado(hist):
            return False, "el historial de git no se ha leído entero"
        if str(hist.get("fecha") or "")[:10] <= str(hallazgo.get("primera_vez") or "")[:10]:
            return False, "el historial de git no se ha vuelto a leer"
        return True, "la nueva lectura del historial ya no lo encuentra"
    if fuente == "sin_vigilar":
        ok = any(isinstance(sin_vigilar(d), list) for d in informes.values()) and estado.comprobado(codigo)
        return ok, "ya se vigilan o han dejado de aparecer" if ok else "hoy no se ha vuelto a buscar dominios sin vigilar"

    if fuente in ("puertos", "abuseipdb"):
        # Son de la IP, no del dominio: vale que la haya mirado el escaneo de cualquiera.
        motivo = "hoy no se ha escaneado ningún dominio con esa IP"
        for d in informes.values():
            ok, m = _ip_comprobada(o, d)
            if ok:
                return True, m
            en_inventario = any(o.get("ip") in (a.get("ips") or []) + (a.get("ipv6") or [])
                                for a in ((d.get("discovery") or {}).get("inventario") or {}).get("activos") or [])
            if en_inventario or len(informes) == 1:
                motivo = m
        return False, motivo

    data = informes.get(dominio)
    if data is None:
        return False, f"hoy no se ha escaneado {dominio}"
    threat, disc = data.get("threat_intel") or {}, data.get("discovery") or {}
    dw = threat.get("darkweb") or {}
    ds = dw.get("dark_sources") or {}
    if fuente == "brechas":
        for r in (dw.get("breaches") or {}).get("results") or []:
            if isinstance(r, dict) and r.get("email") == o.get("correo") and not r.get("no_comprobado"):
                return "no_comprobado" in r or "consulta" in (dw.get("breaches") or {}) \
                    or not (dw.get("breaches") or {}).get("unchecked_emails"), "el correo ya no figura en brechas"
        return False, "hoy no se ha comprobado ese correo"
    if fuente == "infostealer":
        ok = estado.comprobado(ds.get("infostealer"))
        return ok, "la fuente ya no da ninguna cuenta" if ok else f"infostealers: {estado.texto(ds.get('infostealer'))}"
    if fuente == "software":
        # Lo que solo ha visto Shodan va por IP, sin nombre: se cierra con Shodan.
        ips = [h for h in o.get("hosts") or [] if _es_ip(h)]
        o = {**o, "hosts": [h for h in o.get("hosts") or [] if h not in ips]}
        producto, _, version = str(hallazgo.get("clave") or "").partition(":")[2].rpartition(" ")
        for ip in ips:
            vistas = _versiones_shodan(threat, ip)
            if vistas is None:
                return False, f"hoy no se ha podido consultar {ip} en Shodan"
            if (producto.lower(), version) in vistas:
                return None, f"Shodan sigue viendo {producto} {version} en {ip}"
        if ips and not o["hosts"]:
            return True, "Shodan ya no ve esa versión en la máquina"
        for c, nombre in ((_consulta_fingerprint(threat), "la detección de tecnologías"),
                          (_consulta_vulnerabilidades(threat), "la búsqueda de CVE")):
            if c["estado"] != estado.OK:
                return False, f"{nombre} no terminó" + (f" ({c['motivo']})" if c.get("motivo") else "")
        falta = _hosts_revisados(o, disc, lambda a: bool(a.get("http")) or a.get("estado_web") not in ("", None, "sin_web"))
        mudos = [] if falta else _sin_version(o, threat, disc, hallazgo)
        if mudos:
            return False, (f"{', '.join(_lista(mudos, 3))} ya no dice su versión, y ocultarla no la actualiza: "
                           f"mirar la versión en la máquina y, si está corregida, cerrarlo a mano")
        return not falta, falta or "ya no se detecta esa versión con fallos conocidos"
    if fuente in ("tls", "codigo"):
        falta = _hosts_revisados(o, disc, lambda a: bool((a.get("tls") or {}).get("comprobado")))
        siguen = _siguen(o, disc, lambda a: (a.get("tls") or {}).get("comprobado") and _mismo_certificado(a, hallazgo))
        # Lo que está en la lista de registros a borrar se sigue desde esa otra ficha.
        borrar = {b.get("host") for b in ((disc.get("higiene_dns") or {}).get("acciones") or {}).get("borrar") or []}
        if set(siguen) - borrar:
            return None, f"sigue con el mismo certificado: {', '.join(_lista(sorted(set(siguen) - borrar), 3))}"
        return not falta, falta or ("los nombres que quedan están en la lista de registros DNS a borrar" if siguen
                                    else "los nombres sirven ya otro certificado o se han dado de baja")
    if fuente == "cname":
        falta = _hosts_revisados(o, disc, lambda a: bool(a.get("http")))
        return not falta, falta or "el nombre ya no lleva a un recurso borrado"
    if fuente == "correo_dns":
        controles = _bloque(data, "correo_dns").get("controles") or {}
        faltan = [c for c in o.get("controles") or [] if not estado.comprobado(controles.get(_control(c)))]
        return not faltan, f"hoy no se ha podido leer {', '.join(faltan)}" if faltan else "el DNS ya lo publica bien"
    if fuente == "parecidos":
        res = _bloque(data, "dominios_parecidos")
        if not estado.comprobado(res):
            return False, "hoy no se han podido mirar todos los dominios parecidos"
        # Que deje de ser «nuevo» no lo resuelve: tiene que haber desaparecido o estar revisado.
        siguen = [f["dominio"] for f in res.get("registrados") or [] if f.get("dominio") in (o.get("nombres") or [])
                  and not (f.get("revisado") or f.get("ip_propia") or f.get("aparcado") or f.get("mx") == [])]
        return not siguen, f"sigue registrado, con correo y sin revisar: {', '.join(siguen[:3])}" if siguen \
            else "ya no están registrados, no tienen correo o están revisados"
    if fuente == "ficheros":
        c = ((disc.get("inventario") or {}).get("cobertura") or {}).get("ficheros") or {}
        if c.get("estado") not in (estado.OK, estado.PARCIAL):
            return False, "hoy no se han buscado ficheros expuestos" + (f" ({c['motivo']})" if c.get("motivo") else "")
        falta = _hosts_revisados(o, disc, lambda a: bool(a.get("ficheros_mirados")))
        return not falta, falta or "se ha vuelto a pedir y ya no se descarga"
    if fuente == "web":
        falta = _hosts_revisados(o, disc, lambda a: bool(a.get("estado_web")))
        if hallazgo.get("tipo") == "servicio_caido":
            # Que deje de contestar del todo es peor que el error, no un arreglo.
            mal = _siguen(o, disc, lambda a: a.get("estado_web") and a["estado_web"] not in _WEB_RESPONDE)
            if mal:
                return None, f"sigue sin responder bien: {', '.join(_lista(mal, 3))}"
            return not falta, falta or "los servicios vuelven a responder o se han dado de baja"
        return not falta, falta or "los servicios ya no lo muestran"
    if fuente == "higiene":
        ok = estado.comprobado(disc.get("higiene_dns")) and estado.comprobado(disc.get("inventario"))
        return ok, "la higiene DNS ya no lo lista" if ok else "hoy no se ha hecho la higiene DNS"
    if fuente == "leaksites":
        c = _de_seccion(ds, "leaksites", "leaksites_hits")
        ok = bool(c) and c["estado"] == estado.OK
        return ok, "ya no aparece en el sitio" if ok else "hoy no se han podido leer todos los sitios de filtraciones"
    if fuente == "whois":
        ok = bool(_caducidad_dominio(disc))
        return ok, "el dominio está renovado" if ok else "el WHOIS no ha respondido"
    return False, f"fuente desconocida ({fuente})"


def _vigilancia_comprobada(o: Dict, v: Dict) -> Tuple[bool, str]:
    if not v or v.get("status") != "ok":
        return False, "hoy no se ha pasado la lista de vigilancia"
    termino = str(o.get("termino") or "").lower()
    por_capa = {c.get("clave"): c for c in v.get("cobertura") or []}
    for capa in o.get("capas") or []:
        c = por_capa.get(capa) or {}
        buscados = {str(t).lower() for t in c.get("terminos_buscados") or []}
        pendientes = {str(t).lower() for t in c.get("terminos_pendientes") or []}
        if termino not in buscados or termino in pendientes or c.get("estado") not in ("ok", "parcial"):
            return False, f"hoy no se buscó «{o.get('termino')}» en {c.get('fuente') or capa}" \
                + (f" ({c['motivo']})" if c.get("motivo") else "")
    return True, "se ha vuelto a buscar y ya no aparece"


# ------------------------------------------------------------
# Alarmas de la plataforma externa
# ------------------------------------------------------------
_RE_ALARMA_NOMBRE = re.compile(r"\b(?:Domain|Company Subdomain|Subdomain|Hostname|Host|URL)\s*:\s*(?:https?://)?"
                               r"([a-z0-9_*-]+(?:\.[a-z0-9_-]+)+)", re.IGNORECASE)
_RE_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_RE_ALARMA_CORREGIDAS = re.compile(r"Patched Versions?\s*:\s*([0-9][0-9.\s/,]*)", re.IGNORECASE)
_RE_ALARMA_AFECTADAS = re.compile(r"Affected Versions?\s*:\s*(.+?)(?=\s(?:Patched|Exploit|Fixed|Domain|Source|Company)\b|$)", re.IGNORECASE)
_ORDEN_RIESGO = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
_ALARMA_CERRADA = ("RESOLVED", "CLOSED", "FALSE_POSITIVE", "FALSE POSITIVE", "MITIGATED", "ARCHIVED")


def _version(texto: str) -> Tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(texto))[:4])


def leer_alarma(i: Dict) -> Dict:
    """Saca de una alarma lo que hace falta para actuar (a qué nombre afecta, qué CVE,
    qué versiones lo corrigen) ANTES de recortar su texto."""
    texto = " ".join(str(i.get("alarm_text") or "").replace("\xa0", " ").split())
    texto = re.sub(r"^None\s+", "", texto)
    contenido = i.get("content") if isinstance(i.get("content"), dict) else {}
    nombres = _RE_ALARMA_NOMBRE.findall(texto)
    nombres += [str(contenido.get(k)) for k in ("subdomain", "domain") if contenido.get(k)]
    activos = [str(a.get("value")) for a in i.get("alarm_related_assets") or [] if isinstance(a, dict) and a.get("value")]
    nombres += [a for a in activos if "@" not in a and re.fullmatch(r"[\w*-]+(\.[\w-]+)+", a)
                and not re.fullmatch(r"[\d.]+", a)]
    tipo = i.get("alarm_type_details") if isinstance(i.get("alarm_type_details"), dict) else {}
    m, af = _RE_ALARMA_CORREGIDAS.search(texto), _RE_ALARMA_AFECTADAS.search(texto)
    return {
        "id": str(i.get("alarm_id") or "?"), "riesgo": str(i.get("alarm_risk_level") or "").upper(),
        "fecha": str(i.get("date") or "")[:10], "titulo": " ".join(str(tipo.get("alarm_generic_title") or "").split()),
        "texto": texto, "correos": [a for a in activos if "@" in a],
        "nombres": list(dict.fromkeys(n.lower() for n in nombres)),
        "cves": list(dict.fromkeys(c.upper() for c in _RE_CVE.findall(texto))),
        "corregidas": [v for v in re.split(r"[\s/,]+", m.group(1)) if re.fullmatch(r"\d+(\.\d+)+", v.strip("."))] if m else [],
        "afectadas": af.group(1).strip()[:120] if af else "", "rangos": _rangos(af.group(1) if af else ""),
    }


def _rangos(texto: str) -> List[Tuple[Tuple[int, ...], Tuple[int, ...]]]:
    """Rangos «6.9.0–6.9.4» de una alarma. Vacío si queda alguna versión escrita de otra
    forma: a medias no se puede decir que una versión no esté afectada."""
    patron = r"(\d+(?:\.\d+)+)\s*(?:[–—-]|to|through)\s*(\d+(?:\.\d+)+)"
    if re.search(r"[\d<>≤≥]", re.sub(patron, "", texto)):
        return []
    return [(_version(a), _version(b)) for a, b in re.findall(patron, texto)]


def _fuera_de_rango(version: str, rangos: List) -> bool:
    """Una versión a medias («6.9») puede ser cualquiera de su rama: solo está fuera si lo está la rama entera."""
    v = _version(version)
    return bool(rangos and v) and not any(a[:len(v)] <= v and v[:len(b)] <= b for a, b in rangos)


def _situacion_version(alarma: Dict, techs: List[Tuple[str, str]]) -> Tuple[str, bool]:
    """Cruza las versiones corregidas de la alarma con lo que se detecta hoy en ese
    nombre. Devuelve (frase, ¿parece corregido?). La alarma no siempre dice de qué
    producto habla: si no lo dice, solo se concluye cuando hay un único candidato."""
    corregidas = [_version(v) for v in alarma["corregidas"]]
    if not corregidas or not techs:
        return "", False
    ficha = (alarma["titulo"] + " " + alarma["texto"]).lower()
    citadas = [t for t in techs if re.search(rf"\b{re.escape(t[0].lower())}\b", ficha)]
    mayores = {v[0] for v in corregidas}
    candidatas = citadas or [t for t in techs if _version(t[1])[:1] and _version(t[1])[0] in mayores and "." in t[1]]
    if len(candidatas) > 1 and all(_fuera_de_rango(v, alarma.get("rangos")) for _, v in candidatas):
        return (f"hoy se ven {', '.join(f'{n} {v}' for n, v in candidatas[:5])}, ninguna entre las versiones afectadas: "
                "probablemente resuelta, confirmar y cerrarla. Que hoy esté corregido no descarta que entraran antes"), True
    if len(candidatas) != 1:
        vistas = ", ".join(f"{n} {v}" for n, v in candidatas[:5])
        return (f"hoy se ven {vistas}: comparar con la versión corregida" if vistas else ""), False
    nombre, ver = candidatas[0]
    v = _version(ver)
    rama = [c for c in corregidas if c[:2] == v[:2]]
    hecha = any(v >= c for c in rama) if rama else v > max(corregidas)
    supuesto = "" if citadas else f"si la alarma se refiere a {nombre}, "
    if hecha:
        return (f"{supuesto}hoy se ve {nombre} {ver}, igual o posterior a la corregida: probablemente resuelta, "
                f"confirmar y cerrarla. Que hoy esté corregido no descarta que entraran antes"), True
    return f"{supuesto}hoy se ve {nombre} {ver}, ANTERIOR a la corregida: sigue afectado", False


def _tecnologias(threat: Dict) -> Dict[str, List[Tuple[str, str]]]:
    """{nombre: [(tecnología, versión)]} de lo detectado hoy, solo con versión."""
    out: Dict[str, List[Tuple[str, str]]] = {}
    for t in (threat.get("fingerprinting") or {}).get("results") or []:
        ver = str(t.get("version") or "") if isinstance(t, dict) else ""
        if not re.search(r"\d", ver):
            continue
        host = re.sub(r"^https?://", "", str(t.get("url") or "")).split("/")[0].split(":")[0].lower()
        par = (str(t.get("technology") or ""), ver)
        if host and par not in out.setdefault(host, []):
            out[host].append(par)
    return out


def _linea_alarma(a: Dict, activos: Dict[str, Dict], techs: Dict[str, List], hoy: str) -> Tuple[str, str]:
    """(línea de evidencia, ¿hoy sigue pareciendo un riesgo?: «si», «no» o «?» si este
    informe no conoce el nombre, que puede ser de otro de los dominios)."""
    dias = _dias_entre(a["fecha"], hoy) if a["fecha"] else None
    trozos = [f"{a['riesgo'] or 'sin nivel'}", ", ".join(a["nombres"]) or "sin nombre concreto",
              f"alarma {a['id']} del {a['fecha'] or '?'}" + (f", abierta hace {dias} días" if dias else ""),
              a["titulo"], " / ".join(a["cves"]),
              f"afecta a {a['afectadas']}" if a["afectadas"] else "",
              f"corregido en {' / '.join(a['corregidas'])}" if a["corregidas"] else ""]
    if not a["cves"]:
        trozos.append(a["texto"][:150])
    vivos, hoy_txt = [] if a["nombres"] else ["si"], []
    for n in a["nombres"]:
        act = activos.get(n)
        if act is None:
            vivos.append("?")
            continue
        if not act.get("resuelve"):
            # Un NXDOMAIN es una baja; un DNS que no contesta no lo es.
            baja = act.get("estado_dns") in _DNS_BAJA
            vivos.append("no" if baja else "?")
            hoy_txt.append(f"{n}: hoy {'no existe en el DNS' if baja else 'no resuelve'}")
            continue
        # «www» y el dominio a secas suelen ser el mismo sitio: solo si comparten IP.
        pareja = n[4:] if n.startswith("www.") else "www." + n
        vistas = list(techs.get(n) or [])
        if set((activos.get(pareja) or {}).get("ips") or []) & set(act.get("ips") or []):
            vistas += [t for t in techs.get(pareja) or [] if t not in vistas]
        frase, corregida = _situacion_version(a, vistas)
        vivos.append("no" if corregida else "si")
        hoy_txt.append(f"{n} ({', '.join((act.get('ips') or [])[:2])}): "
                       + (frase or "sin versión detectada hoy con la que comparar"))
    return " · ".join(t for t in trozos + hoy_txt if t), next(v for v in ("si", "?", "no") if v in vivos)


# ------------------------------------------------------------
# Certificados y dominios
# ------------------------------------------------------------
# Nombres que Microsoft 365 obliga a apuntar a sus servidores: allí nunca hay un
# certificado con nuestro nombre, y no hay nada que arreglar.
_ETIQUETAS_M365 = {"autodiscover", "enterpriseregistration", "enterpriseenrollment", "lyncdiscover", "sip", "msoid"}


def _caducidad_dominio(disc: Dict) -> str:
    """Fecha de caducidad del registro del dominio según el WHOIS (AAAA-MM-DD), o ""."""
    w = disc.get("whois") if isinstance(disc.get("whois"), dict) else {}
    fechas = re.findall(r"\d{4}-\d{2}-\d{2}", str(w.get("expiration_date") or ""))
    # Registro y registrador pueden dar dos; tras renovar, una tarda en ponerse al día.
    return max(fechas) if fechas else ""


_RE_CADENA = re.compile(r"cadena|intermedio|no cubre|autofirmado|no verificable|negociación", re.IGNORECASE)


def _de_certificados(disc: Dict, dominio: str, hoy: str) -> List[Dict]:
    from . import cambios_amenazas as ca
    recs: List[Dict] = []
    inv = disc.get("inventario") or {}
    activos = {a.get("host"): a for a in inv.get("activos") or [] if isinstance(a, dict)}
    # Un nombre muerto que hay que BORRAR no necesita certificado: no se pide
    # renovar lo que se va a dar de baja.
    a_borrar = {b.get("host") for b in ((disc.get("higiene_dns") or {}).get("acciones") or {}).get("borrar") or []}
    propios = ca.certificados(inv)
    renovado: Dict[str, Dict] = {}
    for c in propios:
        if c["dias"] > 45 and c["dias"] > (renovado.get(c["cn"]) or {}).get("dias", 0):
            renovado[c["cn"]] = c

    def _pista(cn: str) -> str:
        c = renovado.get(cn)
        return (f"Ya hay uno renovado de «{cn}» (caduca el {c['caduca_el']}) en {len(c['hosts'])} nombre(s): "
                f"solo falta instalarlo aquí.") if c else ""

    caducados: Dict[str, List[str]] = {}
    cadena: Dict[str, str] = {}
    problemas = [c for c in inv.get("certificados_con_problemas") or [] if isinstance(c, dict)]
    # Esa lista deja fuera los nombres sin servicio detrás. Si sirven el certificado
    # caducado también cuentan: quien arregle solo los demás creerá haber terminado.
    listados = {c.get("host") for c in problemas}
    problemas += [{"host": h, "problema": a["tls"]["problema"]} for h, a in activos.items()
                  if h not in listados and a.get("estado_web") == "sin_backend" and (a.get("tls") or {}).get("comprobado")
                  and "CADUCADO" in str(a["tls"].get("problema") or "").upper()]
    for c in problemas:
        if c.get("host") in a_borrar:
            continue
        prob, host = str(c.get("problema") or ""), str(c.get("host") or "")
        if "CADUCADO" in prob.upper():
            tls = (activos.get(host) or {}).get("tls") or {}
            clave = f"{tls['cn']}:{tls['caduca_el']}" if tls.get("cn") and tls.get("caduca_el") else f"{dominio}:{prob}"
            caducados.setdefault(clave, []).append(host)
        elif _RE_CADENA.search(prob):
            if host.split(".")[0] not in _ETIQUETAS_M365:
                cadena[host] = f"{host}: {_corto(prob, 110)}"
    for clave, hosts in caducados.items():
        cn, _, cuando = clave.partition(":")
        propio = not clave.startswith(f"{dominio}:CADUCADO")
        donde = {}
        for h in hosts:
            a = activos.get(h) or {}
            donde[h] = {"ip": (a.get("ips") or [""])[0], "cubre": (a.get("tls") or {}).get("cubre_nombre") is not False,
                        "vivo": a.get("estado_web") != "sin_backend"}
        # Instalar el renovado solo sirve a los nombres que ese certificado cubre.
        r = _rec("cert_caducado", f"cert:{clave}", "",
                 [_pista(cn) if propio and any(d["cubre"] for d in donde.values()) else ""], dominio,
                 plazo=None if any(d["vivo"] for d in donde.values()) else "ESTE MES",
                 origen={"fuente": "tls", "dominio": dominio, "hosts": sorted(hosts)}, elementos=hosts)
        r["hosts"], r["certificado"] = hosts, donde
        r["plantilla"] = (f"El certificado «{cn}» caducó el {cuando} y lo siguen sirviendo {{n}} nombre(s)." if propio
                          else f"{{n}} nombre(s) de {dominio} con certificado {cuando.lower()}.")
        _recomponer(r)
        recs.append(r)
    for c in propios:
        tramo = ca.tramo_cert(c["dias"], c["emisor"])
        hosts = [h for h in c["hosts"] if h not in a_borrar]
        if not tramo or not hosts:
            continue
        plazo = next(p for tope, _, p in ca.TRAMOS_CERT if tope == tramo)
        r = _rec("cert_por_caducar", f"cert:{c['clave']}", "",
                 [f"Caduca el {c['caduca_el']}: quedan {c['dias']} día(s). Emisor: {c['emisor'] or 'no consta'}.",
                  f"Está en {len(c['ips'])} IP(s) de {dominio}: {', '.join(_lista(c['ips'], 8))}", _pista(c["cn"])],
                 dominio, plazo=plazo, origen={"fuente": "tls", "dominio": dominio, "hosts": hosts}, elementos=[f"{tramo} días"])
        r["hosts"] = hosts
        r["plantilla"] = f"El certificado «{c['cn']}» caduca en {c['dias']} día(s) ({c['caduca_el']}); lo sirven {{n}} nombre(s)."
        _recomponer(r)
        recs.append(r)
    if cadena:
        recs.append(_rec("cert_cadena", f"cert_cadena:{dominio}",
                         f"{len(cadena)} nombre(s) de {dominio} con el certificado mal instalado.",
                         _lista(sorted(cadena.values()), donde=_fichero(dominio, "inventario_activos_*.csv")), dominio,
                         origen={"fuente": "tls", "dominio": dominio, "hosts": sorted(cadena)}, elementos=list(cadena)))
        recs[-1]["plantilla"] = f"{{n}} nombre(s) de {dominio} con el certificado mal instalado."
    caduca = _caducidad_dominio(disc)
    dias = _dias_entre(hoy, caduca) if caduca else None
    if dias is not None and dias <= 45:
        plazo = "HOY" if dias <= 7 else "ESTA SEMANA" if dias <= 21 else "ESTE MES"
        recs.append(_rec("dominio_por_caducar", f"dominio:{dominio}:{caduca}",
                         f"El registro de {dominio} " + (f"caduca en {dias} día(s) ({caduca})." if dias >= 0
                                                        else f"consta como caducado desde el {caduca}."),
                         [f"WHOIS de {dominio}: caducidad {caduca}"], dominio, plazo=plazo,
                         origen={"fuente": "whois", "dominio": dominio}, elementos=[plazo]))
    return recs


# ------------------------------------------------------------
# Puertos y paneles
# ------------------------------------------------------------
def _confirmacion(ip: str, puerto: int) -> Dict:
    """Lo que alguien confirmó con una sonda para ese puerto (confirmaciones_nmap.json)."""
    from .nmap_import import CONFIRMACIONES
    return CONFIRMACIONES.get((ip, "tcp", puerto)) or {}


_ORDEN_PUERTO = {"critico": 0, "alto": 1}


def _peor_puerto(q: Optional[Dict], p: Dict) -> Dict:
    """De dos apuntes del mismo puerto (otro nombre, otro dominio), el que manda: lo visto hoy
    antes que un recuerdo, después lo más grave y, si empatan, el que ya estaba."""
    def _peso(x: Dict) -> Tuple:
        return bool(x.get("visto_el")), _ORDEN_PUERTO.get(x["riesgo"], 2)
    return p if not q or _peso(p) < _peso(q) else {**q, "desde": p["desde"], "nuevo": p["nuevo"]}


def _nivel_en_su_entorno(activo: Dict, puerto: int, nivel: str) -> str:
    """El riesgo de un puerto como lo cuenta el inventario (`evaluar_riesgo`): fuera de
    producción, uno que no es web sube un escalón y nunca baja de alto."""
    entorno = activo.get("entorno_info") or {}
    if not entorno.get("no_productivo") or entorno.get("maquina_de_produccion") or puerto in (80, 443):
        return nivel
    return "critico" if nivel in _ORDEN_PUERTO else "alto"


def _de_puertos(disc: Dict, dominio: str, historico: Dict[str, Dict[int, str]] = None,
                threat: Dict = None) -> List[Dict]:
    """Puertos de riesgo crítico o alto, UNA ficha por IP: quien lo cierra toca una
    regla del cortafuegos, no treinta nombres.

    Los que se vieron abiertos otro día y hoy no se han podido mirar también cuentan, como
    en el inventario. Si en la IP no hay otra cosa, la ficha lleva `historica`: el
    seguimiento no la toma por algo visto hoy."""
    inv = disc.get("inventario") or {}
    por_ip: Dict[str, Dict] = {}
    for a in inv.get("activos") or []:
        if not isinstance(a, dict):
            continue
        de_hoy = list(a.get("puertos_abiertos") or [])
        mirados = {int(p["puerto"]) for p in de_hoy}
        for p in de_hoy + [p for p in a.get("puertos_historicos") or [] if int(p["puerto"]) not in mirados]:
            ip = p.get("ip") or ((a.get("ips") or ["?"])[0])
            num = int(p["puerto"])
            conf = _confirmacion(ip, num)
            base = str(conf.get("criticidad") or "").strip().lower().replace("í", "i") or str(p.get("riesgo_base") or "")
            nivel = _nivel_en_su_entorno(a, num, base)
            if nivel not in _ORDEN_PUERTO:
                continue
            g = por_ip.setdefault(ip, {"puertos": {}, "hosts": [], "ajeno": True, "entornos": set(), "donde": set(),
                                       "otra_ip": True})
            g["otra_ip"] = g["otra_ip"] and bool(p.get("otra_ip"))
            confirmado = bool(conf) or str(p.get("identificacion") or "") == "confirmado"
            desde = ((historico or {}).get(ip) or {}).get(num) or str(p.get("primera_vez") or "")
            q = g["puertos"].get(str(num))
            motivo = str(conf.get("motivo") or p.get("motivo") or "")
            if nivel != base:
                motivo = " · ".join(x for x in (motivo, "sube un escalón porque no es de producción") if x)
            este = {
                "servicio": str(conf.get("producto") or conf.get("servicio") or p.get("servicio") or "desconocido"),
                "riesgo": nivel, "motivo": motivo,
                "identificacion": "confirmado con una sonda" if confirmado else "supuesto por el número de puerto",
                "desde": min(x for x in (desde, (q or {}).get("desde")) if x) if desde or (q or {}).get("desde") else "",
                "nuevo": bool(p.get("es_nuevo")) and (q or {"nuevo": True})["nuevo"],
                **({"visto_el": str(p["visto_el"])} if p.get("visto_el") else {})}
            g["puertos"][str(num)] = _peor_puerto(q, este)
            g["hosts"].append(a.get("host", ""))
            g["ajeno"] = g["ajeno"] and bool(a.get("es_tercero") or a.get("tras_cdn"))
            if (a.get("entorno_info") or {}).get("entorno"):
                g["entornos"].add(a["entorno_info"]["entorno"])
            g["donde"].add(" ".join(x for x in (a.get("proveedor"), a.get("region")) if x)
                           + (f", {a['infra_conocida']}" if a.get("infra_conocida") else ", sin declarar en la infraestructura conocida"))
    recs = []
    for ip, g in por_ip.items():
        critico = any(p["riesgo"] == "critico" for p in g["puertos"].values())
        if g["ajeno"] and not critico:
            continue        # 8443 y similares en un CDN o un SaaS: es su servicio, no una puerta nuestra
        sin_mirar = {n: p for n, p in g["puertos"].items() if p.get("visto_el")}
        historica = len(sin_mirar) == len(g["puertos"])
        notas = []
        if not historica:
            # Lo de hoy es lo que se sigue; lo que no se pudo mirar se cuenta, sin darlo por visto.
            g["puertos"] = {n: p for n, p in g["puertos"].items() if n not in sin_mirar}
            notas = [f"Además, el {n}/tcp ({p['servicio']}, riesgo {p['riesgo'].replace('critico', 'crítico')}) se vio abierto el "
                     f"{_bonita_fecha(p['visto_el'])} y no se ha comprobado hoy." for n, p in sorted(sin_mirar.items())]
        r = _rec("puerto_expuesto", f"puerto:{ip}", "",
                 ["La máquina es de un tercero (SaaS o CDN): preguntar al proveedor, no se puede cerrar desde aquí."
                  if g["ajeno"] else ""] + notas
                 + [t for n, t in sorted(_servicios_shodan(threat or {}, ip).items()) if str(n) in g["puertos"]], dominio,
                 plazo="ESTE MES" if g["ajeno"] else "HOY" if critico else "ESTA SEMANA",
                 origen={"fuente": "puertos", "ip": ip, "puertos": sorted(int(x) for x in g["puertos"])},
                 no_nueva="el puerto se vio abierto en un barrido anterior y hoy no se ha mirado" if historica else "")
        r["hosts"], r["puertos"] = sorted(set(g["hosts"])), g["puertos"]
        r["lugares"], r["entornos"] = sorted(g["donde"]), sorted(g["entornos"])
        r["plantilla_puertos"] = ((f"La IP {ip} tiene abiertos a Internet" if not historica
                                   else f"Nombres que hoy van a la IP {ip} tenían abiertos a Internet en otra dirección, sin comprobar hoy en esta"
                                   if g["otra_ip"] else f"La IP {ip} tenía abiertos a Internet, sin comprobar hoy")
                                  + ": {puertos}. Apuntan a ella {n} nombre(s).")
        if historica:
            r["historica"], r["visto"] = True, max(p["visto_el"] for p in g["puertos"].values())
        _recomponer(r)
        recs.append(r)
    return recs


def _de_paneles(disc: Dict, dominio: str, cubiertos: set) -> List[Dict]:
    """Paneles de administración accesibles y cualquier activo CRÍTICO que ninguna otra
    ficha haya recogido: lo que el inventario llama crítico no puede faltar aquí."""
    por_ip: Dict[Tuple[str, str], List[Tuple[str, List[str], bool]]] = {}
    for a in (disc.get("inventario") or {}).get("activos") or []:
        if not isinstance(a, dict):
            continue
        donde = " ".join(sorted(a.get("ips") or [])) or a.get("host", "?")
        # Un fichero publicado va en su propia ficha: solo se vuelve a mirar cuando se pide
        # (INVENTARIO_FICHEROS_EXPUESTOS), y que la web conteste no dice que lo hayan quitado.
        ficheros = [f"fichero sensible descargable: {f.get('que', '')} en {f.get('url', '')}"
                    for f in a.get("ficheros_expuestos") or []]
        if ficheros:
            por_ip.setdefault(("ficheros", donde), []).append((a.get("host", ""), ficheros, True))
        riesgo = a.get("riesgo") or {}
        motivos = [str(m) for m in riesgo.get("motivos") or []]
        paneles = [m for m in motivos if m.startswith("panel ")]
        critico = riesgo.get("nivel") == "CRÍTICO" and not ficheros
        if paneles or (critico and a.get("host") not in cubiertos):
            por_ip.setdefault(("panel", donde), []).append((a.get("host", ""), paneles or motivos, critico))
    return [_panel(f"{que}:{donde}", donde, filas, "web" if que == "panel" else "ficheros", dominio)
            for (que, donde), filas in por_ip.items()]


def _panel(clave: str, donde: str, filas: List[Tuple[str, List[str], bool]], fuente: str, dominio: str) -> Dict:
    """Ficha de lo expuesto en una máquina. `filas`: [(nombre, motivos, ¿es crítico?)]."""
    hosts = [h for h, _, _ in filas]
    r = _rec("panel_expuesto", clave, "", _lista([f"{h}: {'; '.join(ms)}" for h, ms, _ in filas], 15), dominio,
             plazo="HOY" if any(c for _, _, c in filas) else None,
             origen={"fuente": fuente, "dominio": dominio, "hosts": hosts},
             elementos=[m for _, ms, _ in filas for m in ms], marcas=[f"afecta a {h}" for h in hosts])
    r["hosts"] = hosts
    r["plantilla"] = f"{filas[0][1][0]} ({donde}, {{n}} nombre(s))."
    _recomponer(r)
    return r


# Fichas que explican por qué un activo tiene riesgo alto o crítico.
_EXPLICAN_RIESGO = ("puerto_expuesto", "panel_expuesto", "servicio_abandonado", "dns_borrar", "cert_caducado")


def _sin_ficha(disc: Dict, dominio: str, recs: List[Dict]) -> List[Dict]:
    """Activos que el inventario da por ALTO o CRÍTICO y que ninguna ficha ha recogido."""
    cubiertos = {h for r in recs if r["tipo"] in _EXPLICAN_RIESGO
                 for h in [*(r.get("hosts") or []), *r["elementos"], *(h for o in r["origen"] for h in o.get("hosts") or [])]}
    out: List[Dict] = []
    por_ip: Dict[str, List[Tuple[str, List[str], bool]]] = {}
    for a in (disc.get("inventario") or {}).get("activos") or []:
        riesgo = (a.get("riesgo") or {}) if isinstance(a, dict) else {}
        if riesgo.get("nivel") not in ("ALTO", "CRÍTICO") or a.get("host") in cubiertos:
            continue
        host, motivos = a.get("host", "?"), [str(m) for m in riesgo.get("motivos") or []] or ["sin motivo anotado"]
        if riesgo["nivel"] == "ALTO" and (a.get("es_tercero") or a.get("tras_cdn")) and all(
                m.startswith(("puerto ", "entorno no productivo")) for m in motivos):
            continue        # el mismo criterio que en _de_puertos: es el servicio de otro, no una puerta nuestra
        cname = next((m for m in motivos if m.startswith("CNAME ")), "")
        if cname:
            out.append(_rec("servicio_abandonado", f"abandonado:{host}", f"{host}: {cname}.",
                            [f"CNAME: {host} → {c}" for c in (a.get("cnames") or [])[-1:]], dominio, plazo="ESTA SEMANA",
                            origen={"fuente": "cname", "dominio": dominio, "hosts": [host]}, elementos=(a.get("cnames") or [])[-1:]))
        else:
            donde = " ".join(sorted(a.get("ips") or [])) or host
            por_ip.setdefault(donde, []).append((host, motivos, riesgo["nivel"] == "CRÍTICO"))
    return out + [_panel(f"panel:{donde}", donde, filas, "web", dominio) for donde, filas in por_ip.items()]


# ------------------------------------------------------------
# Servicios abandonados, correo, certificados y dominios parecidos
# ------------------------------------------------------------
def _de_abandonados(disc: Dict, dominio: str) -> List[Dict]:
    """Nombres cuyo CNAME lleva a un recurso borrado de un proveedor. La prueba son dos
    cosas a la vez: el destino y la página de error de ese mismo proveedor."""
    inv = disc.get("inventario") or {}
    recs = []
    for c in inv.get("cnames_reclamables") or []:
        if not (isinstance(c, dict) and c.get("host")):
            continue
        quiza = c.get("reclamable") == "posible"
        recs.append(_rec("servicio_abandonado", f"abandonado:{c['host']}",
                         f"{c['host']} apunta a un recurso borrado de {c.get('servicio', '?')}: otra persona "
                         + ("quizá pueda" if quiza else "puede") + " crearlo y publicar con nuestro nombre.",
                         [f"CNAME: {c['host']} → {c.get('cname', '?')}",
                          f"{c.get('servicio', '?')} contesta que ese recurso no existe",
                          f"Se puede reclamar: {c['nota']}" if c.get("nota") else ""], dominio,
                         origen={"fuente": "cname", "dominio": dominio, "hosts": [c["host"]]}, elementos=[c.get("cname")]))
    muertos = [a for a in inv.get("activos") or [] if isinstance(a, dict)
               and (a.get("servicio_abandonado") or {}).get("reclamable") == "no"]
    if muertos:
        recs.append(_rec("servicio_abandonado", f"abandonado_muerto:{dominio}",
                         f"{len(muertos)} nombre(s) de {dominio} apuntan a un recurso borrado que nadie más puede reclamar.",
                         _lista(f"{a['host']} → {a['servicio_abandonado'].get('cname', '?')} "
                                f"({a['servicio_abandonado'].get('servicio', '?')})" for a in muertos), dominio,
                         plazo="CUANDO SE PUEDA",
                         origen={"fuente": "cname", "dominio": dominio, "hosts": [a["host"] for a in muertos]},
                         elementos=[a["host"] for a in muertos]))
    return recs


_PLAZO_PRIORIDAD = {"Crítica": "HOY", "Alta": "ESTA SEMANA", "Media": "ESTE MES", "Baja": "CUANDO SE PUEDA"}


def _control(nombre: str) -> str:
    """«MTA-STS» → «mta_sts», como se llama en `controles` de correo_dns."""
    return str(nombre).lower().replace("-", "_")


def _de_correo(data: Dict, dominio: str) -> List[Dict]:
    """Problemas de la protección del correo que se han LEÍDO en el DNS. Un control que
    no contestó no da ninguno."""
    from unicodedata import normalize
    correo = _bloque(data, "correo_dns")
    controles = correo.get("controles") or {}
    vale: List[Tuple[Dict, str, str]] = []
    for p in correo.get("problemas") or []:
        c = controles.get(_control(p.get("control"))) or {}
        # Anunciado en el DNS pero con la web de la política sin contestar hoy: no es una
        # mala configuración demostrada, puede ser un corte. Un 404 sí lo es.
        if c.get("estado") == "error" and not estado.comprobado(c) and "HTTP 4" not in str(c.get("detalle")):
            continue
        if _PLAZO_PRIORIDAD.get(p.get("prioridad")):
            vale.append((p, _PLAZO_PRIORIDAD[p["prioridad"]], str(c.get("registro") or "")[:200]))
    if not vale:
        return []
    # Una ficha por dominio: es un solo trabajo, sobre la misma zona DNS. Lo que obliga va
    # delante; lo que solo mejora, detrás y con su plazo.
    vale.sort(key=lambda x: _ORDEN_PLAZO[x[1]])
    serios = [x for x in vale if x[0]["prioridad"] != "Baja"]
    menores = len(vale) - len(serios)
    ev = [correo.get("veredicto", "")]
    marcas, niveles = [], {}
    for p, plazo, registro in vale:
        ev.append(("" if p["texto"].startswith(f"{p['control']}:") else f"{p['control']}: ") + f"{p['texto']} Qué hacer ({plazo.lower()}): {p.get('accion', '')}"
                  + (f" Registro publicado: `{registro}`" if registro and p["prioridad"] != "Baja" else ""))
        niveles[p["control"]] = max(niveles.get(p["control"], 0), 3 - list(_PLAZO_PRIORIDAD).index(p["prioridad"]))
        if p["prioridad"] != "Baja":
            # Sin cifras: «50 %» y «60 %» son el mismo problema.
            limpio = normalize("NFKD", p["texto"]).encode("ascii", "ignore").decode().lower()
            marcas.append(f"{p['control']}: {' '.join(re.findall(r'[a-z]+', limpio)[:6])}")
    resumen = " ".join([f"{dominio}:", *(x[0]["texto"] for x in serios[:3]),
                        f"Además, {menores} mejora(s) menores." if menores else ""]).strip() if serios \
        else f"{menores} mejora(s) menores en la protección del correo de {dominio}."
    ficha = _rec("correo_dns", f"correo_dns:{dominio}", resumen, ev, dominio, plazo=vale[0][1],
                 origen={"fuente": "correo_dns", "dominio": dominio, "controles": sorted(niveles)},
                 elementos=list(niveles), niveles=niveles, marcas=marcas)
    if not serios and correo.get("suplantable") in ("no", "en_parte"):
        # Con el correo ya protegido, el título general contradiría a la primera evidencia.
        ficha["titulo"] = "Mejoras menores en la protección del correo"
        ficha["por_que"] = ("El dominio ya está protegido contra la suplantación. " if correo["suplantable"] == "no" else
                            "Los correos que suplanten al dominio ya van a no deseados. ") + \
            "Lo que falta refuerza esa protección, cifra mejor el correo que llega o avisa cuando algo falla: suma, pero no corre prisa."
    return [ficha]


def _de_emisores(data: Dict, dominio: str) -> List[Dict]:
    ct = _bloque(data, "certificados_ct")
    if not ct.get("comparado"):
        return []            # sin una pasada anterior, todos los emisores serían «nuevos»
    por: Dict[str, List[Dict]] = {}
    for c in ct.get("nuevos") or []:
        if c.get("emisor_nuevo"):
            por.setdefault(str(c.get("emisor") or "desconocido"), []).append(c)
    return [_rec("certificado_emisor_nuevo", f"emisor_nuevo:{dominio}:{emisor}",
                 f"{len(cs)} certificado(s) de {dominio} emitidos por «{emisor}», que no se había usado antes: "
                 "confirmar que lo pidió alguien de la casa.",
                 _lista([f"Emitido el {str(c.get('desde'))[:10]} para {', '.join(_lista(c.get('nombres') or [], 6))}"
                         for c in cs]), dominio, origen={"fuente": "puntual"}, elementos=[c.get("id", "") for c in cs])
            for emisor, cs in sorted(por.items())]


def _de_parecidos(data: Dict, dominio: str) -> List[Dict]:
    """Dominios parecidos que pueden enviar correo Y tienen algo más: recién registrados,
    correo recién puesto o puntuación alta. El parecido solo no es una tarea."""
    res = _bloque(data, "dominios_parecidos")
    recientes = set(res.get("nuevos") or []) | set(res.get("con_correo_nuevo") or [])
    fs = [f for f in res.get("registrados") or []
          if f.get("mx") and not (f.get("revisado") or f.get("ip_propia") or f.get("aparcado"))
          and (f.get("prioridad") == "alta" or f.get("dominio") in recientes)]
    if not fs:
        return []
    ev = [f"{f['dominio']}" + (f" (se ve «{f['unicode']}»)" if f.get("unicode") not in (None, "", f["dominio"]) else "")
          + f" · prioridad {f.get('prioridad', '?')}" + (" · RECIENTE" if f["dominio"] in recientes else "")
          + f" · {'; '.join(f.get('motivos') or [])}" for f in fs]
    return [_rec("dominio_parecido", f"parecidos:{dominio}",
                 f"{len(fs)} dominio(s) parecidos a {dominio} con servidor de correo, sin revisar.", _lista(ev, 25), dominio,
                 origen={"fuente": "parecidos", "dominio": dominio, "nombres": sorted(f["dominio"] for f in fs)},
                 elementos=[f["dominio"] for f in fs])]


def sin_vigilar(data: Dict) -> Optional[List[Dict]]:
    """Propuestas de dominios sin vigilar del informe, o None si no se buscaron."""
    for sitio in ("threat_intel", "discovery"):
        v = (data.get(sitio) or {}).get("dominios_sin_vigilar")
        if isinstance(v, list):
            return v
    return None


def _solo_certificado(f: Dict) -> bool:
    """¿Lo único que lo relaciona con la empresa es un certificado guardado en el código?
    Se guardan también los de proveedores (para hablar con sus equipos): no prueba nada."""
    motivos = [str(m) for m in f.get("motivos") or []]
    return bool(motivos) and all("certificado" in m and "comparte" not in m for m in motivos) and not f.get("ejemplos")


def _de_sin_vigilar(data: Dict) -> List[Dict]:
    todos = [f for f in sin_vigilar(data) or [] if isinstance(f, dict) and f.get("confianza") in ("alta", "media")]
    fs = [f for f in todos if not _solo_certificado(f)]
    if not fs:
        return []
    r = _rec("dominio_sin_vigilar", "dominios_sin_vigilar", "", [], "", origen={"fuente": "sin_vigilar"},
             elementos=[f["dominio"] for f in fs])
    r["lineas"] = {f["dominio"]: f"{f['dominio']} · confianza {f['confianza']} · {'; '.join(f.get('motivos') or [])}"
                   + (f" · p. ej. {', '.join(f['ejemplos'][:3])}" if f.get("ejemplos") else "")
                   + (f" · en {', '.join(f['donde'][:2])}" if f.get("donde") else "") for f in fs}
    r["aparte"] = [f"No se cuenta {f['dominio']}: solo consta por un certificado guardado en el código"
                   + (f" ({', '.join(f['donde'][:2])})" if f.get("donde") else "")
                   + ", y puede ser de un proveedor o de un cliente." for f in todos if f not in fs]
    r["plantilla"] = "{n} dominio(s) que parecen de la empresa no están en la lista de escaneo."
    _recomponer(r)
    return [r]


# ------------------------------------------------------------
# CVE
# ------------------------------------------------------------
_ORDEN_SEV = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
_RE_MODULO = re.compile(r"\b(ngx_[a-z0-9_]+_module|mod_[a-z0-9_]+)\b")


def _epss(c: Dict) -> Optional[float]:
    """Probabilidad de explotación (EPSS, de 0 a 1) si la fuente la trae."""
    v = c.get("epss")
    if isinstance(v, dict):
        v = next((v[k] for k in ("epss", "probabilidad", "score") if v.get(k) is not None), None)
    try:
        return float(v) if v is not None else None
    except (TypeError, ValueError):
        return None


def _linea_cve(c: Dict) -> str:
    e = _epss(c)
    cond = str(c.get("condicion") or "")
    if not cond:
        m = _RE_MODULO.search(str(c.get("description") or ""))
        cond = f"solo si se usa {m.group(1)}" if m else ""
    return (f"{c['id']} · {c.get('severity')} {c.get('score') or ''}"
            + (f" · probabilidad de explotación en 30 días (EPSS) {e * 100:.1f} %" if e is not None else "")
            + (f" · {cond}" if cond else "") + f" · {str(c.get('description') or '')[:130]}")


def _version_exacta(t: Dict) -> bool:
    """¿Se conoce la versión completa del software, y no solo la rama?"""
    from .cve_exploit import producto_cpe, version_incompleta
    return not t.get("nota_version") and not version_incompleta(producto_cpe(t.get("technology", "")), str(t.get("version") or ""))


# Por debajo de esta probabilidad (EPSS) y sin explotación conocida, la gravedad teórica
# no basta para pedir algo esta semana.
EPSS_BAJA = 0.01


def _plazo_software(cves: List[Dict], posibles: List[Dict], exacta: bool, fuentes: Dict) -> Tuple[str, str]:
    """(plazo, por qué). Manda lo que se sabe de su explotación; la gravedad sola decide
    únicamente si KEV, Exploit-DB o EPSS no han contestado: su silencio no es un «no»."""
    kev = [c for c in cves if c.get("explotada_activamente")]
    if any(c.get("severity") == "CRITICAL" for c in kev):
        return "HOY", "se está explotando un fallo crítico"
    if kev or any(c.get("explotada_activamente") for c in posibles):
        return "ESTA SEMANA", "se está explotando" + ("" if kev else " uno de los que dependen de la versión exacta: mirarla ya")
    if any(c.get("exploit_available") for c in cves):
        return "ESTA SEMANA", "hay un exploit público"
    peor = min((_ORDEN_SEV.get(c.get("severity"), 4) for c in cves), default=4)
    sin = [n for k, n in (("kev", "CISA KEV"), ("exploitdb", "Exploit-DB"), ("epss", "EPSS"))
           if (fuentes.get(k) or {}).get("estado") != estado.OK]
    if sin:
        return ("ESTA SEMANA" if peor <= 1 else "ESTE MES"), f"por gravedad: no consta si se explota ({', '.join(sin)} sin comprobar)"
    epss = max((_epss(c) or 0 for c in cves), default=0)
    dato = f"no se conoce explotación ni exploit público y la probabilidad de que la haya en 30 días (EPSS) es del {epss * 100:.1f} % como mucho"
    if posibles:
        # Lo que depende de la versión exacta no cambia el plazo, pero no se puede negar que exista.
        dato = (dato + " en los que sí la alcanzan" if cves else "ninguno la alcanza con seguridad")
        con, peor_epss = sum(1 for c in posibles if c.get("exploit_available")), max(_epss(c) or 0 for c in posibles)
        dato += (f"; de los {len(posibles)} que dependen de la versión exacta, "
                 + (f"{con} con exploit público y " if con else "") + f"EPSS del {peor_epss * 100:.1f} % como mucho: mirarla primero")
    if not exacta:
        return "ESTE MES", f"{dato}, y la versión exacta está sin confirmar"
    return ("ESTA SEMANA" if peor == 0 or (peor == 1 and epss >= EPSS_BAJA) else "ESTE MES"), dato


def _de_software(threat: Dict, disc: Dict, dominio: str, codigo: Dict = None) -> List[Dict]:
    recs = []
    vuln = threat.get("vulnerabilities") or {}
    activos = {a.get("host"): a for a in (disc.get("inventario") or {}).get("activos") or [] if isinstance(a, dict)}

    def _orden(c: Dict) -> Tuple:
        # Primero lo que se está explotando; luego, lo más probable; luego, lo más grave.
        return (not c.get("explotada_activamente"), not c.get("exploit_available"), -(_epss(c) or 0),
                _ORDEN_SEV.get(c.get("severity"), 4), -float(c.get("score") or 0))

    for t in vuln.get("results") or []:
        cves, posibles = sorted(t.get("cves") or [], key=_orden), sorted(t.get("cves_posibles") or [], key=_orden)
        # Lo que depende de la versión exacta tiene ficha si es serio: callarlo sería darlo por descartado.
        serios = [c for c in posibles if c.get("explotada_activamente") or c.get("exploit_available")
                  or c.get("severity") == "CRITICAL" or (_epss(c) or 0) >= EPSS_BAJA]
        if not cves and not serios:
            continue
        nombre, exacta = f"{t.get('technology')} {t.get('version')}", _version_exacta(t)
        kev = [c["id"] for c in cves if c.get("explotada_activamente")]
        exp = [c["id"] for c in cves if c.get("exploit_available")]
        plazo, porque = _plazo_software(cves, posibles, exacta, vuln.get("fuentes") or {})
        hosts = t.get("hosts") or []
        ev = []
        if kev:
            ev.append(f"EXPLOTACIÓN ACTIVA conocida (catálogo CISA KEV): {', '.join(kev)}")
        if exp:
            ev.append(f"Con exploit público: {', '.join(exp)}")
        ev.append(f"Plazo de {nombre}: {porque}.")
        if not exacta:
            ev.append(f"Versión de {nombre} sin confirmar: {t.get('nota_version') or 'solo se conoce la rama'}.")
        for ip in (h for h in hosts if _es_ip(h)):
            ev += [x for x in _servicios_shodan(threat, ip).values() if str(t.get("technology")).lower() in x.lower()]
        ev += [_linea_cve(c) for c in cves[:8]]
        total = max(int(t.get("total_cves_tecnologia") or 0), len(cves))
        if total > 8:
            ev.append(f"… {total} CVE(s) en total para esta versión")
        otra_rama = [c for c in cves if "de otra rama" in str(c.get("rango"))]
        if otra_rama:
            ev.append(f"En {len(otra_rama)} de ellos {otra_rama[0]['rango']}: {', '.join(c['id'] for c in otra_rama[:8])}")
        if posibles:
            ev.append(f"Otros {len(posibles)} CVE dependen de la versión exacta de {nombre}. Los que antes hay que descartar: "
                      + "; ".join(f"{c['id']} ({c.get('severity')}"
                                  + (", SE ESTÁ EXPLOTANDO" if c.get("explotada_activamente") else "")
                                  + (", con exploit" if c.get("exploit_available") else "")
                                  + (f", EPSS {_epss(c) * 100:.1f} %" if _epss(c) is not None else "") + ")" for c in posibles[:4]))
        servidor = bool({"cabecera HTTP", "Shodan"} & set(t.get("origen") or []))
        fijado = []
        if codigo:
            from .codigo_org import donde_se_fija
            fijado = donde_se_fija(codigo, t.get("technology", ""), t.get("version", ""))
            if fijado:
                ev.insert(0, ("La versión está FIJADA en el código (ahí es donde hay que cambiarla): " if exacta else
                              "El código usa esa misma rama en (confirmar que es lo que corre en esa máquina): ")
                             + ", ".join(_lista(fijado, 10)))
        cuentan = cves or serios
        r = _rec("software_vulnerable", f"software:{nombre}", "",
                 ev, dominio, plazo=plazo,
                 equipo="Desarrollo" if fijado else ("Sistemas" if servidor else "Desarrollo"),
                 origen={"fuente": "software", "dominio": dominio, "hosts": list(hosts)}, elementos=[c["id"] for c in cuentan],
                 niveles={c["id"]: 3 - _ORDEN_SEV[c["severity"]] for c in cuentan if c.get("severity") in _ORDEN_SEV},
                 marcas=[f"{i} se está explotando" for i in kev] + [f"{i} tiene exploit público" for i in exp]
                 + [f"{c['id']} (si la versión es la afectada) se está explotando" for c in posibles if c.get("explotada_activamente")]
                 + [f"afecta a {h}" for h in hosts])
        if fijado:
            r["apoyo"] = "Sistemas"
        r["hosts"] = list(hosts)
        # Los nombres comparten máquina: se actualiza una vez por IP, no por nombre.
        maquinas = {ip: list(hs) for ip, hs in (t.get("hosts_por_ip") or {}).items()}
        for h in hosts:
            for ip in [h] if _es_ip(h) else ((activos.get(h) or {}).get("ips") or [])[:1]:
                if not any(h in hs for hs in maquinas.values()):
                    maquinas.setdefault(ip, []).append(h)
        r["maquinas"] = maquinas
        peor = min((c.get("severity") or "UNKNOWN" for c in cuentan), key=lambda s: _ORDEN_SEV.get(s, 4))
        r["plantilla"] = f"{nombre} en {{n}} host(s): " + (f"{total} CVE(s), el peor {peor}" if cves else
                                                           f"{len(serios)} CVE(s) serios que dependen de la versión exacta") \
            + ("" if exacta else "; versión exacta sin confirmar") \
            + ("; sin explotación conocida ni exploit público" if porque.startswith("no se conoce")
               and not any(c.get("exploit_available") for c in posibles) else "") + "."
        _recomponer(r)
        recs.append(r)
    return recs


# Fuentes del descubrimiento que prueban nombres, en vez de leerlos en algún sitio.
_ADIVINADO = {"dns_bruteforce", "permutaciones", "plantillas", "cruce_dominios", "segundo_nivel"}


def desde_informe(data: Dict, codigo: Dict = None, historico_puertos: Dict = None) -> List[Dict]:
    """Recomendaciones que dispara UN informe de dominio. `codigo` es el resumen
    de la lectura completa del código de la organización, si se hizo;
    `historico_puertos`, lo que devuelve `intel_store.primera_vez_puertos`."""
    from . import cambios_amenazas as ca
    from .diffing import nombres_nuevos
    dominio = data.get("dominio_analizado", "")
    threat = data.get("threat_intel") or {}
    disc = data.get("discovery") or {}
    hoy = str(data.get("timestamp") or "")[:10] or _dt.date.today().isoformat()
    inv = disc.get("inventario") or {}
    activos = {a.get("host"): a for a in inv.get("activos") or [] if isinstance(a, dict)}
    techs = _tecnologias(threat)
    alarmas = [leer_alarma(i) for i in ((threat.get("socradar") or {}).get("incidents") or {}).get("incidents") or []
               if isinstance(i, dict) and str(i.get("status") or "").upper() not in _ALARMA_CERRADA]
    recs: List[Dict] = []

    # 1. IPs propias denunciadas
    for at in (threat.get("abuseipdb") or {}).get("atacantes") or []:
        ip = str(at.get("ip") or "")
        denuncias = at.get("reports") or []
        grupos = ca.sucesos(denuncias)
        ev = [f"Nombres en esa IP: {', '.join(at.get('hosts') or []) or 'sin nombre'}",
              f"{at.get('total_reports')} denuncia(s) de {at.get('distinct_reporters', '?')} fuente(s) · "
              f"nota {at.get('abuse_score')} % · última {at.get('last_reported', '')} UTC"]
        resumen = f"La IP {ip} tiene denuncias como origen de ataques."
        if grupos:
            hace = _dias_entre(grupos[0]["cuando"], hoy)
            ev.append(f"Sucesos distintos en las {len(denuncias)} últimas denuncias: {len(grupos)}. El más reciente ocurrió "
                      f"el {grupos[0]['cuando'][:16]}" + (f" (hace {hace} días)" if hace else "") + ".")
            resumen = (f"La IP {ip} tiene denuncias como origen de ataques: {at.get('total_reports')} denuncia(s), "
                       f"{len(grupos)} suceso(s) distinto(s), el último del {grupos[0]['cuando'][:10]}.")
        ev += [ca.texto_suceso(g) for g in grupos]
        ev.append(f"Comprobable en https://www.abuseipdb.com/check/{ip}")
        # Lo que la herramienta ya sabe de esa máquina por otro lado: por dónde pudieron entrar.
        en_ip = {h for h, a in activos.items() if ip in (a.get("ips") or [])} | set(at.get("hosts") or [])
        for a in alarmas:
            if en_ip & set(a["nombres"]):
                ev.append("Posible vía de entrada, alarma sobre un nombre de esta máquina: "
                          + _linea_alarma(a, activos, techs, hoy)[0])
        for t in (threat.get("vulnerabilities") or {}).get("results") or []:
            comunes = sorted((en_ip | {ip}) & set(t.get("hosts") or []))
            if comunes and t.get("cves"):
                ev.append(f"Software con fallos conocidos en esta máquina: {t.get('technology')} {t.get('version')} "
                          + ("(versión exacta sin confirmar) " if not _version_exacta(t) else "") +
                          f"({', '.join(c['id'] for c in t['cves'][:4])}) en {', '.join(comunes[:4])}")
        # Dónde está escrita esa IP en el código de la organización: dice qué es la
        # máquina (DNS) y, sobre todo, si otros sistemas confían en ella (WAF, listas blancas).
        en_codigo = ((codigo or {}).get("ips") or {}).get(ip) or []
        if en_codigo:
            ev.append("La IP está escrita en el código (revisar si ahí se le da confianza: lista blanca, "
                      "excepción del cortafuegos o del WAF): " + ", ".join(_lista(en_codigo, 8)))
        recs.append(_rec("ip_atacante", f"ip_atacante:{ip}", resumen, ev, dominio,
                         origen={"fuente": "abuseipdb", "ip": ip},
                         elementos=[g["huella"] for g in grupos]))

    # 2-3. Alarmas de la plataforma externa. Las críticas van aparte: mezcladas con
    # las demás, una ejecución remota acaba en la mitad de la lista.
    otras: Dict[str, Dict[str, str]] = {"criticas": {}, "abiertas": {}}
    vivas: Dict[str, str] = {}
    for a in sorted(alarmas, key=lambda a: (_ORDEN_RIESGO.get(a["riesgo"], 4), a["fecha"])):
        if "credential" in a["texto"].lower() and a["correos"]:
            m = re.search(r"Date: (\S+)", a["texto"])
            f = re.search(r"Source: (\S+)", a["texto"])
            for c in a["correos"]:
                recs.append(_rec("credencial_empleado", f"credencial:{c}",
                                 f"Credenciales de {c} en una lista publicada.",
                                 [f"Alarma {a['id']} ({a['riesgo']}), notificada el {a['fecha']}",
                                  f"Fecha de la filtración: {m.group(1) if m else 'no consta'}",
                                  f"Tipo de fuente: {_tipo_fuente(f.group(1) if f else '')} "
                                  f"(el detalle está en la alarma de la plataforma)"], dominio,
                                 origen={"fuente": "socradar"}, elementos=[f"alarma {a['id']}"]))
            continue
        linea, viva = _linea_alarma(a, activos, techs, hoy)
        grupo = "criticas" if a["riesgo"] == "CRITICAL" else "abiertas"
        otras[grupo][a["id"]] = linea
        vivas[a["id"]] = viva
    for grupo, lineas in otras.items():
        if not lineas:
            continue
        critica = grupo == "criticas"
        r = _rec("incidente_externo", "incidentes_criticos" if critica else "incidentes_abiertos", "", [], dominio,
                 origen={"fuente": "socradar"}, elementos=[f"alarma {i}" for i in lineas])
        r["vivas"] = {i: vivas[i] for i in lineas}
        r["lineas"] = lineas
        r["plantilla"] = "{n} alarma(s) " + ("CRÍTICAS " if critica else "") + "abiertas sin revisar."
        _recomponer(r)
        recs.append(r)

    # 4. Correos en brechas (fuente por correo)
    for r in ((threat.get("darkweb") or {}).get("breaches") or {}).get("results") or []:
        if isinstance(r, dict) and r.get("found"):
            recs.append(_rec("credencial_empleado", f"credencial:{r.get('email')}",
                             f"{r.get('email')} aparece en brechas de terceros.",
                             [f"Brechas: {', '.join(r.get('breaches') or [])}"], dominio, plazo="ESTA SEMANA",
                             origen={"fuente": "brechas", "dominio": dominio, "correo": r.get("email")},
                             elementos=r.get("breaches") or []))

    # 5-6. Infostealers
    info = (((threat.get("darkweb") or {}).get("dark_sources") or {}).get("infostealer")) or {}
    if info.get("status") == "success":
        urls = [f"{u.get('url')}: {u.get('ocurrencias')} cuenta(s)" for u in info.get("urls") or []]
        origen = {"fuente": "infostealer", "dominio": dominio}
        # Un elemento por cuenta: si después de aceptarlo hay más, se nota; si hay menos, no.
        if info.get("employees"):
            recs.append(_rec("infostealer_empleados", f"infostealer_empleados:{dominio}",
                             f"{info['employees']} equipo(s) de empleados infectados ({dominio}).", urls, dominio, origen=origen,
                             elementos=[f"equipo {i + 1}" for i in range(min(int(info["employees"]), 500))]))
        if info.get("users"):
            recs.append(_rec("infostealer_clientes", f"infostealer_clientes:{dominio}",
                             f"{info['users']} cuenta(s) de clientes robadas en {dominio}.", urls, dominio, origen=origen,
                             elementos=[f"cuenta {i + 1}" for i in range(min(int(info["users"]), 500))]))

    # 7. Puertos, paneles y software vulnerable
    puertos = _de_puertos(disc, dominio, historico_puertos, threat)
    recs += puertos
    recs += _de_paneles(disc, dominio, {h for r in puertos for h in r["hosts"]})
    recs += _de_software(threat, disc, dominio, codigo)

    recs += _de_abandonados(disc, dominio)

    # 8. Certificados, caducidad del dominio y suplantación
    recs += _de_certificados(disc, dominio, hoy)
    recs += _de_emisores(data, dominio)
    recs += _de_correo(data, dominio)
    recs += _de_parecidos(data, dominio)
    recs += _de_sin_vigilar(data)

    # 9. Higiene DNS
    acciones = (disc.get("higiene_dns") or {}).get("acciones") or {}
    higiene = {"fuente": "higiene", "dominio": dominio}
    lista_dns = _fichero(dominio, "higiene_dns_*.txt")
    borrar = acciones.get("borrar") or []
    if borrar:
        colg = [b for b in borrar if "colgante" in str(b.get("motivo", "")).lower()]
        recs.append(_rec("dns_borrar", f"dns_borrar:{dominio}",
                         f"{len(borrar)} registro(s) de {dominio} sin nada detrás, para borrar"
                         + (f"; {len(colg)} con el destino colgante." if colg else "."),
                         _lista((f"{b.get('host')} — {_corto(b.get('motivo'), 220)}" for b in borrar), donde=lista_dns), dominio,
                         plazo="ESTA SEMANA" if any("secuestr" in str(b.get("motivo", "")).lower()
                                                    and "sin riesgo" not in str(b.get("motivo", "")).lower()
                                                    for b in borrar) else None,
                         origen=higiene, elementos=[b.get("host") for b in borrar]))
    privadas = [f"{a.get('host')} → {a.get('ip')}" for k in ("arreglar", "revisar") for a in acciones.get(k) or []
                if re.search(r"privada|red interna", str(a.get("motivo", "")), re.I)]
    if privadas:
        recs.append(_rec("ip_privada_dns", f"ip_privada:{dominio}",
                         f"{len(privadas)} nombre(s) públicos de {dominio} apuntan a la red interna.", _lista(privadas, donde=lista_dns), dominio,
                         origen=higiene, elementos=privadas))
    declarar = acciones.get("inventariar") or []
    if declarar:
        # Una sola ficha para todos los dominios: la misma máquina sirve a varios y se declara una vez.
        cambian = {c.get("host") for c in ((disc.get("inventario_cambios") or {}).get("informativos") or {}).get(
            "cambios_ip_rutinarios") or [] if isinstance(c, dict)}
        r = _rec("ip_sin_declarar", "ip_sin_declarar", "", [], dominio, origen=higiene,
                 elementos=[d.get("ip") for d in declarar])
        r["maquinas"] = {str(d.get("ip")): list(d.get("hosts") or []) for d in declarar}
        r["aparte"] = [f"{d.get('ip')} ha cambiado desde el escaneo anterior ({', '.join(d['hosts'][:2])}): parece la dirección "
                       "de un balanceador, que rota; declarar el balanceador, no la IP."
                       for d in declarar if d.get("hosts") and set(d["hosts"]) <= cambian]
        r["plantilla"] = "{n} IP(s) propias sin declarar."
        _recomponer(r)
        recs.append(r)

    recs += _sin_ficha(disc, dominio, recs)

    # 10. Servicios caídos
    caidos = inv.get("servicios_caidos") or []
    if caidos:
        recs.append(_rec("servicio_caido", f"caidos:{dominio}", f"{len(caidos)} servicio(s) de {dominio} responden con error.",
                         _lista((f"{h} — {_corto((activos.get(h) or {}).get('estado_web_detalle'), 90)}" for h in caidos),
                                donde=_fichero(dominio, "inventario_activos_*.csv")), dominio,
                         origen={"fuente": "web", "dominio": dominio, "hosts": list(caidos)}, elementos=caidos))
        recs[-1]["plantilla"] = f"{{n}} servicio(s) de {dominio} responden con error."

    # 11. Leak sites
    for h in (((threat.get("darkweb") or {}).get("dark_sources") or {}).get("leaksites_hits")) or []:
        if isinstance(h, dict):
            recs.append(_rec("leaksite", f"leaksite:{h.get('grupo')}", f"Mención en el sitio del grupo «{h.get('grupo')}».",
                             [f"Contexto: {str(h.get('contexto', ''))[:200]}"], dominio,
                             origen={"fuente": "leaksites", "dominio": dominio}, elementos=[h.get("grupo")]))

    # 12. Nombres nuevos: solo los que existen y no se conocían antes del último
    # escaneo completo de otro día.
    nuevos = nombres_nuevos(data)
    if nuevos:
        # Lo que sale de probar nombres pudo existir siempre: que hoy se acierte no dice cuándo se creó.
        probados = [n for n in nuevos if set((activos.get(n) or {}).get("fuentes") or ["?"]) <= _ADIVINADO]
        recs.append(_rec("subdominio_nuevo", f"nuevos:{dominio}", f"{len(nuevos)} nombre(s) nuevos en {dominio}"
                         + (f"; {len(probados)} encontrados probando nombres, que pueden existir desde hace tiempo."
                            if probados else "."),
                         _lista(f"{n} → {', '.join((activos.get(n) or {}).get('ips') or []) or 'sin IP conocida'}"
                                + (f" ({activos[n]['proveedor']})" if (activos.get(n) or {}).get("proveedor") else "")
                                + (f" · apunta a {activos[n]['cnames'][-1]}, que no lleva a ninguna IP"
                                   if (activos.get(n) or {}).get("estado_dns") == "cname_sin_ip" and activos[n].get("cnames") else "")
                                + (" · encontrado probando nombres" if n in probados else "") for n in nuevos), dominio,
                         origen={"fuente": "puntual"}, elementos=nuevos,
                         no_nueva="se han encontrado probando nombres: no se sabe cuándo se crearon" if probados == nuevos else ""))

    # 13. Fuentes de la herramienta: claves que renovar y todo lo que hoy no se ha mirado
    diag = data.get("diagnostics") or threat.get("diagnostics") or {}
    # Hay informes antiguos que daban por clave caducada lo que es un límite del plan.
    rotas = [a for a in diag.get("keys_to_fix") or [] if isinstance(a, dict) and not _limite(a.get("message"))]
    mal = {str(a.get("name")): str(a.get("label")) for a in rotas}
    vistas = {x for a in rotas for x in (a.get("key"), a.get("name"))}
    for c in cobertura(data):
        # Un trozo de informe sin estado ninguno no es una fuente caída.
        if c.get("motivo") != _SIN_ESTADO and c["estado"] in (estado.NO_COMPROBADO, estado.PARCIAL) \
                and not {c["clave"], c["fuente"]} & vistas:
            mal[c["fuente"]] = estado.texto({"consulta": c})
    con_arreglo = [f for f, t in mal.items() if not _limite(t)]
    if mal:
        r = _rec("claves_herramienta", "claves_herramienta", "", [], "",
                 plazo=None if any(str(a.get("name")) in con_arreglo for a in rotas) else "CUANDO SE PUEDA",
                 origen={"fuente": "diagnostico"}, elementos=con_arreglo)
        r["fuentes_mal"] = {f: {t: [dominio]} for f, t in mal.items()}
        r["plantilla"] = "{n} fuente(s) sin datos o con datos a medias"
        _recomponer(r)
        recs.append(r)
    recs += desde_codigo(codigo or {}, inv, dominio, hoy)
    recs += desde_vigilancia(threat.get("vigilancia") or {})
    # De cuándo son los datos de cada ficha: el día junta escaneos de horas distintas.
    for r in recs:
        r["visto"] = r.get("visto") or _momento_de(data.get("timestamp"))
    return recs


_RE_LIMITE = re.compile(r"plan (?:gratuito|de pago|contratado)|\bplan no\b|l[ií]mite del servicio|cuota|\btope de\b|"
                        r"se van rotando|primeros registros|"
                        r"HTTP (?:402|429)|sin créditos", re.IGNORECASE)


def _limite(motivo) -> bool:
    """¿La fuente se paró por su cuota o su plan? No hay clave que renovar ni nada que
    arreglar. Con varios motivos juntos («a: HTTP 402; b: HTTP 500») tienen que serlo todos."""
    trozos = [t for t in str(motivo or "").split(";") if t.strip()]
    return bool(trozos) and all(_RE_LIMITE.search(t) for t in trozos)


# Nombres de fichero que llevan contraseñas: los de un infostealer y las listas
# «dirección:usuario:contraseña» (ULP). Un historial o unas cookies no cuentan.
_RE_FICHERO_CLAVES = re.compile(r"(?i)(pass(?:word)?s?\s*\.(?:txt|tsv|csv)|all\s+passwords|\bulp\b|url[_:\s-]?pw|"
                                r"url[_:\s-]?log(?:in)?[_:\s-]?pass|logpass|combo)")


_RE_PISTA_VACIA = re.compile(r"sin contexto|por NOMBRE del canal", re.IGNORECASE)


def _es_volcado(h: Dict) -> bool:
    """¿La pista viene de un archivo de volcados? No depende solo de cómo se llame la
    fuente: IntelX dice también en qué colección está («leaks.logs»…)."""
    return ("volcado" in str(h.get("fuente", "")).lower()
            or (h.get("capa") == "intelx" and bool(re.search(r"\bleaks?\.", str(h.get("extracto", "")), re.I))))


def _pista_util(h: Dict) -> bool:
    """¿Merece que alguien abra una coincidencia sin verificar? Solo si señala algo
    nuestro y concreto (un dominio, un correo) o sale de un volcado, y no se había
    visto ya. La palabra suelta en un canal o un repositorio no lo merece."""
    if h.get("tipo") in ("ip", "ja3") or h.get("nueva") is False:
        return False
    if h.get("clase") == "mencion" or _RE_PISTA_VACIA.search(str(h.get("nota", ""))):
        return False
    return h.get("tipo") in ("dominio", "correo") or _es_volcado(h) or h.get("capa") in ("intelx", "infostealers")


def _clase_volcado(h: Dict) -> str:
    nombre = str(h.get("extracto") or "")
    return "contraseñas" if _RE_FICHERO_CLAVES.search(nombre) else "cookies" if re.search("cookie", nombre, re.I) \
        else "historial u otros"


def _de_volcados(dominio: str, hs: List[Dict], origen: Dict) -> Dict:
    """Ficha de un dominio propio que sale en datos robados que no se pueden leer.

    Reciente es solo lo que la fuente fecha DESPUÉS de la búsqueda anterior. El resto de lo
    que se ve hoy por primera vez ya estaba allí: la herramienta ahora lee más resultados."""
    fechas = sorted(h["fecha"] for h in hs if h.get("fecha"))
    clases = {c: [h for h in hs if _clase_volcado(h) == c] for c in ("contraseñas", "cookies", "historial u otros")}
    conocidos = [h for h in hs if h.get("nueva") is False]
    # La última búsqueda es, como poco, la del último fichero que se dio de alta otro día.
    anterior = max((str(h.get("primera_vez") or "")[:10] for h in conocidos), default="")
    recientes = [h for h in hs if h.get("nueva") and anterior and str(h.get("fecha") or "")[:10] > anterior]
    antiguos = [h for h in hs if h.get("nueva") and h not in recientes]
    desglose = ", ".join(f"{len(x)} de {c}" for c, x in clases.items() if x)
    ev = [f"Ficheros: {desglose}. Es lo que enseña la fuente: puede haber más."]
    if anterior:
        ev.append(f"Aparecidos desde la búsqueda anterior ({_bonita_fecha(anterior)}): {len(recientes)}"
                  + (f" ({', '.join(f'{len(x)} de {c}' for c, x in ((c, [h for h in x if h in recientes]) for c, x in clases.items()) if x)})"
                     if recientes else "") + ".")
    if antiguos:
        ev.append(f"{len(antiguos)} se ven hoy por primera vez pero " + ("son anteriores a esa fecha o no la dicen: la herramienta lee ahora más "
                  "resultados, no son robos nuevos." if anterior else "no hay una búsqueda anterior con la que comparar."))
    orden = {c: i for i, c in enumerate(clases)}
    filas = sorted(sorted(hs, key=lambda h: h.get("fecha") or "", reverse=True),
                   key=lambda h: (h not in recientes, orden[_clase_volcado(h)]))
    ev += _lista([("RECIENTE · " if h in recientes else "") + f"{h.get('fecha') or 'sin fecha'} · {h['fuente']} · "
                  f"{h.get('extracto', '')[:150]}" + (f" · {h['nota']}" if h.get("previa") and h.get("nota") else "")
                  for h in filas], 20, "la sección «Vigilancia e incidentes» del informe")
    r = _rec("dominio_en_volcados", f"volcados:{dominio.lower()}",
                f"«{dominio}» figura en al menos {len(hs)} fichero(s) de datos robados que no se pueden leer ({desglose})"
                + (f", del {fechas[0]} al {fechas[-1]}" if fechas else "")
                + (f"; {len(recientes) or 'ninguno'} aparecido desde la búsqueda anterior." if anterior else "."), ev, "",
                plazo=None if clases["contraseñas"] or clases["cookies"] else "ESTE MES", origen=origen,
                elementos=[h.get("id", "") for h in hs],
                no_nueva=f"ya se conocían {len(conocidos)} fichero(s) de este dominio" if conocidos else "")
    r["ultimo_fichero"] = str(fechas[-1])[:10] if fechas else ""
    return r


def desde_vigilancia(v: Dict) -> List[Dict]:
    """Recomendaciones de la lista de vigilancia. No llevan dominio: la lista es
    de la organización, y la misma coincidencia en dos informes es una acción."""
    if not isinstance(v, dict) or v.get("status") != "ok":
        return []
    from .vigilancia import donde, texto_denuncias

    def _origen(termino: str, hs: List[Dict]) -> Dict:
        return {"fuente": "vigilancia", "termino": termino, "capas": sorted({h.get("capa", "") for h in hs})}

    recs: List[Dict] = []
    por_termino: Dict[str, List[Dict]] = {}
    de_actores: Dict[str, List[Dict]] = {}
    for h in v.get("coincidencias") or []:
        if not h.get("verificado"):
            continue
        if h.get("tipo") in ("ip", "ja3"):
            # Que una IP de un actor salga en una lista de bloqueo es contexto sobre
            # el actor, no una fuga nuestra: va a su ficha, no a una acción para hoy.
            de_actores.setdefault(h["termino"], []).append(h)
        else:
            por_termino.setdefault(h["termino"], []).append(h)
    for termino, hs in por_termino.items():
        fechas = sorted(h["fecha"] for h in hs if h.get("fecha"))
        # Lo nuevo, lo primero: es lo que hay que abrir.
        hs = sorted(hs, key=lambda h: not h.get("nueva"))
        ev = [f"{'NUEVA · ' if h.get('nueva') else ''}{h['fuente']} · {h.get('fecha') or 'sin fecha'} · grado {h.get('grado', '?')} · "
              f"incluye contraseña: {'sí' if h.get('incluye_contrasena') else 'no'} · {donde(h)} — «{h.get('extracto', '')[:160]}»"
              for h in hs]
        recs.append(_rec("vigilancia_hallazgo", f"vigilancia:{termino.lower()}",
                         f"«{termino}» aparece en {len(hs)} sitio(s)"
                         + (f"; lo más antiguo es del {fechas[0]}." if fechas else "."), _lista(ev, 15), "",
                         origen=_origen(termino, hs), elementos=[h.get("id", "") for h in hs]))
    sin_verificar = [h for h in v.get("coincidencias") or [] if not h.get("verificado") and h.get("tipo") not in ("ip", "ja3")]
    # Un dominio propio dentro de datos robados no se puede leer (pista), pero no es una
    # mención cualquiera: tiene su propia acción, una por dominio y con TODOS los ficheros.
    volcados: Dict[str, List[Dict]] = {}
    for h in sin_verificar:
        if h.get("tipo") == "dominio" and _es_volcado(h):
            volcados.setdefault(h["termino"], []).append(h)
    recs += [_de_volcados(dominio, hs, _origen(dominio, hs)) for dominio, hs in volcados.items()]
    en_volcados = {id(h) for hs in volcados.values() for h in hs}
    pistas = [h for h in sin_verificar if id(h) not in en_volcados and _pista_util(h)]
    if pistas:
        recs.append(_rec("vigilancia_hallazgo", "vigilancia:pistas",
                         f"{len(pistas)} pista(s) de la lista de vigilancia sin verificar: revisarlas a mano.",
                         _lista([f"{h['termino']} · {h['fuente']} · {h.get('fecha') or 'sin fecha'} · {donde(h)}"
                                 + (f" · {h['nota']}" if h.get("nota") else "") for h in pistas], 15), "",
                         plazo="ESTA SEMANA", origen={"fuente": "puntual"}, elementos=[h.get("id", "") for h in pistas]))
    fichas = (v.get("ips") or {}).get("fichas") or {}
    if fichas or de_actores:
        ev = []
        for ip, f in fichas.items():
            r = f.get("resumen") or {}
            ev.append(f"{ip} — {r.get('pais', '?')} · {r.get('operador', '?')} · {r.get('tipo', '')} · "
                      f"denuncias en AbuseIPDB: {texto_denuncias(f)}"
                      + (f" · campañas: {'; '.join(r['campanas'][:3])}" if r.get("campanas") else ""))
        ev += [f"Misma red: {g['red']} → {', '.join(g['ips'])}" for g in (v.get("ips") or {}).get("redes_comunes") or []]
        # Una línea por elemento y solo los enlaces nuevos: la lista entera de citas en
        # listas de bloqueo no le dice nada a nadie.
        citas = 0
        for termino, hs in sorted(de_actores.items()):
            citas += len(hs)
            sin_marca = not any("nueva" in h for h in hs)
            enlaces = list(dict.fromkeys(donde(h) for h in hs if h.get("nueva") or sin_marca))
            ev.append(f"{termino} citada en {len(hs)} sitio(s) ({', '.join(sorted({h['fuente'] for h in hs}))})"
                      + (f"; vistos ahora por primera vez: {', '.join(_lista(enlaces, 3))}" if enlaces else "; ninguno nuevo")
                      + (". Una huella JA3 la comparten todos los programas hechos con la misma biblioteca: por sí "
                         "sola no identifica a nadie" if hs[0].get("tipo") == "ja3" else ""))
        recs.append(_rec("ip_actores", "ip_actores", f"{len(fichas)} IP de actores enriquecidas"
                         + (f"; {citas} cita(s) de sus IP o huellas en fuentes abiertas." if citas else "."),
                         ev, "", plazo=None if fichas else "CUANDO SE PUEDA",
                         origen={"fuente": "vigilancia", "termino": "", "capas": []}, elementos=list(fichas)))
    return recs


def desde_comprobacion(res: Dict) -> List[Dict]:
    """Recomendación de una comprobación de correos (`--emails-file`)."""
    if not isinstance(res, dict) or res.get("status") != "ok":
        return []
    mal = [f for f in res.get("filas") or [] if f.get("comprometido")]
    if not mal:
        return []
    from .comprobar_correos import NOMBRE_TIPO
    ev = [f"{f['correo']} — {NOMBRE_TIPO.get(f['tipo'], f['tipo'])}"
          + (f" · antes del corte: {f['antes_del_corte']}" if f.get("antes_del_corte") else "")
          + (f" · lo más antiguo: {f['fecha_mas_antigua']}" if f.get("fecha_mas_antigua") else "")
          + f" · fuentes: {', '.join(f.get('fuentes') or [])}" for f in mal]
    corte = f" (fecha de corte {res['corte']}: {res.get('antes_del_corte', 0)} ya lo estaban antes)" if res.get("corte") else ""
    return [_rec("cuentas_clientes_comprobadas", "cuentas_comprobadas",
                 f"{len(mal)} de {res.get('total', len(mal))} cuentas comprobadas aparecen comprometidas{corte}.",
                 _lista(ev, 40), "", origen={"fuente": "lista_de_correos"}, elementos=[f["correo"] for f in mal])]


def _recomponer(r: Dict) -> None:
    """Recalcula resumen y evidencia de una recomendación que lleva sus piezas aparte
    (la misma máquina, versión o alarma sale en varios dominios: se suman).

    hosts → línea «Hosts (n)»; puertos → una línea por puerto; lineas → una línea por
    elemento; certificado → dónde se sirve y a quién no cubre; fuentes_mal → una línea por
    fuente y motivo, con sus dominios. `plantilla` es el resumen, con {n} para el recuento.
    """
    n, coletilla = None, ""
    if "lineas" in r:
        r["evidencia"] = _lista(r["lineas"].values(), 40)
        n = len(r["lineas"])
    if "vivas" in r:
        # El plazo es el de lo que hoy sigue siendo un riesgo; lo corregido o dado de baja solo hay que cerrarlo.
        quedan = [i for i in r.get("lineas") or {} if r["vivas"].get(i, "?") != "no"]
        if "CRÍTICAS" in r.get("plantilla", ""):
            r["plazo"] = "HOY" if quedan else "ESTA SEMANA"
        else:
            r["plazo"] = "ESTA SEMANA" if any(r["lineas"][i].startswith("HIGH") for i in quedan) else "ESTE MES"
        resto = len(r.get("lineas") or {}) - len(quedan)
        if resto:
            coletilla = f" {resto} ya no parece(n) un riesgo: confirmarlo y cerrarla(s)."
    if "fuentes_mal" in r:
        n = len(r["fuentes_mal"])
        r["evidencia"] = [f"{f}: {t} [{', '.join(doms)}]" + (" · límite de la cuota o del plan: no hay nada que arreglar"
                                                             if _limite(t) else "")
                          for f, ts in r["fuentes_mal"].items() for t, doms in ts.items()]
        coletilla = f"; {len(r['elementos'])} con algo que arreglar."
    if "certificado" in r:
        cert = r["certificado"]
        ajenos, vacios = (sorted(h for h, d in cert.items() if not d.get(k)) for k in ("cubre", "vivo"))
        por_ip: Dict[str, int] = {}
        for d in cert.values():
            por_ip[d.get("ip") or "?"] = por_ip.get(d.get("ip") or "?", 0) + 1
        lineas = ["Se sirve en: " + ", ".join(f"{ip} ({k} nombre(s))" for ip, k in sorted(por_ip.items()))]
        if ajenos:
            lineas.append(f"NO CUBIERTOS por ese certificado, ni aunque se renueve ({len(ajenos)}): {', '.join(ajenos)}. "
                          f"Necesitan uno que incluya su nombre, o borrar el nombre si no se usa.")
            coletilla += (" 1 no queda cubierto por él: renovarlo no le sirve." if len(ajenos) == 1
                          else f" {len(ajenos)} no quedan cubiertos por él: renovarlo no les sirve.")
        if vacios:
            lineas.append(f"Sin servicio detrás ({len(vacios)}), valorar borrarlos del DNS: {', '.join(vacios)}")
            coletilla += f" {len(vacios)} no tienen servicio detrás."
        r["evidencia"] = lineas + [e for e in r["evidencia"]
                                   if not e.startswith(("Se sirve en: ", "NO CUBIERTOS por ", "Sin servicio detrás ("))]
    if "puertos" in r:
        ps = sorted(r["puertos"].items(), key=lambda kv: (_ORDEN_PUERTO.get(kv[1]["riesgo"], 2), int(kv[0])))
        fijas = []
        for num, p in ps:
            fijas.append(f"Puerto {num}/tcp · {p['riesgo'].upper().replace('CRITICO', 'CRÍTICO')} · {p['servicio']} · "
                         f"{p['identificacion']}" + (f" · {p['motivo']}" if p.get("motivo") else "")
                         + (f" · abierto desde al menos el {p['desde'][:10]}" if p.get("desde") else "")
                         + (" · NUEVO: estaba cerrado en el barrido anterior" if p.get("nuevo") else "")
                         + (f" · visto abierto el {_bonita_fecha(p['visto_el'])}, no comprobado hoy" if p.get("visto_el") else ""))
        if r.get("lugares"):
            fijas.append(f"Dónde está: {'; '.join(r['lugares'])}"
                         + (f" · entorno: {', '.join(r['entornos'])}" if r.get("entornos") else ""))
        r["evidencia"] = fijas + [e for e in r["evidencia"] if not e.startswith(("Puerto ", "Dónde está: "))]
        r["plantilla"] = r["plantilla_puertos"].replace("{puertos}", ", ".join(
            f"{num} ({p['servicio']}, {'confirmado' if p['identificacion'].startswith('confirmado') else 'sin confirmar'})"
            for num, p in ps))
        r["elementos"] = sorted(r["puertos"], key=int)
        r["niveles"] = {num: 3 if p["riesgo"] == "critico" else 2 for num, p in ps}
        r["marcas"] = [f"{num} confirmado como {p['servicio']}" for num, p in ps if p["identificacion"].startswith("confirmado")]
        desdes = [p["desde"] for _, p in ps if p.get("desde")]
        r["conocido_desde"] = min(desdes) if desdes else ""
    if "maquinas" in r and "hosts" not in r:
        n = len(r["maquinas"])
        r["evidencia"] = _lista((f"{ip} — {len(hs)} nombre(s)" + (f", p. ej. {', '.join(hs[:2])}" if hs else "") for ip, hs in
                                 sorted(r["maquinas"].items(), key=lambda kv: -len(kv[1]))), 20)
    if r.get("aparte"):
        r["evidencia"] = [e for e in r["evidencia"] if e not in r["aparte"]] + list(r["aparte"])
    if "hosts" in r:
        # La IP a secas es la misma máquina que los nombres que apuntan a ella: no suma.
        maquinas = {ip: sorted(set(hs) - {ip}) for ip, hs in (r.get("maquinas") or {}).items()}
        hosts = sorted({h for h in r["hosts"] if not maquinas.get(h)})
        if any(maquinas.values()):
            r["evidencia"] = [f"Son {len(maquinas)} máquina(s): " + ", ".join(_lista(
                (f"{ip} ({len(hs)} nombre(s))" if hs else ip for ip, hs in sorted(maquinas.items(), key=lambda kv: -len(kv[1]))), 8))] \
                + [e for e in r["evidencia"] if not re.match(r"Son \d+ máquina\(s\): ", e)]
        n = len(hosts)
        linea = f"Hosts ({n}): {', '.join(hosts[:40])}" + (f"… y {n - 40} más" if n > 40 else "")
        r["evidencia"] = [linea] + [e for e in r["evidencia"] if not e.startswith("Hosts (")]
    if r.get("plantilla"):
        r["resumen"] = r["plantilla"].replace("{n}", str(len(r["elementos"]) if n is None else n)) + coletilla


def ordenar(recs: List[Dict]) -> List[Dict]:
    """Por plazo y, dentro, primero lo que puede ser una intrusión. Numera."""
    recs = sorted(recs, key=lambda r: (_ORDEN_PLAZO[r["plazo"]], _PESO.index(r["tipo"]), r["resumen"]))
    for n, r in enumerate(recs, 1):
        r["n"] = n
    return recs


def _identidad(parte: Dict) -> Tuple:
    """Qué fuente la vio y sobre qué, sin las listas (nombres, puertos) que cambian de un
    día a otro: dos piezas con la misma identidad son la misma comprobación."""
    return tuple(sorted((k, str(v)) for o in (parte.get("origen") or [])[:1] for k, v in o.items() if not isinstance(v, list)))


def _sumar_origen(origenes: List[Dict], nuevo: Dict) -> None:
    """Añade un origen; si ya está el mismo, junta sus listas."""
    for o in origenes:
        if _identidad({"origen": [o]}) == _identidad({"origen": [nuevo]}):
            for k, v in nuevo.items():
                if isinstance(v, list):
                    o[k] = list(o.get(k) or []) + [x for x in v if x not in (o.get(k) or [])]
            return
    origenes.append(copy.deepcopy(nuevo))


_DE_PIEZA = ("resumen", "equipo", "apoyo", "plazo", "evidencia", "dominios", "origen", "elementos", "niveles", "marcas",
             "hosts", "maquinas", "puertos", "lineas", "aparte", "certificado", "fuentes_mal", "lugares", "entornos", "plantilla",
             "plantilla_puertos", "vivas", "visto")


def partes(r: Dict) -> Dict[Tuple, Dict]:
    """Las piezas de una ficha, una por origen: {identidad: pieza}. Cada una guarda lo
    suyo (nombres, evidencia, plazo) para poder conservar o quitar una sin tocar las demás."""
    if r.get("partes"):
        return {_identidad(p): p for p in r["partes"]}
    base = {k: r[k] for k in _DE_PIEZA if k in r}
    return {_identidad(p): p for p in ({**base, "origen": [o] if o else []} for o in r.get("origen") or [None])}


def _unir(ya: Optional[Dict], r: Dict) -> Dict:
    """Suma `r` a `ya` (que se modifica); sin `ya`, una copia de `r`."""
    if ya is None:
        return copy.deepcopy(r)
    if bool(ya.get("historica")) != bool(r.get("historica")):
        # Uno de los dos informes sí ha mirado hoy la IP: sus puertos mandan sobre el recuerdo del otro.
        de_hoy, vieja = (copy.deepcopy(r), ya) if ya.get("historica") else (ya, r)
        for campo in ("dominios", "hosts", "lugares", "entornos"):
            de_hoy[campo] += [x for x in vieja[campo] if x not in de_hoy[campo]]
        _recomponer(de_hoy)
        return de_hoy
    for e in r["evidencia"]:
        if e not in ya["evidencia"]:
            ya["evidencia"].append(e)
    ya.setdefault("origen", [])
    for o in r.get("origen") or []:
        _sumar_origen(ya["origen"], o)
    for campo in ("dominios", "lugares", "entornos"):
        if campo not in r and campo not in ya:
            continue
        ya[campo] = list(ya.get(campo) or []) + [x for x in r.get(campo) or [] if x not in (ya.get(campo) or [])]
    for campo in ("elementos", "marcas"):
        ya[campo] = sorted(set(ya.get(campo) or []) | set(r.get(campo) or []))
    ya["niveles"] = {k: max(ya.get("niveles", {}).get(k, 0), r.get("niveles", {}).get(k, 0))
                     for k in {**(ya.get("niveles") or {}), **(r.get("niveles") or {})}}
    ya["visto"] = max(str(ya.get("visto") or ""), str(r.get("visto") or ""))
    if _ORDEN_PLAZO.get(r["plazo"], 9) < _ORDEN_PLAZO.get(ya["plazo"], 9):
        ya["plazo"] = r["plazo"]
    if "hosts" in ya and "hosts" in r:
        ya["hosts"] = list(ya["hosts"]) + [h for h in r["hosts"] if h not in ya["hosts"]]
    if "maquinas" in ya and "maquinas" in r:
        ya["maquinas"] = {ip: list(dict.fromkeys(list(ya["maquinas"].get(ip) or []) + list(r["maquinas"].get(ip) or [])))
                          for ip in [*ya["maquinas"], *r["maquinas"]]}
    if r.get("aparte"):
        ya["aparte"] = list(dict.fromkeys([*(ya.get("aparte") or []), *r["aparte"]]))
    if not r.get("no_nueva"):
        ya.pop("no_nueva", None)
    if "certificado" in ya and "certificado" in r:
        ya["certificado"] = {**r["certificado"], **ya["certificado"]}
    if "puertos" in ya and "puertos" in r:
        juntos = dict(ya["puertos"])
        for num, p in r["puertos"].items():
            q = juntos.get(num)
            desdes = [x["desde"] for x in (p, q or {}) if x.get("desde")]
            juntos[num] = _peor_puerto(q, {**p, "desde": min(desdes) if desdes else "",
                                           "nuevo": bool(p.get("nuevo") and (q or p).get("nuevo"))})
        ya["puertos"] = juntos
    if "lineas" in ya and "lineas" in r:
        # Del mismo elemento, la línea más completa: la del informe del dominio
        # al que pertenece sabe más que la de los otros.
        ya["lineas"] = {k: max(ya["lineas"].get(k, ""), r["lineas"].get(k, ""), key=len)
                        for k in list(ya["lineas"]) + [k for k in r["lineas"] if k not in ya["lineas"]]}
    if "vivas" in ya and "vivas" in r:
        # El informe que conoce el nombre manda sobre el que no.
        ya["vivas"] = {i: next(v for v in ("si", "no", "?") if v in (ya["vivas"].get(i, "?"), r["vivas"].get(i, "?")))
                       for i in {**ya["vivas"], **r["vivas"]}}
    if "fuentes_mal" in ya and "fuentes_mal" in r:
        # Una fuente puede fallar por algo distinto en cada dominio: se dicen todos.
        for fuente, textos in r["fuentes_mal"].items():
            for texto, doms in textos.items():
                lista = ya["fuentes_mal"].setdefault(fuente, {}).setdefault(texto, [])
                lista += [d for d in doms if d not in lista]
    _recomponer(ya)
    return ya


def componer(ficha: Dict, piezas: List[Dict]) -> Dict:
    """Una recomendación a partir de sus piezas. `ficha`: clave, tipo y título."""
    r = None
    for p in piezas:
        r = _unir(r, {**ficha, **p})
    if any(k in r for k in ("hosts", "maquinas", "puertos", "lineas", "plantilla")):
        _recomponer(r)
    if len(piezas) > 1:
        r["partes"] = piezas
    return r


def fusionar(listas: List[List[Dict]]) -> List[Dict]:
    """Une las recomendaciones de varios dominios: la misma (por clave) es UNA,
    con la evidencia y los dominios de todos. Ordena por plazo."""
    por_clave: Dict[str, Dict] = {}
    piezas: Dict[str, Dict[Tuple, Dict]] = {}
    for r in (r for recs in listas for r in recs):
        suyas = piezas.setdefault(r["clave"], {})
        for ident, p in partes(r).items():
            suyas[ident] = _unir(suyas.get(ident), p)
        por_clave[r["clave"]] = _unir(por_clave.get(r["clave"]), r)
    # Si lo único que falla es la cuota o el plan, no hay tarea: ya lo dice la portada.
    if por_clave.get("claves_herramienta", {}).get("fuentes_mal") and not por_clave["claves_herramienta"]["elementos"]:
        del por_clave["claves_herramienta"], piezas["claves_herramienta"]
    for clave, suyas in piezas.items():
        por_clave[clave].pop("partes", None)
        if len(suyas) > 1:
            por_clave[clave]["partes"] = list(suyas.values())
    return ordenar(list(por_clave.values()))


# ============================================================
# Salida
# ============================================================
_PASOS = (("verificar", "1. Comprobar"), ("contener", "2. Contener"),
          ("corregir", "3. Corregir"), ("cerrado_cuando", "Se da por cerrado cuando"))


def para_hoy(recs: List[Dict]) -> Tuple[List[Dict], List[Dict]]:
    """(las que tienen plazo HOY, las demás con el plazo vencido). La única cuenta que usan
    la portada del día y el informe de cada dominio: así dan la misma cifra."""
    hoy = [r for r in recs if r.get("plazo") == "HOY"]
    return hoy, [r for r in recs if r.get("plazo") != "HOY" and (r.get("seguimiento") or {}).get("vencida")]


def _md_guia(tipo: str, por_que: str = "") -> str:
    g = GUIAS[tipo]
    out = [f"**Por qué importa.** {por_que or g['por_que']}", ""]
    for campo, titulo in _PASOS:
        if g.get(campo):
            out.append(f"**{titulo}**")
            out += [f"- {p}" for p in g[campo]]
            out.append("")
    return "\n".join(out)


def _texto_seguimiento(r: Dict) -> str:
    """«NUEVA», «abierta desde hace 12 día(s)», «sin comprobar desde…», y quién la lleva."""
    s = r.get("seguimiento") or {}
    partes = [s.get("texto", ""), f"la lleva {s['responsable']}" if s.get("responsable") else "",
              f"tique {s['tique']}" if s.get("tique") else "", s.get("reabierto_por", ""), s.get("nota", "")]
    return " · ".join(p for p in partes if p)


def _lineas_seguimiento(seg: Dict) -> List[Tuple[str, str, List[str]]]:
    """[(título, explicación, líneas)] de lo que no es una acción pendiente."""
    from .hallazgos import _bonita
    out = []
    if seg.get("avisos"):
        out.append(("Avisos de este informe", "Lo que no se ha podido leer o entender al prepararlo.", list(seg["avisos"])))
    if seg.get("resueltas"):
        out.append((f"Resueltas desde el último escaneo ({len(seg['resueltas'])})",
                    "La fuente se ha vuelto a comprobar y ya no aparecen, o alguien las cerró a mano.",
                    [f"{h['titulo']}: {h['resumen']} ({h['resuelto_por']})" for h in seg["resueltas"]]))
    if seg.get("aceptadas"):
        out.append((f"Aceptadas ({len(seg['aceptadas'])})",
                    "Se ha decidido convivir con ellas; vuelven a la lista al caducar o si crecen.",
                    [f"{h['titulo']}: {h['resumen']} Motivo: {h['motivo']}. Hasta el {_bonita(h['caduca'])}"
                     + (f", responsable {h['responsable']}" if h.get("responsable") else "") for h in seg["aceptadas"]]))
    if seg.get("falsos_positivos"):
        out.append((f"Falsos positivos ({len(seg['falsos_positivos'])})",
                    "Alguien comprobó que no eran un problema; vuelven a la lista si aparece algo distinto.",
                    [f"{h['titulo']}: {h['resumen']} Motivo: {h['motivo']}." for h in seg["falsos_positivos"]]))
    return out


_EVOLUCION = (("fecha", "Escaneo"), ("abiertas", "Abiertas"), ("nuevas", "Nuevas"), ("primera_vista", "Vistas por primera vez"),
              ("resueltas", "Resueltas"), ("en_curso", "En curso"), ("sin_comprobar", "Sin comprobar"),
              ("aceptadas", "Aceptadas"), ("falsos_positivos", "Falsos positivos"))


def tabla_evolucion(seg: Dict, tope: int = 15) -> List[List[str]]:
    """Cómo ha ido la lista de un escaneo a otro: cabecera y una fila por fecha, la más
    reciente primero. [] si aún no hay dos fechas que comparar."""
    from .hallazgos import _bonita
    filas = list(seg.get("evolucion") or [])[-tope:]
    if len(filas) < 2:
        return []
    return [[t for _, t in _EVOLUCION]] + [[_bonita(f.get("fecha"))] + [str(f.get(k, "?")) for k, _ in _EVOLUCION[1:]]
                                           for f in reversed(filas)]


_EXPLICA_EVOLUCION = ("Nuevas y resueltas se cuentan desde el escaneo de la fecha anterior. «Vistas por primera vez»: "
                      "no consta que el problema sea nuevo.")


def _frase_seguimiento(seg: Dict) -> str:
    if "abiertas" not in seg:
        return ""
    return (f"{seg['abiertas']} abierta(s): {seg['nuevas']} nueva(s), "
            + (f"{seg['primera_vista']} vista(s) por primera vez sin que conste que sean nuevas, " if seg.get("primera_vista") else "")
            + (f"{seg['en_curso']} en curso, " if seg.get("en_curso") else "")
            + f"{seg['sin_comprobar']} sin comprobar hoy. "
            f"{len(seg['resueltas'])} resuelta(s) desde el último escaneo. Llevan abiertas {seg['dias_medios']} día(s) de media.")


# ------------------------------------------------------------
# Portada del día: qué hacer, qué ha cambiado, qué no se ha mirado
# ------------------------------------------------------------
_SEV_ORDEN = {"critica": 0, "alta": 1, "media": 2, "info": 3, "mejora": 4}
_SEV_TEXTO = {"critica": "CRÍTICA", "alta": "ALTA", "media": "MEDIA", "info": "INFO", "mejora": "MEJORA"}


def sin_constar(recs: List[Dict]) -> set:
    """Claves de ficha y CVE que hoy se ven por primera vez sin que conste que sean nuevos:
    la lista de cambios, que solo compara dos informes, no puede anunciarlos como novedad."""
    fichas = [r for r in recs or [] if r.get("tipo") == "software_vulnerable"]
    dudosas = [r for r in fichas if (r.get("seguimiento") or {}).get("no_consta_nueva")]
    ciertas = {e for r in fichas if r not in dudosas for e in r.get("elementos") or []}
    return {r["clave"].lower() for r in dudosas} | {e for r in dudosas for e in r.get("elementos") or []} - ciertas


def _cambios_de(data: Dict, dudosos: set = frozenset()) -> List[Tuple[int, str]]:
    """[(orden, frase)] de lo que un informe dice que ha cambiado desde el anterior.
    `dudosos`: lo que devuelve `sin_constar`, que tiene su propia frase."""
    from .diffing import nombres_nuevos
    dominio, ch = data.get("dominio_analizado", ""), data.get("changes_since_last_scan") or {}
    if ch.get("status") != "ok":
        return [(9, f"{dominio}: no se sabe qué ha cambiado, no hay un escaneo de otro día con el que comparar.")]
    out = []
    for c in (ch.get("amenazas") or {}).get("cambios") or []:
        sev = str(c.get("severidad") or "info")
        if str(c.get("clave") or "").lower() in dudosos:
            continue
        out.append((_SEV_ORDEN.get(sev, 3), f"[{_SEV_TEXTO.get(sev, sev.upper())}] {c.get('titulo', '')}"))
    for orden, texto, vals in ((2, "nombre(s) nuevos", nombres_nuevos(data)),
                               (1, "puerto(s) nuevos según Shodan", ch.get("puertos_nuevos") or []),
                               (2, "CVE nuevos", [c for c in ch.get("cves_nuevos") or [] if c not in dudosos]),
                               (3, "nombre(s) que ya no aparecen", ch.get("subdominios_eliminados") or [])):
        if vals:
            out.append((orden, f"{dominio}: {len(vals)} {texto}: {', '.join(_lista([str(v) for v in vals], 6))}"))
    if (ch.get("amenazas") or {}).get("error"):
        out.append((9, f"{dominio}: los cambios en amenazas no se han podido calcular."))
    return out


def portada(recs: List[Dict], informes: Dict[str, Dict], seguimiento: Dict = None) -> Dict:
    """Los tres datos de la primera pantalla del día, con todos los dominios juntos:

      hoy            [{n, titulo, resumen, equipo, estado}] acciones con plazo HOY
      vencidas       lo mismo de las que tienen otro plazo y ya se les ha pasado
      semana         cuántas hay para esta semana
      cambios        [frase], lo más grave primero, sin repetir entre dominios
      sin_comprobar  [frase] fuentes que se pidieron y no contestaron o quedaron a medias
      no_pedido      [frase] lo que este escaneo no miró a propósito o no está configurado
    """
    seg = seguimiento or {}
    hoy, vencidas = ([{"n": r["n"], "titulo": r["titulo"], "resumen": r["resumen"], "equipo": r["equipo"],
                       "estado": (r.get("seguimiento") or {}).get("texto", "")} for r in rs] for rs in para_hoy(recs))
    cambios: Dict[str, int] = {}
    de_quien: Dict[str, List[str]] = {}
    for dominio, data in informes.items():
        for orden, frase in _cambios_de(data, sin_constar(recs)):
            cambios[frase] = min(orden, cambios.get(frase, 9))
            de_quien.setdefault(frase, []).append(dominio)
    # «de 3 a 4» sin decir de qué dominio no sirve de nada.
    frases = [f if len(de_quien[f]) == len(informes) or f.startswith(de_quien[f][0]) else f"{f} ({', '.join(de_quien[f])})"
              for f, _ in sorted(cambios.items(), key=lambda kv: kv[1])]
    nuevas = [r for r in recs if (r.get("seguimiento") or {}).get("nueva")]
    if nuevas:
        frases.insert(0, f"{len(nuevas)} acción(es) nuevas en esta lista: "
                         + ", ".join(_lista([f"{r['n']}. {r['titulo']}" for r in nuevas], 6)))
    vistas = [r for r in recs if (r.get("seguimiento") or {}).get("no_consta_nueva")]
    if vistas:
        frases.insert(bool(nuevas), f"Hoy se ven por primera vez {len(vistas)} acción(es), pero no consta que el problema sea nuevo: "
                                    + ", ".join(_lista([f"{r['n']}. {r['titulo']}" for r in vistas], 8)))
    if seg.get("resueltas"):
        frases.append(f"{len(seg['resueltas'])} resuelta(s) desde el último escaneo: "
                      + "; ".join(_lista([h["resumen"] for h in seg["resueltas"]], 4)))
    # La misma fuente caída sale en el informe de cada dominio: una línea, con sus dominios.
    mal: Dict[Tuple[str, str], List[str]] = {}
    fuera: Dict[Tuple[str, str], List[str]] = {}
    for dominio, data in informes.items():
        for c in cobertura(data):
            if c["estado"] == estado.OK or c.get("motivo") == _SIN_ESTADO:
                continue
            destino = mal if c["estado"] in (estado.NO_COMPROBADO, estado.PARCIAL) else fuera
            destino.setdefault((c["fuente"], estado.texto({"consulta": c})), []).append(dominio)

    def _frases(d: Dict) -> List[str]:
        """Una línea por fuente, aunque en cada dominio le haya pasado algo distinto."""
        por_fuente: Dict[str, List[str]] = {}
        for (fuente, texto), doms in d.items():
            por_fuente.setdefault(fuente, []).append(
                _corto(texto, 400) + (f" [{', '.join(doms)}]" if len(doms) < len(informes) else ""))
        return [f"{fuente}: {' | '.join(textos)}" for fuente, textos in por_fuente.items()]

    sin = sorted(_frases(mal), key=lambda f: "sin comprobar" not in f)      # lo que falta entero, antes
    return {"hoy": hoy, "vencidas": vencidas, "semana": sum(1 for r in recs if r["plazo"] == "ESTA SEMANA"), "cambios": frases,
            "sin_comprobar": list(seg.get("avisos") or []) + sin, "no_pedido": _frases(fuera)}


def _frase_vencidas(p: Dict) -> str:
    vs = p.get("vencidas") or []
    return f"Con el plazo vencido, aunque no era de hoy ({len(vs)}): " + ", ".join(
        f"{v['n']}. {v['titulo']}" for v in vs) if vs else ""


def _portada_md(p: Dict) -> List[str]:
    out = [f"## Qué hacer hoy ({len(p['hoy'])})", ""]
    out += [f"- **{h['n']}. {md(h['titulo'])}** ({md(h['equipo'])}): {md(h['resumen'])}"
            + (f" — {md(h['estado'])}" if h["estado"] else "") for h in p["hoy"]] or ["- Nada con plazo de hoy" + (" en lo que se ha podido comprobar." if p["sin_comprobar"] else ".")]
    if _frase_vencidas(p):
        out.append(f"- {md(_frase_vencidas(p))}")
    if p["semana"]:
        out.append(f"- Además, {p['semana']} acción(es) para esta semana.")
    out += ["", "## Qué ha cambiado", ""] + ([f"- {md(c)}" for c in _lista(p["cambios"], 25)] or ["- Sin cambios desde el último escaneo."])
    out += ["", "## Qué no se ha podido comprobar", ""]
    out += [f"- {md(c)}" for c in p["sin_comprobar"]] or ["- Todas las fuentes pedidas han contestado."]
    if p["no_pedido"]:
        out += ["", "No se ha pedido o no está configurado: " + "; ".join(md(c) for c in p["no_pedido"]) + "."]
    return out + ["", "---", ""]


def _portada_html(p: Dict, informes: List[Tuple[str, str]] = None) -> str:
    def _ul(filas: List[str]) -> str:
        return f"<ul>{''.join(f'<li>{f}</li>' for f in filas)}</ul>"

    hoy = [f"<a href='#r{h['n']}'><b>{h['n']}. {_h(h['titulo'])}</b></a> "
           f"<span class='mu'>({_h(h['equipo'])}{' · ' + _h(h['estado']) if h['estado'] else ''})</span><br>{_h(h['resumen'])}"
           for h in p["hoy"]]
    hoy = hoy or ["Nada con plazo de hoy" + (" en lo que se ha podido comprobar." if p["sin_comprobar"] else ".")]
    vencidas = p.get("vencidas") or []
    if vencidas:
        hoy.append(f"<details open><summary>Otras {len(vencidas)} con el plazo vencido, aunque no eran de hoy</summary>" + _ul(
            [f"<a href='#r{v['n']}'>{v['n']}. {_h(v['titulo'])}</a> <span class='mu'>({_h(v['equipo'])})</span><br>{_h(v['resumen'])}"
             for v in vencidas]) + "</details>")
    if p["semana"]:
        hoy.append(f"Además, {p['semana']} acción(es) para esta semana.")
    cambios, resto = p["cambios"][:12], p["cambios"][12:]
    enlaces = (" · ".join(f"<a href='{html.escape(u, quote=True)}'>{html.escape(t)}</a>" for t, u in informes or []))
    return ("<div class='portada'>"
            f"<section class='rec p0'><h2>Qué hacer hoy ({len(p['hoy'])})</h2>{_ul(hoy)}</section>"
            "<section class='rec p2'><h2>Qué ha cambiado</h2>"
            + _ul([_h(c) for c in cambios] or ["Sin cambios desde el último escaneo."])
            + (f"<details><summary>{len(resto)} cambio(s) más</summary>{_ul([_h(c) for c in resto])}</details>" if resto else "")
            + f"</section><section class='rec p1'><h2>Qué no se ha podido comprobar ({len(p['sin_comprobar'])})</h2>"
            + _ul([_h(c) for c in p["sin_comprobar"]] or ["Todas las fuentes pedidas han contestado."])
            + (f"<details><summary>No pedido o sin configurar ({len(p['no_pedido'])})</summary>"
               f"{_ul([_h(c) for c in p['no_pedido']])}</details>" if p["no_pedido"] else "")
            + "</section>" + (f"<p class='mu'>Informes del día: {enlaces}</p>" if enlaces else "") + "</div>")


def _md_rec(r: Dict) -> str:
    # Los comentarios de una denuncia o el texto de un foro los escribe cualquiera: van
    # siempre por md(), que no deja pasar enlaces, imágenes ni formato.
    apoyo = f" (con apoyo de {r['apoyo']})" if r.get("apoyo") else ""
    out = [f"## {r['n']}. {md(r['titulo'])}", "",
           f"**Plazo:** {r['plazo']} · **Responsable:** {md(r['equipo'])}{md(apoyo)}"
           + (f" · **Dominio(s):** {md(', '.join(r['dominios']))}" if r["dominios"] else "")
           + (f" · **Estado:** {md(_texto_seguimiento(r))}" if _texto_seguimiento(r) else ""),
           f"Clave para `hallazgos.json`: {Cod(r['clave']).md()}", "",
           f"**Qué se ha visto.** {md(r['resumen'])}", "", "**Evidencia**"]
    out += [f"- {md(e)}" for e in r["evidencia"]] or ["- (ver el informe)"]
    out += ["", _md_guia(r["tipo"], r.get("por_que", "")), "---", ""]
    return "\n".join(out)


def _celda(texto) -> str:
    """Texto ajeno dentro de una tabla: además de escaparlo, un «|» la descuadraría entera."""
    return md(texto).replace("|", "\\|")


def a_markdown(recs: List[Dict], fecha: str, equipo: str = None, seguimiento: Dict = None, portada: Dict = None) -> str:
    sel = [r for r in recs if equipo is None or r["equipo"] == equipo or r.get("apoyo") == equipo]
    titulo = f"Recomendaciones para {equipo}" if equipo else "Recomendaciones del escaneo"
    seg = seguimiento or {}
    con_estado = any(r.get("seguimiento") for r in sel)
    out = [f"# {titulo} — {fecha}", ""] + (_portada_md(portada) if portada else []) + [
           f"{len(sel)} acción(es), ordenadas por plazo. Cada una trae la evidencia del escaneo y los pasos."]
    if equipo is None and _frase_seguimiento(seg):
        out += ["", _frase_seguimiento(seg)]
    out += ["", "| # | Plazo | " + ("Estado | " if con_estado else "") + "Responsable | Qué | Resumen |",
            "|---|-------|" + ("--------|" if con_estado else "") + "-------------|-----|---------|"]
    out += [f"| {r['n']} | {r['plazo']} | "
            + (f"{_celda((r.get('seguimiento') or {}).get('texto', ''))} | " if con_estado else "")
            + f"{_celda(r['equipo'])} | {_celda(r['titulo'])} | {_celda(r['resumen'])} |" for r in sel]
    out += ["", "---", ""]
    out += [_md_rec(r) for r in sel]
    if equipo is None:
        for tit, exp, lineas in _lineas_seguimiento(seg):
            out += [f"## {tit}", "", exp, ""] + [f"- {md(li)}" for li in lineas] + [""]
        tabla = tabla_evolucion(seg)
        if tabla:
            out += ["## Evolución", "", _EXPLICA_EVOLUCION, "", f"| {' | '.join(tabla[0])} |", "|---" * len(tabla[0]) + "|"]
            out += [f"| {' | '.join(map(_celda, f))} |" for f in tabla[1:]] + [""]
    return "\n".join(out)


def guia_markdown(tipo: str) -> str:
    g = GUIAS[tipo]
    apoyo = f" (con apoyo de {g['apoyo']})" if g.get("apoyo") else ""
    return (f"# Guía: {g['titulo']}\n\n**Responsable habitual:** {g['equipo']}{apoyo} · "
            f"**Plazo orientativo:** {g['plazo']}\n\n{_md_guia(tipo)}")


_CSS = enlaces.paleta(fg="tinta", mu="gris", bg="papel", card="hoja", bd="raya", hoy="rojo", sem="naranja", mes="link", lib="gris") + """
*{box-sizing:border-box}body{font:16px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:var(--fg);background:var(--bg);margin:0;padding:24px 16px}
a{color:var(--mes)}main{max-width:980px;margin:0 auto}h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:0 0 6px}.mu{color:var(--mu)}
.filtros{display:flex;flex-wrap:wrap;gap:8px;margin:18px 0}.filtros button{font:inherit;padding:6px 12px;border:1px solid var(--bd);background:var(--card);color:var(--fg);border-radius:999px;cursor:pointer}
.filtros button.on{background:var(--fg);color:var(--bg)}
.rec{background:var(--card);border:1px solid var(--bd);border-left:5px solid var(--lib);border-radius:8px;padding:16px 18px;margin:0 0 14px}
.rec.p0{border-left-color:var(--hoy)}.rec.p1{border-left-color:var(--sem)}.rec.p2{border-left-color:var(--mes)}
.chip{display:inline-block;font-size:12px;font-weight:600;padding:2px 8px;border-radius:999px;border:1px solid var(--bd);margin-right:6px}
.p0 .plazo{color:var(--hoy);border-color:var(--hoy)}.p1 .plazo{color:var(--sem);border-color:var(--sem)}.p2 .plazo{color:var(--mes);border-color:var(--mes)}
ul{margin:6px 0 12px;padding-left:20px}li{margin:3px 0;overflow-wrap:anywhere}h3{font-size:14px;margin:12px 0 2px}
code{font:13px ui-monospace,Menlo,Consolas,monospace;background:rgba(127,127,127,.15);padding:1px 4px;border-radius:4px}
details{margin-top:8px}summary{cursor:pointer;font-weight:600}
.ancha{overflow-x:auto}table{border-collapse:collapse;font-size:14px}th,td{text-align:right;padding:5px 10px;border-bottom:1px solid var(--bd)}th:first-child,td:first-child{text-align:left;white-space:nowrap}
@media print{.filtros{display:none}details{display:block}body{background:#fff}}
"""


def _h(texto: str) -> str:
    """Escapa y convierte `código` en <code>."""
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", html.escape(str(texto)))


def _lis(fuentes: List[Dict]) -> str:
    return "".join(f"<li>{enlaces.a_html(f)}{': <small>' + _h(f['para']) + '</small>' if f['para'] != 'guía' else ''}</li>" for f in fuentes)


def a_html(recs: List[Dict], fecha: str, dominios: List[str], personas: List[Dict] = None,
           clientes: List[Dict] = None, de_lista: List[Dict] = None, seguimiento: Dict = None,
           portada: Dict = None, informes: List[Tuple[str, str]] = None, comprobacion: Dict = None) -> str:
    """Todo en una página. Con `portada` (ver la función del mismo nombre) la primera
    pantalla dice qué hacer hoy, qué ha cambiado y qué no se ha podido comprobar;
    `informes` son (texto, enlace) de los informes técnicos del día."""
    seg = seguimiento or {}
    bloque_personas = ""
    if personas is not None:
        filas = "".join(
            f"<li><b>{html.escape(p['correo'])}</b>{' (' + html.escape(p['nombre']) + ')' if p.get('nombre') else ''}: "
            + "; ".join(f"{html.escape(m['que'])}{' · ' + html.escape(m['fecha']) if m.get('fecha') else ''}"
                        for m in p["motivos"]) + "</li>" for p in personas)
        sin_id = "".join(
            f"<li>{c['total']} cuenta(s) de clientes de {html.escape(c.get('dominio', ''))} robadas: la fuente no "
            f"dice quiénes son, solo en qué URL.</li>" for c in clientes or [] if c.get("total"))
        bloque_personas = (
            f"<section class='rec p0'><h2>Personas a avisar ({len(personas)})</h2>"
            f"<ul>{filas or '<li>' + html.escape(sin_personas(comprobacion)) + '</li>'}{sin_id}</ul>"
            f"<p class='mu'>Detalle y mensaje listo para enviar en <code>PERSONAS_A_AVISAR.md</code>.</p></section>")
    if de_lista:
        filas = "".join(
            f"<li><b>{html.escape(p['correo'])}</b>{' (' + html.escape(p['nombre']) + ')' if p.get('nombre') else ''}: "
            + "; ".join(dict.fromkeys(html.escape(m['que']) for m in p["motivos"]))
            + (f" · antes del corte: {html.escape(p['antes_del_corte'])}" if p.get("antes_del_corte") else "") + "</li>"
            for p in de_lista)
        bloque_personas += (
            f"<section class='rec p0'><h2>Clientes de la lista comprobada a avisar ({len(de_lista)})</h2><ul>{filas}</ul>"
            f"<p class='mu'>Cerrar sesiones y forzar cambio de contraseña. Detalle en <code>PERSONAS_A_AVISAR.md</code>.</p></section>")
    equipos = [e for e in EQUIPOS if any(r["equipo"] == e or r.get("apoyo") == e for r in recs)]
    botones = "<button class='on' data-e=''>Todas</button>" + "".join(
        f"<button data-e='{html.escape(e)}'>{html.escape(e)}</button>" for e in equipos)
    tarjetas = []
    for r in recs:
        g = GUIAS[r["tipo"]]
        pasos = "".join(
            f"<h3>{html.escape(t)}</h3><ul>{''.join(f'<li>{_h(p)}</li>' for p in g[c])}</ul>"
            for c, t in _PASOS if g.get(c))
        apoyo = f" · apoyo: {html.escape(r['apoyo'])}" if r.get("apoyo") else ""
        tarjetas.append(
            f"<section id='r{r['n']}' class='rec p{_ORDEN_PLAZO[r['plazo']]}' data-e='{html.escape(r['equipo'])}|{html.escape(r.get('apoyo', ''))}'>"
            f"<div><span class='chip plazo'>{r['plazo']}</span><span class='chip'>{html.escape(r['equipo'])}{apoyo}</span>"
            + (f"<span class='chip'>{html.escape(', '.join(r['dominios']))}</span>" if r["dominios"] else "")
            + (f"<span class='chip'>{html.escape(_texto_seguimiento(r))}</span>" if _texto_seguimiento(r) else "")
            + f"</div><h2>{r['n']}. {html.escape(r['titulo'])}</h2><p>{_h(r['resumen'])}</p>"
            f"<h3>Evidencia</h3><ul>{''.join(f'<li>{_h(e)}</li>' for e in r['evidencia'])}</ul>"
            f"<p class='mu'>{_h(r.get('por_que') or g['por_que'])}</p><details open><summary>Qué hacer</summary>{pasos}</details>"
            + "".join(f"<h3>{t}</h3><ul>{_lis(fs)}</ul>"
                      for t, fs in (("Dónde comprobarlo", enlaces.de_accion(r)), ("Para saber más", enlaces.referencias(r["tipo"]))) if fs)
            + f"<p class='mu'>Clave en hallazgos.json: <code>{html.escape(r['clave'])}</code></p></section>")
    otras = "".join(
        f"<section class='rec'><h2>{html.escape(t)}</h2><p class='mu'>{html.escape(e)}</p>"
        f"<ul>{''.join(f'<li>{_h(li)}</li>' for li in ls)}</ul></section>" for t, e, ls in _lineas_seguimiento(seg))
    tabla = tabla_evolucion(seg)
    if tabla:
        otras += (f"<section class='rec'><h2>Evolución</h2><p class='mu'>{html.escape(_EXPLICA_EVOLUCION)}</p><div class='ancha'><table>"
                  f"<tr>{''.join(f'<th>{html.escape(c)}</th>' for c in tabla[0])}</tr>"
                  + "".join(f"<tr>{''.join(f'<td>{html.escape(c)}</td>' for c in f)}</tr>" for f in tabla[1:]) + "</table></div></section>")
    frase = _frase_seguimiento(seg)
    ips = [str(o["ip"]) for r in recs for o in r.get("origen") or [] if o.get("ip")]
    return enlaces.acabar(
            f"<!doctype html><html lang='es'><head><meta charset='utf-8'><meta name='referrer' content='no-referrer'>"
            f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>Recomendaciones {html.escape(fecha)}</title><style>{_CSS}</style></head><body><main>"
            f"<h1>Recomendaciones del escaneo</h1><p class='mu'>{html.escape(fecha)} · {html.escape(', '.join(dominios))} · "
            f"{len(recs)} acción(es) ordenadas por plazo</p>" + (f"<p class='mu'>{html.escape(frase)}</p>" if frase else "")
            + (_portada_html(portada, informes) if portada else "")
            + f"{bloque_personas}<div class='filtros'>{botones}</div>{''.join(tarjetas)}{otras}"
            "<script>document.querySelectorAll('.filtros button').forEach(b=>b.onclick=()=>{"
            "document.querySelectorAll('.filtros button').forEach(x=>x.classList.toggle('on',x===b));"
            "const e=b.dataset.e;document.querySelectorAll('.rec[data-e]').forEach(r=>{"
            "r.style.display=(!e||r.dataset.e.split('|').includes(e))?'':'none'})})</script></main></body></html>", enlaces.ips_de(
                *({"threat_intel": {"ip_address": ip}} for ip in ips)))


def sin_personas(comprobacion: Optional[Dict]) -> str:
    """Qué decir cuando no hay a quién avisar. Solo tranquiliza si se ha mirado de verdad."""
    c = comprobacion or {}
    hechos = c.get("consultados") or 0
    if not hechos:
        return ("No se ha comprobado ningún correo: la herramienta no conoce ninguno de este dominio o la fuente no "
                "contestó. Pon los de la plantilla en MONITOR_EMAILS.")
    if c.get("sin_comprobar") or not estado.comprobado(c):
        return (f"Ningún correo corporativo aparece comprometido en lo que se ha podido comprobar, que no es todo "
                f"({hechos} hechos, {len(c.get('sin_comprobar') or [])} pendientes).")
    if hechos == 1:
        return "El único correo corporativo conocido no aparece comprometido."
    return f"Ninguno de los {hechos} correos corporativos conocidos aparece comprometido."


def personas_markdown(personas: List[Dict], clientes: List[Dict], comprobacion: Dict, fecha: str,
                      de_lista: List[Dict] = None) -> str:
    """Fichero para quien tiene que AVISAR a la gente: a quién, por qué y un
    mensaje listo para enviar. `de_lista`: personas (clientes) que salen de una
    lista comprobada con `--emails-file`."""
    from .personas import MENSAJE_AVISO, MENSAJE_CLIENTE
    out = [f"# Personas a avisar — {fecha}", "",
           f"{len(personas)} persona(s) con credenciales comprometidas. Ordenadas por gravedad.", ""]
    if personas:
        out += ["| A quién | Qué le ha pasado | Fecha | Qué tiene que hacer |", "|---|---|---|---|"]
        for p in personas:
            quien = p["correo"] + (f" ({p['nombre']})" if p.get("nombre") else "")
            for m in p["motivos"]:
                out.append("| " + " | ".join(map(_celda, (quien, f"{m['que']}. " + " · ".join(x for x in (m.get("detalle"), m.get("pista")) if x),
                                                         m.get("fecha", ""), m.get("que_hacer", "")))) + " |")
        out.append("")
    if not personas:
        out += [sin_personas(comprobacion), ""]
    if comprobacion:
        out += [f"Correos corporativos comprobados contra la fuente de infostealers: "
                f"{comprobacion.get('consultados', 0)}"
                + (f"; sin comprobar por límite del servicio: {len(comprobacion.get('sin_comprobar') or [])}"
                   if comprobacion.get("sin_comprobar") else "")
                + f"; con el equipo infectado: {len(comprobacion.get('infectados') or {})}.",
                "Solo se comprueban los correos que la herramienta conoce (fuentes públicas, autores de "
                "commits y la lista `MONITOR_EMAILS` del `.env`). Para cubrir a toda la plantilla, pon ahí "
                "todos los correos corporativos.", ""]
    for c in clientes:
        if not c.get("total"):
            continue
        out += [f"## Clientes de {md(c.get('dominio', ''))}: {c['total']} cuenta(s) robadas, sin identificar", "",
                "Son usuarios de la aplicación con el equipo infectado. La fuente gratuita da cuántos son y en "
                "qué URL, **no quiénes**: desde este informe no se les puede avisar uno a uno. Para "
                "identificarlos hace falta el plan de pago de la fuente o cruzar con los registros de acceso "
                "de la aplicación (inicios de sesión desde dispositivos o países nuevos).", ""]
        out += [f"- {Cod(u.get('url')).md()}: {u.get('cuentas')} cuenta(s)" for u in c.get("urls") or []]
        out.append("")
    if de_lista:
        out += [f"## Clientes de la lista comprobada: {len(de_lista)} a avisar", "",
                "Salen de una lista que se le dio a la herramienta (cuentas afectadas por un incidente, por ejemplo), "
                "no de un descubrimiento. A todos: cerrar sesiones y forzar el cambio de contraseña. No se ha probado "
                "ninguna credencial; si hay que saber si la contraseña filtrada es la actual, lo comprueba Desarrollo "
                "contra los hashes.", "",
                "| A quién | Qué le ha pasado | Fecha | Ya antes del corte | Qué hay que hacer |", "|---|---|---|---|---|"]
        for p in de_lista:
            quien = p["correo"] + (f" ({p['nombre']})" if p.get("nombre") else "") + (f" · {p['grupo']}" if p.get("grupo") else "")
            for m in p["motivos"]:
                out.append("| " + " | ".join(map(_celda, (quien, f"{m['que']}. {m.get('detalle', '')}", m.get("fecha", ""),
                                                         p.get("antes_del_corte") or "—", m.get("que_hacer", "")))) + " |")
        out += ["", "### Mensaje para clientes", "", "```", MENSAJE_CLIENTE.rstrip(), "```", ""]
    out += ["## Mensaje para enviar", "",
            "Rellena el nombre y el motivo (columna «Qué le ha pasado») y envíalo desde el buzón de "
            "seguridad o por un canal que la persona reconozca. No incluyas enlaces.", "", "```",
            MENSAJE_AVISO.format(nombre="<nombre>", motivo="<qué le ha pasado>").rstrip(), "```", ""]
    return "\n".join(out)


def codigo_markdown(codigo: Dict, fecha: str, sin_vigilar: List[Dict] = None) -> str:
    """Resumen de la lectura completa del código de la organización. Las
    credenciales se listan por UBICACIÓN; el valor nunca se guarda. `sin_vigilar`: lo
    que devuelve `codigo_org.dominios_sin_vigilar` (None si no se calculó)."""
    repos = codigo.get("repos") or []
    out = [f"# Código de la organización «{codigo.get('org', '')}» — lectura del {str(codigo.get('fecha', ''))[:10]}", "",
           f"{len(repos)} repositorios, {sum(r.get('leidos', 0) for r in repos)} ficheros de texto leídos "
           f"({sum(r.get('bytes', 0) for r in repos) // 2**20} MB). Informe generado el {fecha}.", ""]
    if codigo.get("errores"):
        out += ["**No se pudieron leer:** " + "; ".join(codigo["errores"]), ""]
    if codigo.get("avisos"):
        out += ["**Avisos de la lectura**", ""] + [f"- {a}" for a in codigo["avisos"]] + [""]
    atrasados = [r for r in repos if r.get("error")]
    if atrasados:
        out += ["**Repositorios que hoy no se han podido leer** (lo que sigue es de su última lectura buena)", "",
                "| Repositorio | Última lectura | Motivo |", "|---|---|---|"]
        out += [f"| {r.get('nombre', '')} | {str(r.get('comprobado_el') or r.get('leido_el') or '')[:10] or 'nunca'} | "
                f"{_celda(r['error'])[:160]} |" for r in atrasados] + [""]

    out += ["## Versiones de software fijadas en el código", "",
            "Es donde hay que tocar para actualizar: la imagen que se despliega sale de estas líneas.", "",
            "| Imagen | Dónde |", "|---|---|"]
    out += [f"| `{img}` | {', '.join(d[:6])} |" for img, d in (codigo.get("imagenes") or {}).items()]

    certs = [c for c in codigo.get("certificados") or [] if c.get("con_clave")]
    if certs:
        out += ["", "## Certificados con su clave privada en el repositorio", "",
                "| Certificado | Caduca | Dónde |", "|---|---|---|"]
        vistos = set()
        for c in certs:
            if c["huella"] in vistos:
                continue
            vistos.add(c["huella"])
            sitios = sorted({x["donde"] for x in certs if x["huella"] == c["huella"]})
            out.append(f"| {c['cn']} | {c['caduca_el']} | {', '.join(sitios[:6])} |")

    secretos = codigo.get("secretos") or []
    out += ["", "## Credenciales y ficheros sensibles (ubicaciones)", "",
            "Cada línea es un sitio que hay que abrir y revisar. Gravedad: **alta** = clave de nube, clave "
            "privada, URL con contraseña o fichero de entorno; **media** = contraseña escrita en claro; "
            "**info** = clave pública por diseño (apps móviles), solo hay que restringirla.", ""]
    for grav in ("alta", "media", "info", "baja"):
        grupo = [s for s in secretos if s.get("gravedad") == grav]
        if not grupo:
            continue
        out += [f"### Gravedad {grav} ({len(grupo)})", ""]
        por_repo: Dict[str, List[str]] = {}
        for s in grupo:
            repo, ruta = s["donde"].split(":", 1)
            por_repo.setdefault(repo, []).append(f"{ruta}" + (f":{s['linea']}" if s.get("linea") else "")
                                                 + f" — {s['tipo']}")
        for repo, filas in sorted(por_repo.items(), key=lambda kv: -len(kv[1])):
            out += [f"**{repo}** ({len(filas)})", ""] + [f"- `{f}`" for f in sorted(set(filas))] + [""]

    hist = codigo.get("historial") or {}
    if hist:
        hs = hist.get("hallazgos") or []
        out += [f"## Historial de git ({len(hs)})", "",
                f"Leído el {str(hist.get('fecha') or '?')[:10]}: {estado.texto(hist)}. Una clave borrada en un commit "
                "posterior sigue aquí y sigue valiendo si nadie la cambió.", ""]
        if hs:
            sigue = {True: "sí", False: "no", None: "sin comparar"}
            out += ["| Gravedad | Tipo | Dónde | Commit | Fecha | Retirada | ¿Sigue en la versión actual? |",
                    "|---|---|---|---|---|---|---|"]
            out += [f"| {h.get('gravedad', '')} | {_celda(h.get('tipo', ''))} | `{h.get('repo')}:{_celda(h.get('ruta', ''))}` | "
                    f"{str(h.get('commit') or '')[:10]} | {str(h.get('fecha') or '')[:10]} | "
                    f"{str(h.get('retirado_el') or '')[:10] or '—'} | {sigue.get(h.get('en_version_actual'), '')} |" for h in hs[:200]]
            if len(hs) > 200:
                out.append(f"\n… y {len(hs) - 200} más.")
        out.append("")

    if sin_vigilar is not None:
        out += [f"## Dominios que nadie vigila ({len(sin_vigilar)})", "",
                "Salen del código o de nuestros certificados y no están entre los dominios que se escanean. Confianza "
                "**alta** o **media**: parecen de la empresa; **baja**: lo más probable es que sean de un proveedor.", ""]
        if sin_vigilar:
            out += ["| Dominio | Confianza | Por qué | Dónde |", "|---|---|---|---|"]
            out += [f"| `{f['dominio']}` | {f.get('confianza', '')} | {_celda('; '.join(f.get('motivos') or []))} | "
                    f"{_celda(', '.join((f.get('donde') or [])[:3]))} |" for f in sin_vigilar[:60]]
    elif codigo.get("dominios"):
        out += ["## Otros dominios que aparecen en la infraestructura", "",
                "Candidatos a dominio hermano (propio pero fuera de los objetivos) o a proveedor.", ""]
        out += [f"- `{d}` ({n} menciones)" for d, n in list(codigo["dominios"].items())[:30]]
    if codigo.get("ips"):
        out += ["", f"## IPs públicas escritas en el código ({len(codigo['ips'])})", ""]
        out += [f"- `{ip}` — {', '.join(d[:2])}" for ip, d in list(codigo["ips"].items())[:120]]
    out += ["", f"## Nombres de los dominios propios en el código: {len(codigo.get('hosts') or {})}", "",
            f"Correos corporativos de autores de commits: {len(codigo.get('correos') or {})} "
            "(se usan para la comprobación de personas a avisar).", ""]
    return "\n".join(out)


def escribir_carpeta(recs: List[Dict], destino: str, fecha: str, dominios: List[str],
                     personas: List[Dict] = None, clientes: List[Dict] = None,
                     comprobacion: Dict = None, codigo: Dict = None, de_lista: List[Dict] = None,
                     seguimiento: Dict = None, portada: Dict = None, informes: List[Tuple[str, str]] = None,
                     sin_vigilar: List[Dict] = None) -> List[str]:
    """Escribe la carpeta de recomendaciones. Devuelve las rutas creadas. Lleva correos
    de personas y fallos sin corregir: solo la puede leer quien lanza la herramienta."""
    os.makedirs(os.path.join(destino, "guias"), exist_ok=True)
    try:
        os.chmod(destino, 0o700)
    except OSError as e:
        log.warning("   [!] No se han podido restringir los permisos de %s: %s", destino, e)
    rutas = []

    def _w(nombre: str, texto: str) -> None:
        ruta = os.path.join(destino, nombre)
        escribir_atomico(ruta, texto)
        rutas.append(ruta)

    _w(f"recomendaciones_{fecha}.html", a_html(recs, fecha, dominios, personas, clientes, de_lista=de_lista,
                                               seguimiento=seguimiento, portada=portada, informes=informes,
                                               comprobacion=comprobacion))
    _w("00_TODAS.md", a_markdown(recs, fecha, seguimiento=seguimiento, portada=portada))
    if personas is not None:
        _w("PERSONAS_A_AVISAR.md", personas_markdown(personas, clientes or [], comprobacion or {}, fecha,
                                                     de_lista=de_lista))
    if codigo:
        _w("CODIGO_DE_LA_ORGANIZACION.md", codigo_markdown(codigo, fecha, sin_vigilar))
    de_equipo = []
    for equipo in EQUIPOS:
        if any(r["equipo"] == equipo or r.get("apoyo") == equipo for r in recs):
            de_equipo.append(f"{equipo.upper().replace(' ', '_')}.md")
            _w(de_equipo[-1], a_markdown(recs, fecha, equipo))
    for tipo in GUIAS:
        _w(os.path.join("guias", f"GUIA_{tipo}.md"), guia_markdown(tipo))
    por_plazo = {p: sum(1 for r in recs if r["plazo"] == p) for p in PLAZOS}
    _w("LEEME.txt", "\n".join([
        f"RECOMENDACIONES DEL ESCANEO — {fecha} — {', '.join(dominios)}", "",
        f"{len(recs)} acciones: " + " · ".join(f"{n} {p}" for p, n in por_plazo.items() if n), "",
        f"Para verlo todo junto: informe_{fecha}/INFORME.html, o ULTIMO_INFORME.html, que siempre abre el más reciente.",
        f"Para dárselo a una IA: informe_{fecha}/PARA_LA_IA.md, con los correos tapados.", "",
        f"  recomendaciones_{fecha}.html   Arriba: qué hacer hoy, qué ha cambiado y qué no se ha podido comprobar.",
        "                                 Debajo, todas las acciones, con filtro por equipo.",
        "  00_TODAS.md                    Lo mismo en texto, para pegar en un ticket.",
        # Solo lo que de verdad se ha escrito.
        *(["  PERSONAS_A_AVISAR.md           A quién hay que escribir hoy, por qué, y el mensaje listo para enviar."]
          if personas is not None else []),
        *(["  CODIGO_DE_LA_ORGANIZACION.md   Lo que sale de leer los repositorios: versiones fijadas, claves y",
           "                                 ficheros sensibles (solo dónde están), certificados con su clave."]
          if codigo else []),
        *([f"  {' / '.join(de_equipo)}",
           "                                 Solo lo que le toca a cada equipo (como responsable o como apoyo)."]
          if de_equipo else []),
        "  guias/                         Procedimiento general de cada tipo de hallazgo, haya salido hoy o no:",
        "                                 qué hacer si un día pasa.", "",
        "Cada recomendación trae: qué se ha visto, la evidencia del escaneo, por qué importa,",
        "cómo comprobarlo, cómo contenerlo, cómo corregirlo y cuándo se da por cerrado.", "",
        "Los plazos son orientativos y los pone la herramienta según la gravedad:",
        "  HOY           posible intrusión, credenciales en uso o explotación activa conocida",
        "  ESTA SEMANA   fallo grave o con exploit público",
        "  ESTE MES      deuda con riesgo acotado",
        "  CUANDO SE PUEDA  orden e inventario", "",
        "El estado de cada hallazgo (abierto, en curso, aceptado, falso positivo, resuelto), su responsable y sus fechas están en",
        "outputs/hallazgos.json, que se puede editar a mano o con python3 -m scripts.modules.hallazgos.", ""]))
    # Al regenerar, lo que ya no toca (un equipo que se ha quedado sin tareas) se borra:
    # si no, seguiría ahí con la lista vieja. Solo ficheros con nombre propio de esta carpeta.
    propios = [f"{e.upper().replace(' ', '_')}.md" for e in EQUIPOS] + ["PERSONAS_A_AVISAR.md", "CODIGO_DE_LA_ORGANIZACION.md"]
    for nombre in propios:
        ruta = os.path.join(destino, nombre)
        if ruta not in rutas and os.path.isfile(ruta):
            os.remove(ruta)
    return rutas
