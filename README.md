<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/portada-movil.svg">
    <img src="assets/portada.svg" alt="OSINT-Unredacted. Lo que Internet sabe de ti, sin tachones." width="100%">
  </picture>
</p>

Tu organización tiene cosas a la vista en Internet que nadie recuerda haber puesto ahí. Un servidor de pruebas, un certificado a punto de caducar, una contraseña en una filtración de hace tres años.

Alguien las va a encontrar. **OSINT-Unredacted las encuentra antes y te dice qué hacer con cada una.**

## Lo que sale al quitar los tachones

```diff
- HOY            Sistemas     db.ejemplo.com tiene una base de datos abierta a todo Internet
! ESTA SEMANA    Sistemas     El certificado de shop.ejemplo.com caduca en 18 días
! ESTA SEMANA    Desarrollo   blog.ejemplo.com usa un Apache con un fallo ya en uso
! ESTA SEMANA    Sistemas     Cualquiera puede enviar correo haciéndose pasar por ejemplo.com
+ RESUELTO       Sistemas     El panel de dev.ejemplo.com ya no se ve desde fuera
# SIN COMPROBAR  urlscan.io no ha contestado: no sé si hay algo
```

Cada línea trae su ficha: la prueba, a quién le toca, los pasos para arreglarlo y los enlaces para que lo compruebes tú.

<details>
<summary><b>Ver el informe de verdad</b></summary>
<br>

<img src="assets/informe.png" alt="Portada del informe con lo urgente, las cifras y los dos dominios comparados" width="100%">

<img src="assets/ficha.png" alt="Una tarea abierta: por qué importa, qué se ha visto, los pasos y los enlaces a las fuentes" width="100%">

Los datos de las imágenes son inventados.

</details>

## Ponlo en marcha

En macOS o Linux, con git y Python 3.11.5 o superior (en Debian y Ubuntu, también el paquete `python3-venv`):

```bash
git clone https://github.com/lesmes333/OSINT-Unredacted.git
cd OSINT-Unredacted
./install.sh
source venv/bin/activate
python main.py -d ejemplo.com -y
```

Cambia `ejemplo.com` por tu dominio. Al acabar, abre `outputs/ULTIMO_INFORME.html`: una sola página con todos tus dominios juntos.

¿Prefieres preguntárselo a una IA? Dale `PARA_LA_IA.md`, que está en `outputs/informe_<fecha>/`. Va con los correos tapados.

No hace falta ninguna clave. Con [las gratuitas](.env.example) encuentra más cosas. En Windows, [instálalo a mano](docs/GUIA.md#instalación).

> [!IMPORTANT]
> Solo dominios tuyos, o con permiso por escrito de su dueño. La herramienta se conecta a esas máquinas y deja rastro en sus registros.

## Pregúntale

**¿Qué tengo a la vista?**<br>
Webs, subdominios y máquinas, dónde están y qué puertas tienen abiertas.

```bash
python main.py -d ejemplo.com -y
```

**¿Por dónde podrían entrar?**<br>
Programas sin actualizar, y cuáles de sus fallos se están usando ahora mismo en ataques. La orden de arriba ya lo mira; para verlo entero hace falta Docker. Si no lo quieres:

```bash
python main.py -d ejemplo.com -y --no-fingerprint
```

**¿Se habla de nosotros donde no se debe?**<br>
Filtraciones, equipos infectados, foros, Telegram y webs de ransomware. Necesita Tor.

```bash
python main.py -d ejemplo.com --all --tor
```

**¿Están filtrados estos correos?**<br>
Uno por línea o en un CSV. Te deja escrito el aviso para cada persona.

```bash
python main.py --emails-file cuentas.csv
```

**¿Ha pasado algo desde ayer?**<br>
Una ronda corta para cada mañana, con todos los dominios de una lista.

```bash
python main.py --diario --tor -f targets.txt
```

**¿Hay contraseñas olvidadas en nuestro código?**<br>
Lee tus repositorios de GitHub y dice dónde están, nunca cuáles son. Necesita un token de solo lectura.

```bash
python scripts/leer_codigo_org.py
```

¿No sabes por dónde empezar? `python main.py`, sin nada más, y te va preguntando.

## De dónde saca las cosas

<img src="assets/pasos.svg" alt="Pregunta a fuentes públicas, comprueba si es verdad, compara con la última vez y te avisa: qué hacer, quién y cuándo" width="100%">

Certificados, DNS, archivos de la web, buscadores de máquinas, listas de vulnerabilidades, brechas y la red Tor. La lista completa está en la [guía](docs/GUIA.md#qué-hace-cada-fase).

## Las reglas de la casa

1. **No se inventa nada.** Si una fuente no contesta, dice "sin comprobar". Nunca "todo bien".
2. **No repite lo mismo cada semana.** Recuerda lo que ya sabes y te señala lo nuevo.
3. **No da nada por arreglado de oídas.** Vuelve a mirar antes de cerrarlo.
4. **No fuerza ninguna puerta.** Ve que está abierta y te avisa. No ataca ni prueba contraseñas.
5. **No enseña contraseñas.** Si encuentra una, la tapa. Si tú lo pides, deja ver una pista de las tuyas.
6. **No se lo cuenta a nadie.** Los resultados se quedan en tu ordenador. Eso sí, para preguntar por tu dominio tiene que decírselo a los servicios que consulta.

Y un aviso: ve lo que se ve desde la calle. No sustituye a una auditoría.

## Si algo se tuerce

- **`ModuleNotFoundError`**: falta `source venv/bin/activate`.
- **Se ha cortado a la mitad**: `python main.py --reanudar outputs/<carpeta>`, en las 24 horas siguientes.
- **No sé qué me falta**: `python -m scripts.modules.salud` te lo dice.
- **Otra cosa**: [problemas frecuentes](docs/GUIA.md#problemas-frecuentes).

## Para saber más

- [Guía completa](docs/GUIA.md): todas las opciones, los informes y cómo adaptarlo a tu organización.
- [Operación](docs/OPERACION.md): avisos por Teams o correo, copias de seguridad y uso diario.
- [Diseño](docs/ARQUITECTURA_CTI.md): hacia dónde puede crecer.

Hecho en Python por [lesmes333](https://github.com/lesmes333), con más de mil pruebas automáticas. Licencia [MIT](LICENSE).
