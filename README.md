# NetWatch para Arduino UNO Q

Monitor de red con panel web, perfiles separados, historial por dispositivo, alertas de Telegram y estados en la matriz LED. Este repositorio incluye el código completo y los pasos para montar una instalación nueva en una Arduino UNO Q.

El monitor se ejecuta **directamente en el Linux de la placa**. App Lab ejecuta `python/main.py` como puente hacia el microcontrolador. El entorno virtual de esta guía pertenece al monitor Linux; App Lab administra por separado su contenedor.

**Estado del proyecto:** el monitor procede del paquete corregido `NetWatch_Perfiles_Historial_20261129`. El sketch y la preparación inicial se incorporaron para esta edición del repositorio. Hay comprobaciones de software, pero el conjunto nuevo debe compilarse y comprobarse en la placa; no se presenta como una instalación ya probada en hardware.

## Contenido

- [Qué hace el proyecto](#qué-hace-el-proyecto)
- [Materiales](#materiales)
- [Archivos y código completo](#archivos-y-código-completo)
- [Instalación desde cero](#instalación-desde-cero)
- [Uso del panel](#uso-del-panel)
- [Apagar y volver a arrancar](#apagar-y-volver-a-arrancar)
- [Modificar o actualizar](#modificar-o-actualizar)
- [Problemas frecuentes](#problemas-frecuentes)
- [Subir este proyecto a GitHub](#subir-este-proyecto-a-github)
- [Verificación y fuentes](#verificación-y-fuentes)

## Qué hace el proyecto

- Descubre dispositivos IPv4 que responden a ARP en el segmento examinado.
- Mide latencia, calcula una puntuación de salud y detecta comportamientos anómalos.
- Utiliza Isolation Forest cuando están instaladas sus dependencias; ofrece una alternativa estadística sin ellas.
- Separa inventarios e historial mediante perfiles de red.
- Audita puertos TCP, permite configurar puertos esperados y vigilar disponibilidad.
- Estima descarga desde la placa y envía alertas o resúmenes a Telegram.
- Permite olvidar asociaciones de reconocimiento sin borrar el historial.
- Envía cinco estados al sketch de la matriz LED.

El mapa representa un inventario; no descubre el cableado físico. El descubrimiento no garantiza encontrar equipos aislados, apagados o que no respondan. La descarga estimada no mide subida. Esta versión no bloquea el acceso a internet de otros dispositivos. Utiliza el monitor en redes que administras o donde tienes autorización.

```mermaid
flowchart TD
    R[Red física Wi-Fi o Ethernet] --> H[Monitor en Linux del UNO Q]
    H --> D[Inventarios e historial por perfil]
    H --> W[Panel web en el puerto 8000]
    H --> T[Telegram opcional]
    H -->|Estado mínimo autenticado por HTTP| P[main.py en App Lab]
    P -->|Bridge.call set_status| M[Sketch del microcontrolador]
    M --> L[Matriz LED]
```

## Materiales

- Arduino UNO Q con su sistema y Arduino App Lab configurados.
- Cable USB-C adecuado y alimentación para la placa.
- Computadora con App Lab y cliente SSH/SCP; en esta guía se usa PowerShell de Windows.
- Red local accesible desde la placa y la computadora.
- Acceso `sudo` al Linux de la placa.
- Cuenta de Telegram y bot, si quieres recibir mensajes.

Se recomienda Python 3.11 o posterior para la instalación propuesta. Los comandos del monitor requieren Linux; ejecutarlos en Windows no proporciona acceso al segmento de red de la placa.

## Archivos y código completo

```text
netwatch/
├── README.md
├── app.yaml
├── requirements-host.txt
├── SHA256SUMS
├── python/
│   ├── main.py
│   ├── netwatch_host.py
│   ├── netwatch_network.py
│   ├── netwatch_features.py
│   ├── netwatch_migrate.py
│   ├── actualizar_netwatch.py
│   ├── instalar.sh
│   ├── VERSION_NETWATCH.json
│   ├── config.example.json
│   └── requirements.txt
├── sketch/
│   ├── sketch.ino
│   └── sketch.yaml
├── scripts/
│   ├── preparar_netwatch.py
│   ├── iniciar_host.sh
│   └── verificar_paquete.py
├── docs/
│   ├── CREAR_ARCHIVOS.md
│   ├── CODIGO_COMPLETO.md
│   └── VALIDACION.md
└── tests/
```

Cada enlace abre el archivo completo, listo para consultar o copiar:

| Archivo | Función y código |
|---|---|
| [netwatch_host.py](python/netwatch_host.py) | Descubrimiento, mediciones, panel HTML/CSS/JS, API, acceso y Telegram. |
| [netwatch_network.py](python/netwatch_network.py) | Identificación física y administración de perfiles de red. |
| [netwatch_features.py](python/netwatch_features.py) | SQLite, incidentes, puertos esperados, vigilancia y resúmenes. |
| [main.py](python/main.py) | Puente autenticado de App Lab hacia `set_status`. |
| [sketch.ino](sketch/sketch.ino) | Dibuja cinco estados y vuelve a espera si el puente deja de informar. |
| [app.yaml](app.yaml) y [sketch.yaml](sketch/sketch.yaml) | Estructura de la app y plataforma del microcontrolador. |
| [preparar_netwatch.py](scripts/preparar_netwatch.py) | Crea la configuración inicial, el acceso y la credencial del puente. |
| [iniciar_host.sh](scripts/iniciar_host.sh) | Arranca el monitor con el Python del entorno virtual. |
| [verificar_paquete.py](scripts/verificar_paquete.py) | Comprueba los archivos de la distribución. |
| [actualizar_netwatch.py](python/actualizar_netwatch.py) | Valida y aplica actualizaciones sobre una instalación existente. |
| [instalar.sh](python/instalar.sh) | Ejecuta el actualizador con la opción de aplicar cambios. |
| [netwatch_migrate.py](python/netwatch_migrate.py) | Recuperación revisada de inventarios antiguos. |
| [config.example.json](python/config.example.json) | Ejemplo sin credenciales de Telegram. |

Para crearlos manualmente consulta [Crear los archivos](docs/CREAR_ARCHIVOS.md). También se incluye [Código completo de cada archivo](docs/CODIGO_COMPLETO.md) en un único documento Markdown. Los archivos individuales son la fuente que se ejecuta.

## Instalación desde cero

Esta ruta crea una app nueva llamada `netwatch`. Si ya tienes tu proyecto en `interfazdis`, conserva esa instalación: utiliza la sección de actualización y no copies una carpeta nueva encima de tus datos.

### Paso 1 Configurar la placa

1. Instala y abre Arduino App Lab desde [Arduino](https://docs.arduino.cc/software/app-lab/).
2. Conecta el UNO Q y completa la configuración de la placa y su Wi-Fi.
3. Anota la **IP actual**, el usuario y la contraseña del Linux de la placa. Los ejemplos utilizan el usuario `arduino`.
4. Abre la terminal de la placa con el botón `>_`, o conecta desde PowerShell:

```powershell
ssh arduino@IP_ACTUAL_DEL_ARDUINO
```

Sustituye `IP_ACTUAL_DEL_ARDUINO` por el valor que muestra App Lab. El nombre `dolores` y las IP de las capturas anteriores no son requisitos del proyecto.

### Paso 2 Descargar y colocar los archivos

Extrae este ZIP en la computadora. La carpeta que contiene `app.yaml` debe llamarse `netwatch`; si descargaste desde GitHub, puedes renombrar la carpeta `netwatch-uno-q-main` a `netwatch`.

En la terminal Linux de la placa comprueba que el destino es nuevo:

```bash
mkdir -p /home/arduino/ArduinoApps
if [ -e /home/arduino/ArduinoApps/netwatch ]; then
  echo "El destino ya existe: revisa la instalación antes de copiar."
else
  echo "Destino disponible para una app nueva."
fi
```

Continúa solo si el destino está disponible. En **PowerShell de Windows**, entra en la carpeta que contiene `netwatch` y copia:

```powershell
$placa = "IP_ACTUAL_DEL_ARDUINO"
scp -r .\netwatch "arduino@${placa}:/home/arduino/ArduinoApps/"
```

Al terminar, deben existir `/home/arduino/ArduinoApps/netwatch/app.yaml`, la carpeta `python` y la carpeta `sketch`. No uses una ruta `C:\...` como origen local desde la terminal `arduino@...`.

### Paso 3 Comprobar el código recibido

En **Linux de la placa**:

```bash
cd /home/arduino/ArduinoApps/netwatch
python3 scripts/verificar_paquete.py
```

Este comando verifica las sumas del paquete. Si falla, revisa que hayas copiado el conjunto completo sin mezclar versiones.

### Paso 4 Crear el entorno virtual

En **Linux de la placa** instala las herramientas necesarias:

```bash
sudo apt-get update
sudo apt-get install python3-venv python3-pip iproute2 iw
python3 --version
```

Crea y activa un entorno fuera de la carpeta de la app:

```bash
python3 -m venv "$HOME/.venvs/netwatch"
source "$HOME/.venvs/netwatch/bin/activate"
python -m pip install --upgrade pip
python -m pip install -r /home/arduino/ArduinoApps/netwatch/requirements-host.txt
```

Comprueba el intérprete y las dependencias:

```bash
python -c "import sys, numpy, sklearn; print(sys.executable); print('Entorno con Isolation Forest disponible')"
```

La ruta debe pertenecer a `.venvs/netwatch`. `numpy` y `scikit-learn` son opcionales para el modo estadístico; si no hay una distribución compatible con tu arquitectura/Python y la instalación falla, puedes continuar sin ellas y revisar después esa instalación. No se necesita `scapy`.

No copies el entorno virtual desde Windows ni lo subas a GitHub: se crea de nuevo en la placa. Consulta la [documentación de venv](https://docs.python.org/3/library/venv.html) para su funcionamiento.

### Paso 5 Preparar los archivos locales

Con ambos programas detenidos, ejecuta en **Linux**, como usuario `arduino`:

```bash
cd /home/arduino/ArduinoApps/netwatch
"$HOME/.venvs/netwatch/bin/python" scripts/preparar_netwatch.py --username admin
```

La primera vez solicita dos veces una contraseña nueva de al menos 12 caracteres. No se muestra mientras escribes. Anótala para entrar al panel.

El programa prepara estos archivos en `python/`:

| Archivo generado | Contenido |
|---|---|
| `auth.json` | Usuario y hash de la contraseña elegida. |
| `bridge_auth.json` | Token aleatorio compartido por el host y el puente. |
| `config.json` | Sitio, Telegram desactivado y frecuencia de auditoría. |
| `network_identity.json` | Perfiles iniciales sin conexiones asociadas. |

Si ya existen, conserva sus valores y valida los formatos que necesita. Los perfiles heredados `ZTE` y `DOCENTES` son entradas iniciales de compatibilidad: no significan que se haya detectado o registrado tu red.

El monitor generará después `devices_by_network.json`, `port_alerts.sqlite3` y otros archivos de funcionamiento. El catálogo `oui.json` se descarga cuando es posible; su ausencia no impide arrancar el panel.

### Paso 6 Arrancar el monitor con el entorno virtual

Detén cualquier monitor anterior, incluido el que ejecutabas desde `interfazdis`, antes de iniciar esta app nueva. Ambos usarían el puerto 8000. Detén también el puente anterior en App Lab antes de ejecutar el nuevo.

En **Linux de la placa**:

```bash
cd /home/arduino/ArduinoApps/netwatch
bash scripts/iniciar_host.sh
```

La alternativa equivalente y explícita es:

```bash
sudo "$HOME/.venvs/netwatch/bin/python" /home/arduino/ArduinoApps/netwatch/python/netwatch_host.py
```

El socket ARP necesita permisos. Usa la ruta completa del Python del entorno virtual: activar el entorno y escribir `sudo python3` puede seleccionar el Python del sistema y dejar fuera las dependencias que instalaste.

Debe aparecer `Dashboard en http://0.0.0.0:8000`. Deja abierta la terminal. En el navegador abre `http://IP_ACTUAL_DEL_ARDUINO:8000/`, no `http://0.0.0.0:8000/`.

### Paso 7 Iniciar sesión y registrar la conexión

1. Entra con `admin` y la contraseña que elegiste en el paso 5.
2. Si aparece **Red sin confirmar**, pulsa **Registrar red**.
3. Revisa SSID/BSSID o la identidad Ethernet que presenta el formulario.
4. Crea un perfil, por ejemplo `Casa`, o asocia la conexión a uno existente.
5. Espera la confirmación y las primeras muestras.

La fase de aprendizaje utiliza 120 muestras: tarda aproximadamente 10 minutos como mínimo y puede alargarse por el escaneo y la carga. La salud permanece sin valor durante ese aprendizaje.

El selector consulta perfiles; no cambia el Wi-Fi de la placa. Una red distinta necesita su asociación correcta. Compartir IP, subred o un nombre visible no prueba que sea la misma conexión física.

### Paso 8 Compilar y ejecutar la parte de App Lab

En App Lab, vuelve a la lista de apps de la placa y abre **NetWatch**. Si la lista no se actualizó después de copiar, vuelve a abrirla o reinicia App Lab; comprueba primero que `app.yaml` quedó directamente dentro de `ArduinoApps/netwatch/`.

Comprueba estos archivos:

- `python/main.py`: puente, no el monitor.
- `sketch/sketch.ino`: implementación de `set_status`.
- `sketch/sketch.yaml`: plataforma `arduino:zephyr`.

Pulsa **Run**. App Lab debe compilar el sketch para tu UNO Q e iniciar el puente. Atiende cualquier error de compilación antes de dar por validada esta parte. Las bibliotecas `Arduino_RouterBridge` y `Arduino_LED_Matrix` se usan desde la plataforma del UNO Q; la distribución de la plataforma debe estar disponible en App Lab.

El puente consulta `/api/bridge/status` cada 3 segundos con `X-NetWatch-Bridge-Token`. Cuando la conexión esté confirmada, debe informar `Puente LED conectado al monitor.`

| Código | Estado | Dibujo del sketch incluido |
|---|---|---|
| 0 | Normal | Palomita |
| 1 | Anomalía | Exclamación |
| 2 | Dispositivo nuevo | Interrogación |
| 3 | Crítico | X |
| 4 | Aprendiendo o en espera | Tres puntos |

El sketch vuelve a espera si pasan más de 15 segundos sin mensajes. Estas figuras pertenecen a la implementación incluida; pueden diferir de tu sketch anterior.

### Paso 9 Configurar Telegram si lo necesitas

Edita únicamente tu archivo local:

```bash
nano /home/arduino/ArduinoApps/netwatch/python/config.json
```

Ejemplo de estructura, con valores vacíos para las credenciales:

```json
{
  "site": "Mi red",
  "tg_token": "",
  "tg_chat": "",
  "port_audit_seconds": 300
}
```

Crea el bot con `@BotFather`, abre el chat de tu propio bot y envía `/start`. Obtén el identificador del chat de destino; en una conversación privada puedes consultar `message.chat.id` mediante `getUpdates`. Guarda token y chat en los campos correspondientes, reinicia el monitor y usa **Herramientas → Telegram → Enviar prueba**. [Tutorial oficial de Telegram](https://core.telegram.org/bots/tutorial).

No agregues tu configuración real al repositorio. `site` es el título general configurado para mensajes; los perfiles se renombran por separado.

## Uso del panel

- **Registrar red:** confirma una asociación física antes de supervisarla.
- **Renombrar perfil:** cambia la etiqueta, conserva el identificador y los datos.
- **Historial por red:** muestra el inventario guardado y los eventos del perfil elegido. Los registros sin origen reconocido permanecen en **Sin asignar**.
- **Ver en el panel:** fija una consulta histórica, sin medición en vivo.
- **Olvidar red:** quita las asociaciones de reconocimiento, conserva el historial y pausa el monitor si era la red activa. No cambia las credenciales Wi-Fi del router.
- **Volver a asociar:** confirma la conexión actual para recuperar el perfil olvidado.
- **Inspeccionar dispositivo:** abre información, puertos esperados, vigilancia, incidentes e historial.
- **Probar ahora:** solicita una estimación de descarga desde la placa hacia un servidor externo.

La puntuación de salud combina reglas sobre equipos sin confianza, anomalías recientes, cambios de MAC del gateway y falta de respuesta del router. Sus etiquetas son 90–100 Excelente, 75–89 Buena, 50–74 Regular y 0–49 En riesgo. No es una probabilidad de ataque ni una medición directa de ancho de banda.

## Apagar y volver a arrancar

Para detenerlo, pulsa **Ctrl+C** en la terminal del monitor y **Stop** en App Lab para el puente. Son dos procesos distintos.

Después de reiniciar la placa:

```bash
cd /home/arduino/ArduinoApps/netwatch
bash scripts/iniciar_host.sh
```

Luego pulsa **Run** en App Lab y abre el panel con la IP actual. Esta guía usa arranque manual; no instala un servicio que se inicie automáticamente con Linux.

## Modificar o actualizar

1. Detén monitor y puente.
2. Conserva una copia coherente del código y los datos locales.
3. Modifica el módulo que corresponde; el panel HTML/CSS/JS vive en `python/netwatch_host.py`, dentro de `PAGE`.
4. Guarda los archivos y comprueba su sintaxis con el Python del entorno virtual:

```bash
cd /home/arduino/ArduinoApps/netwatch
"$HOME/.venvs/netwatch/bin/python" -m py_compile python/netwatch_host.py python/netwatch_network.py python/netwatch_features.py python/main.py
```

5. Arranca el monitor, inicia el puente y recarga el navegador con **Ctrl+Shift+R**.

Una modificación cambia las sumas de la distribución: la comprobación de integridad original dejará de coincidir. Eso es distinto de un error de sintaxis. Para distribuir una nueva versión deben revisarse y regenerarse sus manifiestos y el documento de código completo.

### Actualizar el proyecto existente interfazdis

Para aplicar estos cinco módulos a una instalación existente, conserva este repositorio en una carpeta distinta de la instalada. Con ambos procesos detenidos, desde la carpeta `python` del paquete ejecuta:

```bash
cd /home/arduino/paquete-netwatch/python
sudo python3 actualizar_netwatch.py --target /home/arduino/ArduinoApps/interfazdis/python
sudo bash instalar.sh /home/arduino/ArduinoApps/interfazdis/python
```

`/home/arduino/paquete-netwatch` es una ruta de ejemplo: usa la carpeta donde guardaste el paquete. Aplica el segundo comando solo cuando la comprobación termine correctamente. El actualizador respalda y reemplaza cinco programas, conserva los datos y prepara el token del puente si falta. No sustituye el sketch, no crea el entorno virtual y no cambia la contraseña del panel existente. Ejecuta esa instalación con su Python y su ruta reales.

## Problemas frecuentes

| Síntoma | Qué comprobar |
|---|---|
| `No module named venv` | Instala `python3-venv` en Linux y vuelve a crear el entorno. |
| `PermissionError` en ARP | Arranca el monitor con `sudo` y la ruta completa al Python del entorno. |
| Las dependencias están instaladas pero no se usan | Comprueba que ejecutas `.venvs/netwatch/bin/python`, no otro intérprete. |
| `Falta bridge_auth.json` | Ejecuta la preparación inicial y confirma que host y puente usan la misma carpeta `python`. |
| `Red sin confirmar` | Revisa y registra la conexión física; elegir un perfil no la asocia por sí solo. |
| Panel antiguo | Confirma qué carpeta y proceso sirven el puerto 8000, reinicia el host y recarga. |
| `NetWatch ya está ejecutándose` | Detén la otra instancia; no borres el archivo de bloqueo para eludirla. |
| `Address already in use` en el puerto 8000 | Revisa si sigue activo el monitor de otra carpeta, como `interfazdis`. |
| Error del sketch | Revisa el registro de compilación, la placa UNO Q y la plataforma `arduino:zephyr`. |
| Telegram aparece configurado pero no envía | Revisa token, chat, `/start` y el resultado de Enviar prueba. |
| Una red guardada no muestra latencia | La consulta histórica no mide una red a la que la placa no está conectada. |
| `favicon.ico` devuelve 404 | Falta el icono de la pestaña; por sí solo no detiene el panel. |

Para inspeccionar la conexión desde otra terminal SSH:

```bash
sudo "$HOME/.venvs/netwatch/bin/python" /home/arduino/ArduinoApps/netwatch/python/netwatch_network.py --inspect
sudo ss -ltnp 'sport = :8000'
```

## Subir este proyecto a GitHub

En tu cuenta de GitHub crea un repositorio vacío, por ejemplo `netwatch-uno-q`. Elige su visibilidad y evita generar otro README si vas a subir este conjunto. [Pasos oficiales para crear un repositorio](https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-new-repository).

En la computadora, con Git instalado, desde la carpeta que contiene **este** `README.md`:

```bash
git init -b main
git add .
git status --short
git commit -m "Agregar proyecto NetWatch y tutorial desde cero"
git remote add origin https://github.com/TU_USUARIO/netwatch-uno-q.git
git push -u origin main
```

Sustituye `TU_USUARIO` y el nombre del repositorio por los tuyos. Git te pedirá la autenticación que corresponda. El `.gitignore` excluye credenciales, inventarios, bases de datos, respaldos y entornos; utiliza una copia limpia del código para publicar. Para actualizar una versión que ya existe, no vuelvas a ejecutar `git init` ni agregues el mismo remoto.

El repositorio incluye una comprobación de GitHub Actions. Consulta [Validación](docs/VALIDACION.md) para distinguir las pruebas de software de las pendientes en la placa.

## Verificación y fuentes

Pruebas locales, sin explorar una red real:

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
python3 tests/check_profile_history.py
bash -n scripts/iniciar_host.sh python/instalar.sh
g++ -std=c++17 -Wall -Wextra -Werror -I tests/firmware_stubs tests/check_firmware.cpp -o /tmp/netwatch-firmware-check
/tmp/netwatch-firmware-check
```

La última comprobación usa dobles de las bibliotecas para verificar lógica y contrato; no reemplaza la compilación para el UNO Q en App Lab. No crea un entorno ni instala paquetes en tu equipo automáticamente.

Fuentes oficiales consultadas para la estructura y las interfaces:

- [Especificación de apps Arduino](https://github.com/arduino/arduino-app-cli/blob/main/docs/app-specification.md).
- [Ejemplo oficial de RPC hacia el sketch](https://github.com/arduino/app-bricks-examples/blob/main/core-and-foundational/01-led-blink/04-blinking-an-led-with-ui/sketch/sketch.ino).
- [API de Arduino RouterBridge](https://github.com/arduino-libraries/Arduino_RouterBridge/blob/main/src/bridge.h).
- [Matriz LED de ArduinoCore zephyr](https://github.com/arduino/ArduinoCore-zephyr/blob/main/libraries/Arduino_LED_Matrix/src/Arduino_LED_Matrix.h).
- [Python venv](https://docs.python.org/3/library/venv.html).
- [NumPy](https://pypi.org/project/numpy/) y [scikit-learn](https://pypi.org/project/scikit-learn/).

Este paquete no agrega una licencia de redistribución al código del proyecto. Antes de autorizar usos externos, el titular debe elegir una licencia; las dependencias conservan sus propias licencias.
