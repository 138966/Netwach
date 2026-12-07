# Crear los archivos de NetWatch

El ZIP ya incluye los archivos completos. Esta sección explica cómo construir la misma estructura manualmente para estudiar el proyecto.

## Crear la estructura en Linux

Desde una carpeta nueva, separada de tu instalación actual:

```bash
mkdir -p netwatch/python netwatch/sketch netwatch/scripts
cd netwatch
```

Abre cada archivo con `nano RUTA`, pega su código completo y guarda con **Ctrl+O**, **Enter** y **Ctrl+X**. Respeta nombres, mayúsculas e indentación. No pegues los delimitadores Markdown de los bloques de código dentro de los archivos.

| Orden | Ruta que debes crear | Código |
|---|---|---|
| 1 | `app.yaml` | [Ver archivo](../app.yaml) |
| 2 | `sketch/sketch.yaml` | [Ver archivo](../sketch/sketch.yaml) |
| 3 | `sketch/sketch.ino` | [Ver archivo](../sketch/sketch.ino) |
| 4 | `python/netwatch_network.py` | [Ver archivo](../python/netwatch_network.py) |
| 5 | `python/netwatch_features.py` | [Ver archivo](../python/netwatch_features.py) |
| 6 | `python/netwatch_host.py` | [Ver archivo](../python/netwatch_host.py) |
| 7 | `python/main.py` | [Ver archivo](../python/main.py) |
| 8 | `python/netwatch_migrate.py` | [Ver archivo](../python/netwatch_migrate.py) |
| 9 | `python/actualizar_netwatch.py` | [Ver archivo](../python/actualizar_netwatch.py) |
| 10 | `python/instalar.sh` | [Ver archivo](../python/instalar.sh) |
| 11 | `python/VERSION_NETWATCH.json` | [Ver archivo](../python/VERSION_NETWATCH.json) |
| 12 | `python/config.example.json` | [Ver archivo](../python/config.example.json) |
| 13 | `python/requirements.txt` | [Ver archivo](../python/requirements.txt) |
| 14 | `requirements-host.txt` | [Ver archivo](../requirements-host.txt) |
| 15 | `scripts/preparar_netwatch.py` | [Ver archivo](../scripts/preparar_netwatch.py) |
| 16 | `scripts/iniciar_host.sh` | [Ver archivo](../scripts/iniciar_host.sh) |
| 17 | `scripts/verificar_paquete.py` | [Ver archivo](../scripts/verificar_paquete.py) |

El [documento de código completo](CODIGO_COMPLETO.md) reúne todos estos archivos en orden, sin recortar los programas. La numeración organiza su creación; no es el orden de ejecución. El monitor carga los módulos de red y de seguimiento cuando inicia.

## Configuración que no debes copiar de otra persona

No crees a mano `auth.json` ni inventes el contenido de `bridge_auth.json`. El paso de preparación del README genera tus propios valores y guarda el hash de tu contraseña.

No crees archivos vacíos para las bases de datos o los inventarios. El monitor y sus módulos crean los formatos que necesitan. `config.example.json` es una plantilla sin tokens; tu `config.json` se genera localmente.

## Comprobar antes de ejecutar

Después de copiar todos los programas:

```bash
python3 -m py_compile python/netwatch_network.py python/netwatch_features.py python/netwatch_host.py python/main.py scripts/preparar_netwatch.py
```

La compilación de sintaxis no escanea la red ni inicia el panel. Si no informa errores, sigue el README para crear el entorno, preparar el acceso y arrancar el monitor. Para verificar `SHA256SUMS`, copia también ese archivo desde la distribución original; si has modificado el código, sus sumas ya no coincidirán.
