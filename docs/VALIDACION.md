# Validación del proyecto

## Alcance

El monitor y su puente Python se conservan sin cambios respecto al paquete corregido de perfiles e historial. El sketch, los metadatos de la app y los ayudantes de preparación y arranque se agregan para construir una instalación nueva.

## Comprobaciones de software

- Sintaxis de todos los archivos Python distribuidos.
- Coincidencia del núcleo y del actualizador con el manifiesto del paquete anterior.
- Preparación de una carpeta temporal con contraseña elegida, hash compatible y token del puente válido.
- Conservación de credenciales, configuración, inventarios y base de datos existentes al repetir la preparación.
- Rechazo de contraseñas incompletas y tokens existentes inválidos sin sustituirlos.
- Agrupación por perfiles, historial paginado y aislamiento de eventos entre redes.
- API local con inicio de sesión, acción de olvidar protegida por CSRF y conservación del inventario.
- Consulta histórica sin enlace activo y recuperación de asociaciones.
- Sketch compilado para comprobar la lógica con dobles locales de RouterBridge y Matrix: estados, dimensiones, llamada RPC, valor inválido, expiración y desbordamiento del reloj.
- Sintaxis de ambos scripts de arranque e instalación mediante Bash.
- Integridad del ZIP, sumas de los archivos y ausencia de datos locales reales.

Los datos de las pruebas son ejemplos temporales; no proceden de la red del usuario. El entorno virtual no se adjunta: el README explica cómo recrearlo en la placa.

La comprobación `bash -n` se ejecutó con el intérprete distribuido con Git y está incluida también en GitHub Actions. No se instalaron las dependencias de aprendizaje en una placa durante estas comprobaciones.

## Comprobaciones que debes realizar en el UNO Q

1. Crear el entorno virtual e instalar las dependencias compatibles con el Python y la arquitectura de tu placa.
2. Preparar el acceso y confirmar que el monitor descubre la interfaz real fuera del contenedor.
3. Registrar la conexión y observar las primeras muestras y el inventario.
4. Compilar `sketch/sketch.ino` con la plataforma instalada en App Lab y cargarlo en el microcontrolador.
5. Confirmar la comunicación RPC, los dibujos de la matriz y la vuelta a espera al detener el puente.
6. Probar el historial, una alerta de Telegram y la descarga estimada si habilitas esas funciones.

La compilación con dobles no utiliza el core de Arduino ni sustituye estas comprobaciones en hardware. La disponibilidad de paquetes Python, la versión de App Lab y la conectividad de la red se verifican en el equipo de destino.
