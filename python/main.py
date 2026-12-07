#!/usr/bin/env python3
"""NetWatch: puente autenticado entre el monitor Linux y la matriz LED.

App Lab ejecuta este programa en su contenedor. netwatch_host.py debe seguir
ejecutándose directamente en el Linux de la placa para ver la conexión real.
El puente consulta solo un estado mínimo; no recibe inventarios ni históricos.
"""
import ipaddress
import json
import os
from pathlib import Path
import socket
import struct
import time
import urllib.error
import urllib.parse
import urllib.request

PORT = 8000
POLL = 3
LEARNING = 4
TOKEN_HEADER = "X-NetWatch-Bridge-Token"
BASE = Path(__file__).resolve().parent


class BridgeConfigurationError(ValueError):
    pass


class BridgeAuthenticationError(ValueError):
    pass


class BridgeProtocolError(ValueError):
    pass


def _token(value):
    # Generated URL-safe tokens are ASCII and sufficiently long. Never include
    # their value in an exception, a log message, or a URL.
    if (not isinstance(value, str) or not 32 <= len(value) <= 128
            or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for c in value)):
        raise BridgeConfigurationError("El token del puente no es válido. Vuelve a ejecutar el instalador.")
    return value


def load_bridge_token(environ=None, base=None):
    environ = os.environ if environ is None else environ
    if "NETWATCH_BRIDGE_TOKEN" in environ:
        return _token(environ["NETWATCH_BRIDGE_TOKEN"])
    path = Path(environ.get("NETWATCH_BRIDGE_AUTH_FILE", str(Path(base or BASE) / "bridge_auth.json")))
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise BridgeConfigurationError("Falta bridge_auth.json. Ejecuta el instalador y reinicia la app de App Lab.") from None
    except PermissionError:
        raise BridgeConfigurationError("El puente no puede leer bridge_auth.json. Revisa sus permisos y reinicia la app.") from None
    except (OSError, ValueError, UnicodeError):
        raise BridgeConfigurationError("No se pudo leer bridge_auth.json. Conserva el archivo y revisa la instalación.") from None
    if (not isinstance(data, dict) or set(data)!={"version","token"}
            or type(data.get("version")) is not int or data["version"]!=1):
        raise BridgeConfigurationError("bridge_auth.json no tiene un formato válido. Revisa la instalación.")
    return _token(data.get("token"))


def host_ip(route_path="/proc/net/route"):
    """El gateway predeterminado del contenedor es el Linux anfitrión."""
    with open(route_path, encoding="ascii") as handle:
        next(handle, None)
        for line in handle:
            fields = line.split()
            if len(fields) >= 4 and fields[1] == "00000000" and int(fields[3], 16) & 2:
                gateway = socket.inet_ntoa(struct.pack("<L", int(fields[2], 16)))
                if gateway != "0.0.0.0":
                    return gateway
    raise BridgeConfigurationError("El contenedor no tiene una ruta hacia el monitor del host.")


def monitor_url(environ=None):
    environ = os.environ if environ is None else environ
    base = environ.get("NETWATCH_HOST_URL")
    if base is None:
        base = f"http://{host_ip()}:{PORT}"
    try:
        parsed = urllib.parse.urlsplit(base)
        host = parsed.hostname
        port = parsed.port  # Also rejects malformed/out-of-range ports.
        if (parsed.scheme not in ("http", "https") or not host or parsed.username
                or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment
                or port == 0):
            raise ValueError("URL no válida")
        if host.lower() != "localhost":
            address = ipaddress.ip_address(host)
            if (not (address.is_private or address.is_loopback or address.is_link_local)
                    or address.is_unspecified or address.is_multicast):
                raise ValueError("El monitor debe estar en una dirección local")
    except (TypeError, ValueError):
        raise BridgeConfigurationError("NETWATCH_HOST_URL debe ser una URL http/https local, sin usuario, contraseña ni ruta.") from None
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, "/api/bridge/status", "", ""))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def make_opener():
    # Disable environment proxies and redirects, so a token cannot be forwarded
    # to another service if the monitor address is misconfigured.
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def fetch_status(opener=None, environ=None, base=None):
    token = load_bridge_token(environ=environ, base=base)
    request = urllib.request.Request(monitor_url(environ=environ),
        headers={TOKEN_HEADER: token, "Accept": "application/json", "User-Agent": "NetWatch-LED/20261104"})
    opener = make_opener() if opener is None else opener
    try:
        with opener.open(request, timeout=3) as response:
            body = response.read(4097)
    except urllib.error.HTTPError as error:
        error.close()
        if error.code in (401, 403):
            raise BridgeAuthenticationError("El monitor rechazó el token del puente. Revisa bridge_auth.json y reinicia ambos programas.") from None
        raise BridgeProtocolError("El monitor respondió con un error HTTP. Comprueba que se instaló la misma versión del host y del puente.") from None
    if len(body) > 4096:
        raise BridgeProtocolError("El monitor devolvió una respuesta de estado demasiado grande.")
    try:
        result = json.loads(body)
        if (not isinstance(result, dict) or type(result.get("status")) is not int
                or result["status"] not in range(5) or type(result.get("ready")) is not bool):
            raise ValueError("Estado no válido")
    except (ValueError, TypeError, UnicodeError):
        raise BridgeProtocolError("El monitor devolvió un estado LED no válido.") from None
    return (result["status"] if result["ready"] else LEARNING), result["ready"]


class BridgeClient:
    def __init__(self, bridge, opener=None, environ=None, base=None,
                 clock=time.monotonic, sleep=time.sleep, logger=None):
        self.bridge = bridge
        self.opener = make_opener() if opener is None else opener
        self.environ = environ
        self.base = base
        self.clock, self.sleep = clock, sleep
        self.logger = logger or (lambda message: print(message, flush=True))
        self.last_message, self.last_log = None, None

    def _log(self, message):
        now = self.clock()
        if message != self.last_message or self.last_log is None or now - self.last_log >= 60:
            self.logger(message)
            self.last_message, self.last_log = message, now

    def poll_once(self):
        status, ready = LEARNING, False
        try:
            status, ready = fetch_status(self.opener, self.environ, self.base)
            message = "Puente LED conectado al monitor." if ready else "Monitor conectado; red sin confirmar, matriz en espera."
        except (BridgeConfigurationError, BridgeAuthenticationError, BridgeProtocolError) as error:
            message = str(error)
        except (OSError, urllib.error.URLError):
            message = "Monitor no disponible. Comprueba que netwatch_host.py esté ejecutándose en el Linux de la placa."
        except Exception:
            message = "No se pudo consultar el monitor. Revisa la configuración del puente."
        try:
            self.bridge.call("set_status", status)
        except Exception:
            message += " La matriz LED no respondió al puente RPC."
        self._log(message)
        return status, ready

    def loop(self):
        self.poll_once()
        self.sleep(POLL)


def main():
    # Keep Arduino-specific imports out of module import and offline tests.
    from arduino.app_utils import App, Bridge
    client = BridgeClient(Bridge)
    App.run(user_loop=client.loop)


if __name__ == "__main__":
    main()
