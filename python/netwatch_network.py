#!/usr/bin/env python3
"""Identificación local de enlaces para NetWatch; no modifica la conexión ni el router.

Una red se asocia mediante SSID y BSSID exactos (Wi-Fi), o interfaz, gateway y
MAC del gateway (Ethernet). El rango IP y el nombre de conexión de NetworkManager
no identifican una red. Los comandos utilizados son exclusivamente de consulta.
"""
import argparse
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unicodedata

PROFILES = ("ZTE", "DOCENTES")
PROFILE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
_CONFIG_LOCK = threading.RLock()
IDENTITY_FIELDS = ("iface", "net", "gw", "own_ip", "own_mac", "gw_mac",
                   "kind", "ssid", "bssid", "route_id")
MAC_RE = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\Z")


def _mac(value):
    value = str(value or "").lower()
    if not MAC_RE.fullmatch(value) or value == "00:00:00:00:00:00" or int(value[:2], 16) & 1:
        raise ValueError("La MAC debe ser una dirección unicast válida de seis octetos.")
    return value


def _command(argv):
    try:
        result = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8",
                                errors="replace", timeout=4, check=False,
                                env={**os.environ, "LC_ALL": "C", "LANG": "C"})
        return result.stdout if result.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _json_command(run, argv):
    value = run(argv)
    if value is None:
        raise ValueError("No se pudo consultar " + argv[0] + ".")
    data = json.loads(value)
    if not isinstance(data, list):
        raise ValueError("Respuesta de red no válida.")
    return data


def _terse(line):
    """nmcli --terse --escape yes: los dos puntos y barras pueden escaparse."""
    fields, current, escaped = [], [], False
    for character in line:
        if escaped:
            current.append(character)
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(character)
    if escaped:
        raise ValueError("Respuesta nmcli incompleta.")
    return fields + ["".join(current)]


def _wifi(run, iface):
    iw = run(["iw", "dev", iface, "link"])
    if iw is not None:
        if "Not connected" in iw:
            raise ValueError("El enlace Wi-Fi está desconectado.")
        connected = re.search(r"^Connected to ([0-9a-fA-F:]{17})(?:\s|$)", iw, re.M)
        ssid = re.search(r"^[ \t]*SSID: (.*)$", iw, re.M)
        if connected:
            if ssid is None or not ssid.group(1):
                raise ValueError("No se pudo identificar el SSID del enlace activo.")
            return "wifi", ssid.group(1), _mac(connected.group(1))
        # iw puede existir sin admitir esta interfaz; no asumir Ethernet todavía.
    general = run(["nmcli", "-t", "-e", "yes", "-f", "GENERAL.TYPE", "device", "show", iface])
    wifi = Path("/sys/class/net", iface, "wireless").exists()
    network_type = None
    if general is not None:
        for line in general.splitlines():
            fields = _terse(line)
            if len(fields) == 2 and fields[0] == "GENERAL.TYPE":
                network_type = fields[1]
                wifi = wifi or fields[1] in ("wifi", "802-11-wireless")
    if wifi:
        output = run(["nmcli", "-t", "-e", "yes", "-f", "IN-USE,BSSID,SSID", "device", "wifi", "list",
                      "ifname", iface, "--rescan", "no"])
        if output is None:
            raise ValueError("Wi-Fi sin SSID/BSSID verificables; instala iw o NetworkManager.")
        active = []
        for line in output.splitlines():
            fields = _terse(line)
            if len(fields) == 3 and fields[0] == "*":
                active.append((fields[2], _mac(fields[1])))
        if len(active) != 1 or not active[0][0]:
            raise ValueError("NetworkManager no informa un único punto de acceso activo.")
        return "wifi", active[0][0], active[0][1]
    if network_type and network_type not in ("ethernet", "802-3-ethernet"):
        raise ValueError("La ruta seleccionada usa una interfaz no admitida: " + network_type)
    # Si no hay NetworkManager, sysfs identifica inequívocamente el tipo Ethernet.
    if not network_type:
        try:
            physical = Path("/sys/class/net", iface, "device").exists()
            arp_type = Path("/sys/class/net", iface, "type").read_text().strip()
        except OSError:
            physical, arp_type = False, ""
        if not physical or arp_type != "1":
            raise ValueError("No se pudo verificar si la interfaz es Wi-Fi o Ethernet.")
    return "ethernet", None, None


def _observe(run):
    routes = _json_command(run, ["ip", "-j", "-4", "route", "get", "1.1.1.1"])
    if len(routes) != 1:
        raise ValueError("No hay una única ruta IPv4 seleccionada.")
    route = routes[0]
    iface, gateway = route.get("dev"), route.get("gateway")
    if not isinstance(iface, str) or not iface or iface.startswith("-") or not gateway:
        raise ValueError("La ruta no tiene una interfaz y un gateway IPv4 verificables.")
    gateway = str(ipaddress.IPv4Address(gateway))
    # iproute2 suppresses link_type/address with -4. Read link+addresses
    # together, then select only IPv4 below, so the hardware checks are real.
    addresses = _json_command(run, ["ip", "-j", "address", "show", "dev", iface])
    if len(addresses) != 1 or addresses[0].get("ifname") != iface:
        raise ValueError("La interfaz de salida no coincide con la dirección consultada.")
    interface = addresses[0]
    flags = interface.get("flags", [])
    if interface.get("link_type") != "ether" or "UP" not in flags or (
            interface.get("operstate") != "UP" and "LOWER_UP" not in flags):
        raise ValueError("La interfaz física no está disponible.")
    preferred = route.get("prefsrc") or route.get("src")
    choices = [item for item in interface.get("addr_info", [])
               if item.get("family") == "inet" and item.get("scope") == "global"
               and (not preferred or item.get("local") == preferred)]
    if len(choices) != 1:
        raise ValueError("La dirección de salida IPv4 no es inequívoca.")
    address = choices[0]
    own_ip = str(ipaddress.IPv4Address(address["local"]))
    net = str(ipaddress.ip_network(own_ip + "/" + str(address["prefixlen"]), strict=False))
    kind, ssid, bssid = _wifi(run, iface)
    neighbors = _json_command(run, ["ip", "-j", "neigh", "show", "to", gateway, "dev", iface])
    confirmed = []
    for item in neighbors:
        states = item.get("state", [])
        if isinstance(states, str):
            states = [states]
        if item.get("dst") == gateway and item.get("dev", iface) == iface and set(states) & {"REACHABLE", "PERMANENT"}:
            try:
                confirmed.append(_mac(item.get("lladdr")))
            except ValueError:
                pass
    confirmed = set(confirmed)
    if len(confirmed) > 1:
        raise ValueError("El gateway presenta identidades contradictorias.")
    gw_mac = next(iter(confirmed), None)
    route_id = json.dumps({key: route.get(key) for key in ("dev", "gateway", "prefsrc", "src", "table", "metric")}, sort_keys=True)
    return {"valid": True, "iface": iface, "net": net, "gw": gateway,
            "own_ip": own_ip, "own_mac": _mac(interface.get("address")),
            "gw_mac": gw_mac, "kind": kind, "ssid": ssid, "bssid": bssid,
            "route_id": route_id}


def fingerprint(link):
    if not isinstance(link, dict) or not link.get("valid", True) or not link.get("iface"):
        return ""
    # En Wi-Fi el AP identifica el enlace. La caducidad de una entrada vecina no
    # representa un cambio de red; tampoco sustituye la detección de MAC del router.
    values = {key: link.get(key) for key in IDENTITY_FIELDS
              if not (link.get("kind") == "wifi" and key == "gw_mac")}
    encoded = json.dumps(values, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _arp_reply_mac(frame, own_hardware, own_address, gateway):
    """Solo una respuesta ARP dirigida a esta placa para el gateway consultado."""
    if len(frame) < 42 or frame[:6] != own_hardware or frame[12:14] != b"\x08\x06":
        return None
    packet = frame[14:42]
    if packet[:8] != struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2):
        return None
    sender, address, target, target_address = packet[8:14], packet[14:18], packet[18:24], packet[24:28]
    if address != gateway or target != own_hardware or target_address != own_address or sender != frame[6:12]:
        return None
    try:
        return _mac(":".join(f"{byte:02x}" for byte in sender))
    except ValueError:
        return None


def probe_gateway(link, socket_factory=None, clock=None):
    """Pregunta who-has con la identidad real de la placa; nunca anuncia terceros.

    La caché REACHABLE puede pertenecer al cable anterior. Se acepta únicamente
    una respuesta recibida a estas consultas y se rechazan MAC contradictorias.
    Requiere Linux y el mismo permiso de captura usado por el monitor (sudo).
    """
    make_socket = socket_factory or socket.socket
    clock = clock or time.monotonic
    if not hasattr(socket, "AF_PACKET") and socket_factory is None:
        raise ValueError("La confirmación Ethernet requiere Linux y permisos de captura (sudo).")
    hardware = bytes.fromhex(_mac(link["own_mac"]).replace(":", ""))
    own_address = socket.inet_aton(str(ipaddress.IPv4Address(link["own_ip"])))
    gateway = socket.inet_aton(str(ipaddress.IPv4Address(link["gw"])))
    request = (b"\xff" * 6 + hardware + b"\x08\x06" +
               struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) +
               hardware + own_address + b"\x00" * 6 + gateway)
    responses = set()
    try:
        with make_socket(getattr(socket, "AF_PACKET", 17), socket.SOCK_RAW, socket.htons(0x0806)) as channel:
            channel.bind((link["iface"], 0))
            channel.settimeout(0.1)
            start = clock()
            channel.send(request)
            sent_again = False
            while clock() - start < 0.8:
                if not sent_again and clock() - start >= 0.35:
                    channel.send(request)
                    sent_again = True
                try:
                    frame = channel.recv(2048)
                except socket.timeout:
                    continue
                sender = _arp_reply_mac(frame, hardware, own_address, gateway)
                if sender:
                    responses.add(sender)
                    if len(responses) > 1:
                        raise ValueError("El gateway respondió desde varias MAC; se pausa la identificación Ethernet.")
    except OSError as error:
        raise ValueError("No se pudo confirmar el gateway mediante ARP; ejecuta NetWatch con sudo: " + type(error).__name__) from None
    if not responses:
        raise ValueError("El gateway no respondió a una consulta ARP reciente; se pausa el registro Ethernet.")
    return next(iter(responses))


def collect_link(runner=None, gateway_probe=None):
    """Lee ruta/AP antes y después de confirmar el enlace, sin usar MAC Ethernet antiguas."""
    run = runner or _command
    try:
        before = _observe(run)
        fresh_gateway = None
        if before["kind"] == "ethernet":
            fresh_gateway = _mac((gateway_probe or probe_gateway)(before))
        after = _observe(run)
        if before["kind"] == "ethernet":
            # Las dos lecturas de caché son solo diagnósticas; nunca deciden la red.
            before["gw_mac"] = after["gw_mac"] = fresh_gateway
        if fingerprint(before) != fingerprint(after):
            raise ValueError("El enlace cambió durante la identificación; se espera una observación estable.")
        return after
    except (OSError, ValueError, TypeError, KeyError) as error:
        return {"valid": False, "error": str(error)}


def validate_label(label):
    """Nombres visibles; nunca se utilizan como claves del inventario o SQLite."""
    if not isinstance(label, str):
        raise ValueError("Escribe un nombre de red válido.")
    label = unicodedata.normalize("NFC", label).strip()
    if not label or len(label) > 100 or any(unicodedata.category(c).startswith("C") for c in label):
        raise ValueError("El nombre debe tener entre 1 y 100 caracteres, sin caracteres de control.")
    return label


def _label_key(label):
    return unicodedata.normalize("NFKC", label).casefold()


def validate_config(config):
    if not isinstance(config, dict) or config.get("version") != 1 or set(config) - {"version", "profiles"}:
        raise ValueError("network_identity.json requiere version=1 y profiles.")
    profiles = config.get("profiles")
    if (not isinstance(profiles, dict) or not set(PROFILES).issubset(profiles)
            or any(not isinstance(name, str) or not PROFILE_ID_RE.fullmatch(name) for name in profiles)):
        raise ValueError("Conserva ZTE y DOCENTES y usa identificadores de perfil válidos.")
    normalized = {"version": 1, "profiles": {}}
    labels = set()
    for name, profile in profiles.items():
        if not isinstance(profile, dict) or set(profile) - {"label", "matches", "forgotten"}:
            raise ValueError("Perfil no válido: " + name)
        if type(profile.get("forgotten", False)) is not bool:
            raise ValueError("El estado de la red no es válido.")
        label, matches = profile.get("label", name), profile.get("matches", [])
        label = validate_label(label)
        if not isinstance(matches, list):
            raise ValueError("Etiqueta o lista de asociaciones no válida: " + name)
        if _label_key(label) in labels:
            raise ValueError("Ya existe otra red con ese nombre.")
        labels.add(_label_key(label))
        result = []
        for rule in matches:
            if not isinstance(rule, dict) or set(rule) - {"kind", "ssid", "bssids", "iface", "gateway", "gateway_macs"}:
                raise ValueError("Regla con campos desconocidos: " + name)
            rule = dict(rule)
            kind = rule.get("kind")
            if kind not in ("wifi", "ethernet"):
                raise ValueError("kind debe ser wifi o ethernet.")
            if "iface" in rule and (not isinstance(rule["iface"], str) or not rule["iface"] or rule["iface"].startswith("-")):
                raise ValueError("Interfaz no válida.")
            if "gateway" in rule:
                rule["gateway"] = str(ipaddress.IPv4Address(rule["gateway"]))
            for key in ("bssids", "gateway_macs"):
                if key in rule:
                    if not isinstance(rule[key], list) or not rule[key]:
                        raise ValueError(key + " requiere una lista de MAC confirmadas.")
                    rule[key] = sorted(set(_mac(value) for value in rule[key]))
            if kind == "wifi":
                if not isinstance(rule.get("ssid"), str) or not rule["ssid"] or not rule.get("bssids"):
                    raise ValueError("Cada asociación Wi-Fi requiere SSID y bssids exactos.")
            elif not all(rule.get(key) for key in ("iface", "gateway", "gateway_macs")) or "ssid" in rule or "bssids" in rule:
                raise ValueError("Cada asociación Ethernet requiere iface, gateway y gateway_macs.")
            result.append(rule)
        normalized["profiles"][name] = {"label": label, "matches": result, "forgotten": profile.get("forgotten", False)}
    return normalized


def load_config(path):
    with open(path, encoding="utf-8") as handle:
        return validate_config(json.load(handle))


def _matches(link, rule):
    if link.get("kind") != rule["kind"]:
        return False
    if rule.get("iface") and link.get("iface") != rule["iface"]:
        return False
    if rule.get("gateway") and link.get("gw") != rule["gateway"]:
        return False
    if rule.get("gateway_macs") and str(link.get("gw_mac") or "").lower() not in rule["gateway_macs"]:
        return False
    return rule["kind"] != "wifi" or (
        link.get("ssid") == rule["ssid"] and str(link.get("bssid") or "").lower() in rule["bssids"])


def _overlap(first, second):
    """Dos asociaciones pueden coincidir ahora o tras otro cambio de dirección."""
    if first["kind"] != second["kind"]:
        return False
    for key in ("iface", "gateway", "ssid"):
        if first.get(key) and second.get(key) and first[key] != second[key]:
            return False
    for key in ("bssids", "gateway_macs"):
        if first.get(key) and second.get(key) and not set(first[key]) & set(second[key]):
            return False
    return True


def resolve_profile(link, config):
    if not isinstance(link, dict) or not link.get("valid", True) or not link.get("iface"):
        return None, (link.get("error", "Enlace no verificable.") if isinstance(link, dict) else "Enlace no verificable.")
    try:
        config = validate_config(config)
    except (ValueError, TypeError) as error:
        return None, "Configuración no válida: " + str(error)
    matches = [name for name, profile in config["profiles"].items()
               if not profile.get("forgotten") and any(_matches(link, rule) for rule in profile["matches"])]
    if len(matches) == 1:
        return matches[0], "Enlace identificado: " + config["profiles"][matches[0]]["label"]
    if matches:
        return None, "Conflicto: el enlace coincide con varios perfiles. Se pausa el registro."
    return None, "Enlace desconocido. Registra el SSID/BSSID o la identidad Ethernet antes de monitorear."


def empty_config():
    return {"version": 1, "profiles": {"ZTE": {"label": "ZTE (casa)", "matches": []},
                                       "DOCENTES": {"label": "DOCENTES (escuela)", "matches": []}}}


@contextmanager
def _config_transaction(path):
    """Serializa las escrituras del panel y la CLI sin perder asociaciones."""
    path = Path(path)
    with _CONFIG_LOCK:
        try:
            import fcntl
        except ImportError:
            fcntl = None
        if fcntl is not None and not callable(getattr(fcntl, "flock", None)):
            fcntl = None  # Windows/offline test loaders may provide a placeholder module.
        with open(path.with_name(path.name + ".lock"), "a+b") as handle:
            if fcntl:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                if fcntl:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _rule_from_link(link):
    if not isinstance(link, dict) or not link.get("valid"):
        raise ValueError("Selecciona un perfil y verifica que el enlace permanezca conectado.")
    if not isinstance(link.get("iface"), str) or not link["iface"] or link["iface"].startswith("-"):
        raise ValueError("El enlace no tiene una interfaz verificable.")
    if link.get("kind") == "wifi" and isinstance(link.get("ssid"), str) and link["ssid"]:
        return {"kind": "wifi", "ssid": link["ssid"], "bssids": [_mac(link.get("bssid"))]}
    elif link.get("kind") == "ethernet" and link.get("gw_mac") and link.get("iface"):
        return {"kind": "ethernet", "iface": link["iface"], "gateway": str(ipaddress.IPv4Address(link.get("gw"))),
                "gateway_macs": [_mac(link["gw_mac"])]}
    else:
        raise ValueError("El enlace no contiene la identidad requerida.")


def _check_conflicts(config, name, rule):
    for other, profile in config["profiles"].items():
        if other != name and not profile.get("forgotten") and any(_overlap(rule, existing) for existing in profile["matches"]):
            raise ValueError("La asociación entra en conflicto con " + profile["label"] + ".")


def _save_config(path, config):
    """El llamador mantiene el bloqueo durante lectura, validación y reemplazo."""
    config = validate_config(config)
    backup = None
    if path.exists():
        # O_EXCL evita reutilizar una copia previa incluso al ejecutar dos veces en un segundo.
        backup = path.with_name(path.name + ".backup-" + str(time.time_ns()))
        with open(backup, "xb") as target:
            target.write(path.read_bytes())
            target.flush()
            os.fsync(target.fileno())
    descriptor, temporary = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as target:
            json.dump(config, target, ensure_ascii=False, indent=2)
            target.write("\n")
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return config, str(backup) if backup else None


def enroll(path, name, link):
    """Asocia la conexión a un perfil existente; conserva sus datos e identificador."""
    rule = _rule_from_link(link)
    path = Path(path)
    with _config_transaction(path):
        config = load_config(path) if path.exists() else empty_config()
        if name not in config["profiles"]:
            raise ValueError("Selecciona un perfil registrado.")
        _check_conflicts(config, name, rule)
        if any(_matches(link, existing) for existing in config["profiles"][name]["matches"]):
            return config, None
        config["profiles"][name]["forgotten"] = False
        config["profiles"][name]["matches"].append(rule)
        return _save_config(path, config)


def register(path, label, link):
    """Crea una red persistente con ID estable, sin modificar perfiles anteriores."""
    label, rule = validate_label(label), _rule_from_link(link)
    path = Path(path)
    with _config_transaction(path):
        config = load_config(path) if path.exists() else empty_config()
        _check_conflicts(config, None, rule)
        if any(_label_key(p["label"]) == _label_key(label) for p in config["profiles"].values()):
            raise ValueError("Ya existe otra red con ese nombre.")
        name = "p_" + secrets.token_hex(12)
        while name in config["profiles"]:
            name = "p_" + secrets.token_hex(12)
        config["profiles"][name] = {"label": label, "matches": [rule]}
        saved, backup = _save_config(path, config)
        return saved, name, backup


def rename(path, name, label):
    """Cambia únicamente el nombre visible; nunca cambia scopes ni borra datos."""
    label, path = validate_label(label), Path(path)
    with _config_transaction(path):
        config = load_config(path) if path.exists() else empty_config()
        if name not in config["profiles"]:
            raise ValueError("Selecciona un perfil registrado.")
        if config["profiles"][name]["label"] == label:
            return config, None
        config["profiles"][name]["label"] = label
        return _save_config(path, config)


def forget(path, name, expected_label):
    """Quita el reconocimiento automatico; conserva ID e inventarios."""
    path = Path(path)
    with _config_transaction(path):
        config = load_config(path)
        profile = config['profiles'].get(name)
        if profile is None or profile['label'] != expected_label:
            raise ValueError('El perfil cambio. Actualiza el panel antes de continuar.')
        if profile.get('forgotten') and not profile['matches']:
            return config, None
        profile['matches'] = []
        profile['forgotten'] = True
        return _save_config(path, config)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--inspect", action="store_true", help="Mostrar el enlace actual, sin modificarlo.")
    mode.add_argument("--check-config", metavar="ARCHIVO", help="Validar asociaciones guardadas.")
    mode.add_argument("--enroll", metavar="ID", help="Asociar el enlace físico actual a un perfil existente.")
    mode.add_argument("--register", metavar="NOMBRE", help="Registrar la conexión actual con este nombre.")
    mode.add_argument("--rename", metavar="ID", help="Cambiar el nombre visible del perfil indicado.")
    parser.add_argument("--label", help="Nuevo nombre visible, para --rename.")
    parser.add_argument("--config", default=str(Path(__file__).with_name("network_identity.json")))
    args = parser.parse_args()
    try:
        if args.check_config:
            config = load_config(args.check_config)
            print(json.dumps(config, ensure_ascii=False, indent=2))
            return 0
        if args.rename:
            config, backup = rename(args.config, args.rename, args.label)
            print("Perfil renombrado: " + config["profiles"][args.rename]["label"])
            if backup:
                print("Copia anterior: " + backup)
            return 0
        link = collect_link()
        if args.register:
            config, name, backup = register(args.config, args.register, link)
            print("Red registrada: " + name + " (" + config["profiles"][name]["label"] + ")")
            if backup:
                print("Copia anterior: " + backup)
        elif args.enroll:
            if not link.get("valid"):
                raise ValueError(link.get("error", "No hay enlace verificable."))
            config, backup = enroll(args.config, args.enroll, link)
            print("Enlace asociado a " + args.enroll + ". No se modificó la conexión.")
            if backup:
                print("Copia anterior: " + backup)
        else:
            config = load_config(args.config) if Path(args.config).exists() else empty_config()
            profile, reason = resolve_profile(link, config)
            print(json.dumps({"link": link, "profile": profile, "reason": reason}, ensure_ascii=False, indent=2))
        return 0 if link.get("valid") else 1
    except (OSError, ValueError) as error:
        print(str(error))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
