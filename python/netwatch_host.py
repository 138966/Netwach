#!/usr/bin/env python3
"""NetWatch - monitor de red (corre en el Linux de la placa, fuera de Docker).
Dashboard: http://IP-DE-LA-PLACA:8000   |   Telegram opcional: config.json"""
import csv, errno, fcntl, hashlib, hmac, io, ipaddress, json, os, secrets, socket, sqlite3, struct, sys, threading, time, traceback, copy, select
import urllib.parse, urllib.request, urllib.error
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import CookieError, SimpleCookie
try:
    import numpy as np
    from sklearn.ensemble import IsolationForest
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False

BASE = os.path.dirname(os.path.abspath(__file__))
P = lambda n: os.path.join(BASE, n)
if BASE not in sys.path:
    sys.path.insert(0, BASE)
from netwatch_features import FeatureStore
from netwatch_network import (collect_link, resolve_profile, fingerprint, load_config,
                              empty_config, register, enroll, rename, forget)
FEATURE_STORE = None
INTERVAL, SCAN_EVERY, TRAIN_SAMPLES, PORT = 5, 12, 120, 8000
OK, ANOMALY, NEW_DEVICE, CRITICAL, LEARNING = range(5)
START = time.time()
lock = threading.RLock()
alerts, history = deque(maxlen=100), deque(maxlen=120)
db = {}      # dispositivos de la red activa
NETWORKS = ("ZTE", "DOCENTES")
PROFILE_CONFIG = empty_config()
ORPHAN_INVENTORIES = {}
profile_mutation_lock = threading.Lock()
ACTIVE_NETWORK = None
NETWORK_DB = {name: {} for name in NETWORKS}
NETWORK_FILE = P("devices_by_network.json")
IDENTITY_FILE = P("network_identity.json")
BRIDGE_AUTH_FILE = P("bridge_auth.json")
LINK = {"ready": False, "reason": "Identificación pendiente", "candidate": None, "observed": {}}
SESSION_EPOCH = 0
LINK_FINGERPRINT = ""
PENDING_FINGERPRINT = ""
PENDING_COUNT = 0
LAST_LINK = None
legacy_devices = 0
NETWORK_ALERTS = {name: deque(maxlen=100) for name in NETWORKS}
NETWORK_HISTORY = {name: deque(maxlen=120) for name in NETWORKS}
RUN_ID = secrets.token_hex(12)

features, model, stats = [], None, {}
ctx = {"iface": None, "net": None, "gw": None, "gw_mac": None, "n": 0, "online": set(),
       "last": None, "hold": None, "demo": ("", 0), "own_mac": None,
       "scan_count": 0, "speed_running": False}
# El puerto sugiere un servicio habitual; no identifica la aplicación ni prueba una vulnerabilidad.
RISK_PORT_INFO = {
    21: ("FTP", "Puede transmitir credenciales sin cifrar.", "Preferir SFTP; desactivar FTP si no se usa."),
    23: ("Telnet", "Administración habitualmente sin cifrado.", "Desactivar Telnet y usar SSH; restringir acceso."),
    110: ("POP3", "El correo podría circular sin cifrado.", "Exigir TLS y autenticación segura."),
    139: ("NetBIOS", "Expone recursos compartidos heredados.", "Desactivar si no se usa; limitar a equipos autorizados."),
    143: ("IMAP", "El correo podría circular sin cifrado.", "Exigir TLS y autenticación segura."),
    445: ("SMB", "Expone archivos y recursos compartidos.", "Actualizar el equipo, desactivar SMBv1 y limitar acceso."),
    1883: ("MQTT", "Puede exponer mensajes o control IoT sin TLS.", "Exigir autenticación y TLS; limitar clientes."),
    3306: ("MySQL/MariaDB", "Expone una base de datos a la red.", "Limitar clientes autorizados, exigir TLS y actualizar."),
    3389: ("RDP", "Expone administración remota.", "Usar VPN y NLA/MFA cuando aplique; limitar acceso."),
    5432: ("PostgreSQL", "Expone una base de datos a la red.", "Limitar clientes autorizados, exigir TLS y actualizar."),
    5900: ("VNC", "Puede exponer control remoto sin protección suficiente.", "Usar VPN o túnel SSH y autenticación fuerte."),
    6379: ("Redis", "Puede exponer datos y comandos del servidor.", "Restringir con firewall, ACL y modo protegido."),
}
RISKY_PORTS = {p: details[0] for p, details in RISK_PORT_INFO.items()}
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 554, 631, 1883, 3306, 3389, 5000, 5432, 5900, 6379, 8000, 8080, 8443, 8883, 9000, 9100]
SPEED_URLS = (
    "https://fsn1-speed.hetzner.com/100MB.bin",
    "https://nbg1-speed.hetzner.com/100MB.bin",
)
SPEED_SECONDS = 4
state = {"status": LEARNING, "learning": True, "samples": 0, "net": "", "own_ip": "", "gw": "", "speed": None}
CFG = {"tg_token": "", "tg_chat": "", "site": "Mi red", "port_audit_seconds": 300}
try:
    CFG.update(json.load(open(P("config.json"))))
except Exception:
    pass

# ------------------------------------------------------------ alertas / Telegram
sent = {}
tg_pending = set()
tg_lock = threading.Lock()
tg_http_lock = threading.Lock()
tg_next_at = 0.0
tg_blocked_until = 0.0

class TelegramError(RuntimeError):
    def __init__(self, message, retry_after=0):
        super().__init__(message)
        self.retry_after = max(0, float(retry_after or 0))

def tg_send(text):
    """HTTPS, texto plano y ritmo compartido por los avisos y el botón de prueba."""
    global tg_next_at, tg_blocked_until
    if not CFG.get("tg_token") or not CFG.get("tg_chat"):
        raise ValueError("Faltan tg_token o tg_chat en config.json")
    # Margen respecto a 4096 unidades UTF-16; nunca enviar un surrogate cortado.
    text = str(text).encode("utf-16-le")[:7800].decode("utf-16-le", "ignore")
    if not text:
        raise ValueError("El mensaje de Telegram está vacío")
    data = urllib.parse.urlencode({"chat_id": CFG["tg_chat"], "text": text}).encode()
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{CFG['tg_token']}/sendMessage",
        data=data, headers={"User-Agent": "NetWatch/2.2"})
    with tg_http_lock:
        remaining = tg_blocked_until - time.monotonic()
        if remaining > 0:
            raise TelegramError("Telegram solicitó esperar antes de reintentar", remaining)
        time.sleep(max(0, tg_next_at - time.monotonic()))
        tg_next_at = time.monotonic() + 3.1  # También respeta el límite habitual de grupos.
        http_code = None
        try:
            with urllib.request.urlopen(req, timeout=12) as response:
                result = json.load(response)
        except urllib.error.HTTPError as error:
            http_code = error.code
            try:
                result = json.loads(error.read().decode("utf-8", "replace"))
            except (ValueError, OSError):
                result = {}
            finally:
                error.close()
        except (OSError, ValueError) as error:
            # No exponer URL ni token en el panel, registros o estado persistente.
            raise TelegramError(f"Telegram: fallo de conexión/respuesta ({type(error).__name__})") from None
        if not isinstance(result, dict):
            raise TelegramError("Telegram devolvió una respuesta inválida")
        if http_code is not None or not result.get("ok"):
            retry_after = result.get("parameters", {}).get("retry_after", 0)
            if retry_after:
                tg_blocked_until = time.monotonic() + float(retry_after)
            description = str(result.get("description", "Solicitud rechazada"))
            description = description.replace(str(CFG["tg_token"]), "[oculto]")[:200]
            raise TelegramError(f"Telegram HTTP {http_code or result.get('error_code', '?')}: {description}", retry_after)
        return result

def telegram_message(level, msg, kind="info", mac=None, at=None):
    """Texto plano: titulo de la red, caracteristicas y datos de la alerta.

    Se formatea antes de iniciar el hilo de envio. No toma lock porque algunas
    alertas ya se generan dentro de ese bloqueo.
    """
    def field(value, default="No disponible", limit=180):
        text = " ".join(str(value if value is not None else "").split())
        return (text or default)[:limit]
    at = time.time() if at is None else at
    events = {"new": "Dispositivo nuevo", "ports": "Puertos de riesgo abiertos",
              "arp": "Cambio de MAC del router", "anomaly": "Comportamiento anormal",
              "demo": "Simulacion de alerta", "test": "Prueba de Telegram"}
    levels = {"info": "Informacion", "warn": "Advertencia", "crit": "Critico"}
    kinds = {"phone": "Telefono o tableta", "pc": "Computadora", "router": "Router o equipo de red",
             "iot": "Dispositivo IoT", "tv": "TV o multimedia", "camera": "Camara",
             "printer": "Impresora", "private": "No identificado (MAC privada/local)",
             "unknown": "No identificado"}
    lines = ["🛡️ " + field(network_label(ACTIVE_NETWORK), "Red sin identificar"), "NetWatch", ""]
    d = db.get(mac) if mac else None
    if d is not None:
        vendor, private, device_kind = describe(mac)
        gateway = d.get("ip") == ctx.get("gw")
        if gateway:
            device_kind = "router"
        ports = d.get("ports", [])
        ports_text = (", ".join(str(p) for p in ports) if ports else "No se detectaron abiertos") if d.get("ports_at") is not None else "Pendiente de analisis"
        lines += ["📋 Caracteristicas del dispositivo",
                  "Nombre: " + field(d.get("name"), "Router principal" if gateway else "Sin nombre asignado"),
                  "Tipo estimado: " + kinds.get(device_kind, "No identificado"),
                  "Fabricante: " + field(vendor, "No identificable por MAC local" if private else "Desconocido"),
                  "IP: " + field(d.get("ip")),
                  "MAC: " + field(mac),
                  "MAC local/privada: " + ("Si" if private else "No"),
                  "Conexion: " + ("En linea" if mac in ctx.get("online", set()) else "No visto en el ultimo escaneo"),
                  "Confianza: " + ("Confiable" if d.get("trusted") else "Sin confirmar"),
                  "Puertos TCP detectados: " + ports_text,
                  "Perfil: " + (network_label(ACTIVE_NETWORK)), ""]
    elif kind == "test":
        lines += ["📋 Caracteristicas del monitor",
                  "Nombre: NetWatch",
                  "IP de la placa: " + field(state.get("own_ip")),
                  "MAC de la placa: " + field(ctx.get("own_mac")), ""]
    else:
        lines += ["📋 Caracteristicas de la red",
                  "Dispositivo: No aplica (simulacion)" if kind == "demo" else "Dispositivo: No aplica (evento de red)", ""]
    lines += ["🔔 Datos de la alerta",
              "Evento: " + events.get(kind, field(kind)),
              "Nivel: " + levels.get(level, field(level)),
              "Fecha: " + time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(at)),
              "Red: " + field(network_label(ACTIVE_NETWORK), "Sin identificar"),
              "Enlace: " + field(state.get("net")),
              "Router: " + field(ctx.get("gw")),
              "Detalle: " + field(msg, limit=1600)]
    return "\n".join(lines)[:3900]

def tg(text, key):
    if not (CFG.get("tg_token") and CFG.get("tg_chat")):
        print("Telegram no configurado: revisa config.json", flush=True)
        return
    with tg_lock:
        if key in tg_pending or time.time() - sent.get(key, 0) < 300:
            return
        tg_pending.add(key)
    def run():
        try:
            tg_send(text)
            with tg_lock:
                sent[key] = time.time()
            print("Telegram: alerta enviada", flush=True)
        except Exception as e:
            print("Telegram: error enviando alerta:", e, flush=True)
        finally:
            with tg_lock:
                tg_pending.discard(key)
    threading.Thread(target=run, daemon=True).start()

def add_alert(level, msg, kind="info", key=None, mac=None):
    at = time.time()
    alerts.appendleft({"network": ACTIVE_NETWORK, "epoch": SESSION_EPOCH, "t": time.strftime("%H:%M:%S"), "ts": at, "level": level, "kind": kind, "msg": msg})
    print(f"[{level}] {msg}", flush=True)
    # Los eventos de puertos usan su propia cola persistente, sin enfriamiento por MAC.
    if kind in ("new", "anomaly", "arp", "demo"):
        device_mac = mac or (key if key in db else None)
        tg(telegram_message(level, msg, kind, device_mac, at), (ACTIVE_NETWORK, key or msg))

# ------------------------------------------------------------ base de dispositivos
def _normalize_device(d, now):
    return {"ip": d.get("ip", ""), "first": d.get("first", now), "last": d.get("last", now),
            "name": d.get("name", ""), "trusted": d.get("trusted", True),
            "protected": d.get("protected", False), "ports": d.get("ports", []),
            "ports_at": d.get("ports_at"), "seen": d.get("seen", 1),
            "ports_ip": d.get("ports_ip"), "ports_scope": d.get("ports_scope"),
            "ports_unknown": d.get("ports_unknown", []), "network_scope": d.get("network_scope")}



def network_label(name):
    return PROFILE_CONFIG["profiles"].get(name, {}).get("label", name or "Sin identificar")


def sync_profiles(config=None):
    """Extend the registry without changing stable scopes or dropping inventories."""
    global NETWORKS, PROFILE_CONFIG
    if config is None:
        try:
            config = load_config(IDENTITY_FILE)
        except FileNotFoundError:
            config = empty_config()
    with lock:
        missing = set(NETWORK_DB) - set(config["profiles"])
        if missing:
            raise ValueError("La configuración omite perfiles existentes; se conserva el inventario")
        PROFILE_CONFIG = config
        NETWORKS = tuple(config["profiles"])
        for name in NETWORKS:
            NETWORK_DB.setdefault(name, {})
            NETWORK_ALERTS.setdefault(name, deque(maxlen=100))
            NETWORK_HISTORY.setdefault(name, deque(maxlen=120))
    return config


def profile_list():
    return [{"id":name,"label":network_label(name),
             "associations":len(PROFILE_CONFIG["profiles"][name]["matches"]),
             "forgotten":bool(PROFILE_CONFIG["profiles"][name].get("forgotten"))} for name in NETWORKS]


def load_db():
    """Only load reviewed/new inventories; leave every legacy source intact."""
    global db, NETWORK_DB, legacy_devices, ORPHAN_INVENTORIES
    sync_profiles()
    now = time.time()
    if os.path.exists(NETWORK_FILE):
        with open(NETWORK_FILE, encoding="utf-8") as handle:
            saved = json.load(handle)
        if saved.get("version") != 1 or not isinstance(saved.get("profiles"), dict):
            raise ValueError("Inventario nuevo inválido; no se reemplazará")
        ORPHAN_INVENTORIES = {key:value for key,value in saved["profiles"].items()
                              if key not in {scope_for(n) for n in NETWORKS}}
        validated = {}
        for name in NETWORKS:
            records = saved["profiles"].get(scope_for(name), {})
            if not isinstance(records, dict) or any(not isinstance(d, dict) for d in records.values()):
                raise ValueError("Inventario inválido: " + name)
            validated[name] = {m: _normalize_device(d, now) for m, d in records.items()}
        NETWORK_DB = validated
    else:
        NETWORK_DB = {name: {} for name in NETWORKS}
    legacy_devices = 0
    for filename in ("network_profiles.json", "devices.json", "known_devices.json"):
        if os.path.exists(P(filename)):
            try:
                with open(P(filename), encoding="utf-8") as handle:
                    raw = json.load(handle)
                if filename == "network_profiles.json":
                    legacy_devices += sum(len(v) for v in raw.get("networks", {}).values() if isinstance(v, dict))
                elif isinstance(raw, dict):
                    legacy_devices += len(raw)
            except (ValueError, OSError, TypeError, AttributeError):
                legacy_devices += 1
    db = {}


db_file_lock = threading.Lock()
def save_db():
    with lock:
        with db_file_lock:
            payload = json.dumps({"version": 1, "profiles": {**ORPHAN_INVENTORIES, **{scope_for(n): NETWORK_DB[n] for n in NETWORKS}}}, ensure_ascii=False)
            temp = NETWORK_FILE + ".tmp"
            with open(temp, "w", encoding="utf-8") as target:
                target.write(payload)
                target.flush()
                os.fsync(target.fileno())
            os.replace(temp, NETWORK_FILE)


def scope_for(name):
    if name not in NETWORKS:
        raise ValueError("Selecciona un perfil registrado")
    return "profile:" + name


def _pause_link(reason, observed=None, candidate=None, preserve_pending=False):
    global ACTIVE_NETWORK, db, SESSION_EPOCH, LINK_FINGERPRINT, alerts, history, model
    global PENDING_COUNT, PENDING_FINGERPRINT
    with lock:
        if not preserve_pending:
            PENDING_COUNT, PENDING_FINGERPRINT = 0, ""
        if LINK["ready"] or ACTIVE_NETWORK is not None:
            SESSION_EPOCH += 1
        ACTIVE_NETWORK, db, LINK_FINGERPRINT = None, {}, ""
        alerts, history = deque(maxlen=100), deque(maxlen=120)
        LINK.update(ready=False, reason=reason, candidate=candidate, observed=observed or {})
        ctx.update(online=set(), net=None, gw=None, iface=None, gw_mac=None, last=None,
                   n=0, hold=None, demo=("", 0), scan_count=0)
        features.clear(); stats.clear(); model = None
        state.update(status=LEARNING, learning=True, samples=0, net="", gw="", speed=None, router_reachable=None, discovery_error=None)


def refresh_link():
    """Two consecutive coherent observations, never subnet-based selection."""
    global PENDING_FINGERPRINT, PENDING_COUNT, LINK_FINGERPRINT, ACTIVE_NETWORK
    global db, SESSION_EPOCH, alerts, history, LAST_LINK
    observed = collect_link()
    try:
        config = sync_profiles()
        profile, reason = resolve_profile(observed, config)
    except (OSError, ValueError) as error:
        profile, reason = None, "No se pudo leer el registro de redes: " + str(error)
    signature = fingerprint(observed) if profile else ""
    with lock:
        state["own_ip"] = observed.get("own_ip", "")
        if not profile:
            PENDING_COUNT, PENDING_FINGERPRINT = 0, ""
            _pause_link(reason, observed)
            return False
        if LINK["ready"] and ACTIVE_NETWORK == profile and LINK_FINGERPRINT == signature:
            old_mac = ctx.get("gw_mac")
            new_mac = observed.get("gw_mac")
            if old_mac and new_mac and old_mac != new_mac:
                add_alert("crit", f"La MAC del gateway cambió: {old_mac} -> {new_mac}", "arp")
            if new_mac: ctx["gw_mac"] = new_mac
            LINK.update(reason=reason, observed=observed)
            LAST_LINK = (profile, dict(observed))
            return True
        if PENDING_FINGERPRINT == signature:
            PENDING_COUNT += 1
        else:
            PENDING_FINGERPRINT, PENDING_COUNT = signature, 1
        _pause_link("Confirmando enlace: " + reason, observed, profile, preserve_pending=True)
        if PENDING_COUNT < 2:
            return False
        SESSION_EPOCH += 1
        ACTIVE_NETWORK, db = profile, NETWORK_DB[profile]
        alerts, history = NETWORK_ALERTS[profile], NETWORK_HISTORY[profile]
        # Latency/counters/learning are scoped to this physical association.
        history.clear()
        LINK_FINGERPRINT = signature
        LINK.update(ready=True, reason=reason, candidate=profile, observed=observed)
        ctx.update(iface=observed["iface"], net=ipaddress.ip_network(observed["net"]), gw=observed["gw"],
                   own_mac=observed["own_mac"], gw_mac=observed.get("gw_mac"), scan_count=0, n=0, online=set())
        for device in db.values():
            device.pop("watch_reachable", None); device.pop("watch_checked_at", None)
        state.update(net=f"{observed['iface']} {observed['net']}", gw=observed["gw"], own_ip=observed["own_ip"])
        # Same verified Wi-Fi identity, but gateway MAC changed: retain the alert.
        if (LAST_LINK and LAST_LINK[0] == profile and LAST_LINK[1].get("bssid") == observed.get("bssid")
                and LAST_LINK[1].get("gw_mac") and observed.get("gw_mac")
                and LAST_LINK[1]["gw_mac"] != observed["gw_mac"]):
            add_alert("crit", f"La MAC del gateway cambió: {LAST_LINK[1]['gw_mac']} -> {observed['gw_mac']}", "arp")
        LAST_LINK = (profile, dict(observed))
        add_alert("info", "Perfil identificado automáticamente: " + network_label(profile))
        return True


def operation_token():
    with lock:
        return (SESSION_EPOCH, ACTIVE_NETWORK, LINK_FINGERPRINT)


def token_current(token):
    return LINK["ready"] and token == (SESSION_EPOCH, ACTIVE_NETWORK, LINK_FINGERPRINT)


def validate_operation(token):
    """Re-read actual link after I/O, discarding even A -> B -> A jobs by epoch."""
    observed = collect_link()
    try:
        matched, reason = resolve_profile(observed, load_config(IDENTITY_FILE))
    except (OSError, ValueError) as error:
        matched, reason = None, str(error)
    with lock:
        if not token_current(token):
            return False
        if fingerprint(observed) != token[2] or matched != token[1]:
            _pause_link("El enlace cambió durante una operación; resultado descartado", observed)
            return False
        return True


def switch_network(name):
    raise ValueError("La selección de monitoreo es automática; configura la identidad del enlace")

OUI = {}
def load_oui():
    if os.path.exists(P("oui.json")):
        OUI.update(json.load(open(P("oui.json")))); return
    def dl():  # lista oficial IEEE de fabricantes (se descarga una vez)
        try:
            req = urllib.request.Request("https://standards-oui.ieee.org/oui/oui.csv", headers={"User-Agent": "NetWatch"})
            rows = csv.reader(urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "replace").splitlines())
            next(rows)
            d = {r[1].lower(): r[2] for r in rows if len(r) > 2}
            json.dump(d, open(P("oui.json"), "w")); OUI.update(d)
        except Exception as e: print("OUI:", e)
    threading.Thread(target=dl, daemon=True).start()

KINDS = [("phone", "apple,samsung,xiaomi,huawei,motorola,oneplus,oppo,vivo,realme,honor"),
         ("router", "tp-link,ubiquiti,cisco,mikrotik,tenda,d-link,netgear,zyxel,arris,sagemcom,ruckus,aruba"),
         ("pc", "intel,dell,hewlett,lenovo,asustek,acer,microsoft,liteon,azurewave,realtek"),
         ("iot", "espressif,raspberry,arduino,tuya,shelly"),
         ("tv", "lg electronics,sony,tcl,roku,amazon,sonos,hisense,nintendo"),
         ("camera", "hikvision,dahua,reolink,axis,ezviz"),
         ("printer", "epson,canon,brother,xerox,lexmark,kyocera,ricoh")]

def describe(mac):
    vendor = OUI.get(mac.replace(":", "")[:6], "")
    private = bool(int(mac[:2], 16) & 2)     # MAC aleatoria/privada (celulares modernos)
    kind = "private" if private else "unknown"
    if not private:
        for k, words in KINDS:
            if any(w in vendor.lower() for w in words.split(",")): kind = k; break
    return vendor, private, kind

# ------------------------------------------------------------ red (solo Python, sin comandos)
def get_net():
    observed = collect_link()
    if not observed.get("valid"):
        raise RuntimeError(observed.get("error", "Enlace no disponible"))
    return observed["iface"], ipaddress.ip_network(observed["net"]), observed["gw"], observed["own_ip"]

def _checksum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b)); s = (s >> 16) + (s & 0xFFFF); s += s >> 16
    return ~s & 0xFFFF

def icmp_rtt(host):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP); s.settimeout(1.0)
    try:
        body, pid = b"netwatch", os.getpid() & 0xFFFF
        pkt = struct.pack("!BBHHH", 8, 0, _checksum(struct.pack("!BBHHH", 8, 0, 0, pid, 1) + body), pid, 1) + body
        t0 = time.time(); s.sendto(pkt, (host, 0)); s.recvfrom(1024)
        return (time.time() - t0) * 1000
    finally: s.close()

def tcp_rtt(host):
    for port in (80, 53, 443):
        t0 = time.time(); s = socket.socket(); s.settimeout(0.6)
        try: s.connect((host, port))
        except ConnectionRefusedError: pass
        except OSError: continue
        finally: s.close()
        return (time.time() - t0) * 1000
    return None

def ping_rtt(host):
    try: return icmp_rtt(host)
    except OSError: return tcp_rtt(host)   # sin ICMP o bloqueado: usa TCP

def read_counters(iface):
    for line in open("/proc/net/dev"):
        if line.strip().startswith(iface + ":"):
            p = line.split(":")[1].split(); return int(p[0]), int(p[8])
    return 0, 0

class DiscoveryBusy(RuntimeError):
    """Escaneo incompleto por congestion temporal; conservar la ultima muestra."""


def _arp_send_frame(channel, frame, receive, timeout=0.75):
    """Reintenta la trama completa con espera acotada, sin enviar fragmentos."""
    deadline = time.monotonic() + timeout
    delay = 0.005
    while True:
        try:
            sent = channel.send(frame)
            if sent != len(frame):
                raise OSError(errno.EIO, "Envio ARP incompleto")
            return
        except OSError as error:
            if error.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS, errno.EINTR):
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise DiscoveryBusy("La interfaz sigue ocupada al enviar ARP; se reintentara el escaneo") from None
            readable, _, _ = select.select([channel], [channel], [], min(delay, remaining))
            if readable:
                receive()
            # Algunos drivers siguen indicando escritura disponible aunque send
            # devuelva EAGAIN. La espera evita un bucle de reintentos sin pausa.
            time.sleep(min(delay, max(0.0, deadline - time.monotonic())))
            delay = min(0.1, delay * 2)


def scan_devices(net, gw, iface):
    """ARP reciente con ritmo limitado, drenaje y reintentos de contrapresion."""
    hw = bytes.fromhex(own_mac(iface).replace(":", ""))
    own = socket.inet_aton(state["own_ip"])
    discovery_net = ipaddress.ip_network(state["own_ip"] + "/22", strict=False) if net.num_addresses > 1024 else net
    ips = [str(h) for h in discovery_net.hosts() if h in net]
    if gw not in ips:
        ips.append(gw)
    candidates, devs = set(), {}
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as arp:
        arp.bind((iface, 0))
        arp.setblocking(False)
        def receive():
            # El limite evita que el trafico continuo impida terminar el escaneo.
            for _ in range(128):
                if not select.select([arp], [], [], 0)[0]:
                    break
                try:
                    frame = arp.recv(2048)
                except OSError as error:
                    if error.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                        break
                    raise
                if len(frame) < 42 or frame[12:14] != b"\x08\x06":
                    continue
                packet = frame[14:42]
                if packet[:8] != struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2):
                    continue
                sender_mac, sender_ip, target_mac, target_ip = packet[8:14], packet[14:18], packet[18:24], packet[24:28]
                ip = socket.inet_ntoa(sender_ip)
                if target_ip == own and target_mac == hw and ip in candidates and sender_mac == frame[6:12] and not sender_mac[0] & 1:
                    devs[":".join(f"{b:02x}" for b in sender_mac)] = ip
        scan_deadline = time.monotonic() + 20.0
        for ip in ips:
            remaining = scan_deadline - time.monotonic()
            if remaining <= 0:
                raise DiscoveryBusy("El escaneo ARP excedio su tiempo; se conservara la ultima muestra completa")
            frame = b"\xff"*6 + hw + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + hw + own + b"\x00"*6 + socket.inet_aton(ip)
            _arp_send_frame(arp, frame, receive, timeout=min(0.75, remaining))
            candidates.add(ip)
            receive()
            time.sleep(0.01)
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            if select.select([arp], [], [], min(0.1, max(0, deadline-time.monotonic())))[0]:
                receive()
    return devs

# ------------------------------------------------------------ IA
def train():
    global model
    if HAS_SKLEARN:
        model = IsolationForest(n_estimators=100, contamination=0.02, random_state=42).fit(np.array(features))
    else:
        cols = list(zip(*features)); m = [sum(c) / len(c) for c in cols]
        stats.update(m=m, s=[(sum((v - mu) ** 2 for v in c) / len(c)) ** .5 or 1.0 for c, mu in zip(cols, m)])
    add_alert("info", "Aprendizaje terminado: ya detecto comportamiento anormal")

def is_anomaly(x):
    if model is not None: return model.predict(np.array([x]))[0] == -1
    return bool(stats) and any(abs(v - m) / s > 4 for v, m, s in zip(x, stats["m"], stats["s"]))

def health():
    if state["learning"]: return None
    now, on = time.time(), ctx["online"]
    s = 100 - min(30, 10 * sum(1 for m, d in db.items() if m in on and not d["trusted"]))
    if any(a["kind"] == "arp" and now - a["ts"] < 1800 for a in alerts): s -= 40
    s -= min(30, 10 * sum(1 for a in alerts if a["kind"] == "anomaly" and now - a["ts"] < 900))
    last = [h["rtt_gw"] for h in list(history)[-6:]]
    if last and sum(v is None for v in last) >= 3: s -= 20
    if ctx["demo"][1] > now: s -= {"new": 15, "anomaly": 20, "arp": 40}[ctx["demo"][0]]
    return max(0, s)

# ------------------------------------------------------------ auditoria de puertos
PORT_ALERTS_DB = P("port_alerts.sqlite3")
audit_pending = set()
audit_lock = threading.Lock()
audit_slots = threading.BoundedSemaphore(4)
port_delivery_lock = threading.Lock()

def port_db():
    connection = sqlite3.connect(PORT_ALERTS_DB, timeout=15)
    connection.row_factory = sqlite3.Row
    return connection

def init_port_alerts():
    """No borrar un estado ilegible: detener el arranque evita repetir todas las alertas."""
    connection = port_db()
    try:
        with connection:
            connection.execute("""CREATE TABLE IF NOT EXISTS risk_devices (
                scope TEXT NOT NULL, mac TEXT NOT NULL, ip TEXT NOT NULL,
                risky TEXT NOT NULL, PRIMARY KEY (scope, mac))""")
            connection.execute("""CREATE TABLE IF NOT EXISTS risk_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, text TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0, next_attempt REAL NOT NULL DEFAULT 0,
                delivered_at REAL, error TEXT)""")
            connection.execute("CREATE INDEX IF NOT EXISTS risk_pending ON risk_events(delivered_at, id)")
            if "scope" not in {row[1] for row in connection.execute("PRAGMA table_info(risk_events)")}:
                connection.execute("ALTER TABLE risk_events ADD COLUMN scope TEXT")
    finally:
        connection.close()

def port_scope():
    return scope_for(ACTIVE_NETWORK) if ACTIVE_NETWORK else "unidentified"

def port_risk_message(mac, ip, previous_ip, current, added, removed, unknown, scope=None):
    site = network_label(str(scope or port_scope()).removeprefix("profile:"))
    lines = ["🛡️ NetWatch — cambio de puertos TCP", "Red: " + site,
             "IP: " + ip, "MAC: " + mac,
             "Fecha: " + time.strftime("%Y-%m-%d %H:%M:%S %Z"),
             "Servicio habitual según el puerto; aplicación y cifrado sin verificar."]
    if previous_ip and previous_ip != ip:
        lines.append("Cambio de IP: " + previous_ip + " → " + ip)
    if added:
        lines.append("Nuevos abiertos: " + ", ".join(f"{p}/TCP" for p in sorted(added)))
    if removed:
        lines.append("Ya no aceptan conexión TCP (rechazo explícito): " + ", ".join(f"{p}/TCP" for p in sorted(removed)))
    if not current:
        lines.append("Sin puertos de riesgo abiertos confirmados entre los revisados.")
    for port in sorted(set(current) | set(removed)):
        service, risk, recommendation = RISK_PORT_INFO[port]
        status = "YA NO ACEPTA TCP" if port in removed else "SIN RESPUESTA; antes abierto" if port in unknown else "ABIERTO"
        lines += ["", f"{port}/TCP — {service} — {status}",
                  "Riesgo: " + risk, "Recomendación: " + recommendation]
    lines += ["", "Un puerto abierto requiere revisión; no confirma una vulnerabilidad."]
    # El catálogo acotado garantiza espacio para todas las recomendaciones.
    message = "\n".join(lines)
    if len(message.encode("utf-16-le")) > 7700:
        raise ValueError("El catálogo de riesgos supera el tamaño de un aviso; dividir el mensaje")
    return message

def record_port_observation(mac, ip, scan, scope):
    """Estado y evento se confirman juntos. No notifica repeticiones ni cierres por timeout."""
    opened = set(scan["open"]) & set(RISKY_PORTS)
    closed = set(scan["closed"]) & set(RISKY_PORTS)
    unknown = set(scan["unknown"]) & set(RISKY_PORTS)
    profile_enabled = FEATURE_STORE is not None and FEATURE_STORE.get_settings(mac, scope)["expected_enabled"]
    connection = port_db()
    event_id = None
    try:
        with connection:
            # Serializa observaciones concurrentes, incluso en conexiones diferentes.
            connection.execute("BEGIN IMMEDIATE")
            old = connection.execute("SELECT ip, risky FROM risk_devices WHERE scope=? AND mac=?", (scope, mac)).fetchone()
            previous = set(json.loads(old["risky"])) if old else set()
            same_ip = old is not None and old["ip"] == ip
            if old and not same_ip and not opened and not (previous & closed):
                # Un cambio de IP sin datos concluyentes no borra la última evidencia.
                return None
            # Nunca atribuir a una IP nueva puertos vistos únicamente en la IP anterior.
            current = (previous - closed) | opened if same_ip else opened
            added = current - previous if same_ip else current
            removed = previous - current if same_ip else previous & closed
            changed = current != previous if same_ip else bool(current or removed)
            connection.execute("""INSERT INTO risk_devices(scope, mac, ip, risky) VALUES(?, ?, ?, ?)
                ON CONFLICT(scope, mac) DO UPDATE SET ip=excluded.ip, risky=excluded.risky""",
                (scope, mac, ip, json.dumps(sorted(current))))
            if changed and not profile_enabled:
                message = port_risk_message(mac, ip, old["ip"] if old else None, current, added, removed, unknown, scope)
                cursor = connection.execute("INSERT INTO risk_events(text,scope) VALUES(?,?)", (message,scope))
                event_id = cursor.lastrowid
                connection.execute("UPDATE risk_events SET text=? WHERE id=?", (message + f"\nEvento #{event_id}", event_id))
    finally:
        connection.close()
    if event_id is not None:
        summary = f"Cambio de puertos de riesgo en {ip}: abiertos confirmados/previos {sorted(current)}; ya no aceptan TCP {sorted(removed)}. Evento #{event_id}"
        add_alert("warn" if current else "info", summary, "ports", mac=mac)
    return event_id

def deliver_port_event(now=None):
    """Entrega el evento pendiente más antiguo. Conserva orden y reintenta con espera."""
    if not (CFG.get("tg_token") and CFG.get("tg_chat")):
        return False
    explicit_now = now is not None
    now = time.time() if now is None else now
    with port_delivery_lock:
        connection = port_db()
        try:
            with lock:
                scopes = [scope_for(n) for n in NETWORKS] + ["summary:all"]
            placeholders = ",".join("?" for _ in scopes)
            event = connection.execute("SELECT * FROM risk_events WHERE delivered_at IS NULL AND scope IN (" + placeholders + ") ORDER BY id LIMIT 1", scopes).fetchone()
            if event is None or event["next_attempt"] > now:
                return False
            try:
                tg_send(event["text"])
            except Exception as error:
                attempts = event["attempts"] + 1
                delay = max(min(3600, 15 * 2 ** min(attempts - 1, 8)), getattr(error, "retry_after", 0))
                detail = str(error).replace(str(CFG["tg_token"]), "[oculto]")[:240]
                failed_at = now if explicit_now else time.time()
                with connection:
                    connection.execute("UPDATE risk_events SET attempts=?, next_attempt=?, error=? WHERE id=?",
                                       (attempts, failed_at + delay, detail, event["id"]))
                print(f"Telegram: evento #{event['id']} pendiente; reintento en {delay:.0f}s: {detail}", flush=True)
            else:
                with connection:
                    connection.execute("UPDATE risk_events SET delivered_at=?, error=NULL WHERE id=?", (now if explicit_now else time.time(), event["id"]))
                print(f"Telegram: evento de puertos #{event['id']} enviado", flush=True)
            return True
        finally:
            connection.close()

def port_alert_loop():
    while True:
        try:
            delivered = deliver_port_event()
        except Exception as error:
            print("Cola de puertos: error de almacenamiento:", error, flush=True)
            delivered = False
        time.sleep(0.2 if delivered else 1)

def scan_ports(ip, extra_ports=()):
    def check(p):
        s = socket.socket(); s.settimeout(0.7)
        try:
            result = s.connect_ex((ip, p))
            category = "open" if result == 0 else "closed" if result == errno.ECONNREFUSED else "unknown"
            return p, category
        except OSError:
            return p, "unknown"
        finally: s.close()
    observation = {"open": [], "closed": [], "unknown": []}
    selected_ports = sorted(set(COMMON_PORTS) | set(extra_ports))
    if selected_ports:
        with ThreadPoolExecutor(min(16, len(selected_ports))) as ex:
            for port, category in ex.map(check, selected_ports):
                observation[category].append(port)
    return {category: sorted(ports) for category, ports in observation.items()}

def audit_device(mac, reserved=False, token=None):
    token = operation_token() if token is None else token
    job = (token[0], mac)
    if not reserved:
        with audit_lock:
            if job in audit_pending: return
            audit_pending.add(job)
    try:
        with audit_slots:
            if not validate_operation(token): return
            with lock:
                d = db.get(mac)
                if not token_current(token) or not d or mac not in ctx["online"]: return
                target_ip, scope, name = d["ip"], port_scope(), d.get("name", "")
                if any(other != mac and other in ctx["online"] and item["ip"] == target_ip for other, item in db.items()): return
            settings = FEATURE_STORE.get_settings(mac, scope) if FEATURE_STORE else {}
            extra = settings.get("expected_ports", []) if settings.get("expected_enabled") else []
            observation = scan_ports(target_ip, extra) if extra else scan_ports(target_ip)
            if not validate_operation(token): return
            with lock:
                if not token_current(token) or db.get(mac) is not d or d["ip"] != target_ip: return
                if any(other != mac and other in ctx["online"] and item["ip"] == target_ip for other, item in db.items()): return
                record_port_observation(mac, target_ip, observation, scope)
                if FEATURE_STORE:
                    FEATURE_STORE.observe_scan(scope, mac, target_ip, observation, name=name)
                    if observation["open"] or observation["closed"]:
                        FEATURE_STORE.observe_presence(scope, mac, target_ip, True, name=name)
                d.update(ports=observation["open"], ports_unknown=observation["unknown"],
                         ports_at=time.time(), ports_ip=target_ip, ports_scope=scope)
                if observation["open"] or observation["closed"]:
                    d.update(watch_reachable=True, watch_checked_at=time.time())
            save_db()
    except Exception as error:
        print("audit_device:", error, flush=True)
    finally:
        with audit_lock: audit_pending.discard(job)

def start_audit(mac):
    token = operation_token()
    with lock:
        if not token_current(token): return False
    job = (token[0], mac)
    with audit_lock:
        if job in audit_pending: return False
        audit_pending.add(job)
    try:
        threading.Thread(target=audit_device, args=(mac, True, token), daemon=True).start()
    except Exception:
        with audit_lock: audit_pending.discard(job)
        raise
    return True

# ------------------------------------------------------------ prueba de velocidad real
def speed_error(error):
    reason = error.reason if isinstance(error, urllib.error.URLError) else error
    if isinstance(reason, socket.gaierror):
        return "DNS: la placa no pudo resolver el nombre del servidor"
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return "Tiempo de espera agotado al conectar o descargar"
    if isinstance(error, urllib.error.HTTPError):
        return f"El servidor respondio HTTP {error.code}"
    return str(error)[:220]

def run_speedtest(token=None):
    token = operation_token() if token is None else token
    with lock:
        ctx["speed_running"] = True
    errors = []
    try:
        for url in SPEED_URLS:
            host = urllib.parse.urlsplit(url).hostname
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "NetWatch/2.1", "Accept-Encoding": "identity"})
                total = 0
                with urllib.request.urlopen(req, timeout=8) as response:
                    content_type = response.headers.get("Content-Type", "").lower()
                    if any(t in content_type for t in ("text/", "json", "xml")):
                        raise ValueError("Se recibio una pagina o aviso, no el archivo de prueba")
                    # Medir la transferencia despues de conectar, sin incluir DNS/TLS.
                    started = time.monotonic()
                    read_chunk = getattr(response, "read1", None) or response.read
                    while time.monotonic() - started < SPEED_SECONDS:
                        chunk = read_chunk(262144)
                        if not chunk:
                            break
                        total += len(chunk)
                    seconds = max(0.001, time.monotonic() - started)
                if not total:
                    raise ValueError("El servidor no entrego datos para medir")
                mbps = round(total * 8 / 1_000_000 / seconds, 1)
                if not validate_operation(token): return
                with lock:
                    if not token_current(token): return
                    state["speed"] = {"mbps": mbps, "at": time.time(), "server": host,
                                      "bytes": total, "seconds": round(seconds, 3)}
                    add_alert("info", f"Prueba de velocidad: {mbps} Mbps de descarga desde {host}")
                return
            except Exception as error:
                errors.append({"server": host, "error": speed_error(error)})
        if errors and all(e["error"].startswith("DNS:") for e in errors):
            message = "La placa no pudo resolver los servidores de prueba (DNS). Revisa su DNS y acceso a internet."
        else:
            message = "No se pudo medir: " + " | ".join(e["server"] + ": " + e["error"] for e in errors)
        if not validate_operation(token): return
        with lock:
            if not token_current(token): return
            state["speed"] = {"error": message, "at": time.time(), "attempts": errors}
            add_alert("warn", "No se pudo medir la velocidad: " + message)
    finally:
        with lock:
            ctx["speed_running"] = False

def own_mac(iface):
    with open(f"/sys/class/net/{iface}/address", encoding="ascii") as handle:
        return handle.read().strip().lower()


def probe_device(ip, ports=()):
    """Alcance desde el monitor: ICMP o respuesta TCP, incluido rechazo explícito."""
    if ping_rtt(ip) is not None:
        return True
    for port in list(dict.fromkeys(ports))[:4]:
        channel = socket.socket()
        channel.settimeout(0.6)
        try:
            if channel.connect_ex((ip, int(port))) in (0, errno.ECONNREFUSED):
                return True
        except OSError:
            pass
        finally:
            channel.close()
    return False

def watch_cycle():
    if FEATURE_STORE is None: return
    token = operation_token()
    if not validate_operation(token): return
    with lock:
        scope, net = port_scope(), ctx.get("net")
        if net is None or state.get("router_reachable") is not True: return
        candidates = [(mac, dict(d)) for mac, d in db.items() if d.get("network_scope") == scope]
    def check(item):
        mac, device = item
        settings = FEATURE_STORE.get_settings(mac, scope)
        if not settings["watch_enabled"]: return
        try:
            if ipaddress.ip_address(device["ip"]) not in net: return
        except ValueError: return
        with lock:
            if not token_current(token): return
            reused = any(other != mac and other in ctx["online"] and d["ip"] == device["ip"] for other, d in db.items())
            if reused and mac in ctx["online"]: return
        reachable = False if reused else probe_device(device["ip"], settings["expected_ports"] + device.get("ports", []))
        if not validate_operation(token): return
        with lock:
            current = db.get(mac)
            if not token_current(token) or current is None or current["ip"] != device["ip"]: return
            current_reused = any(other != mac and other in ctx["online"] and d["ip"] == device["ip"] for other, d in db.items())
            if current_reused != reused: return
            FEATURE_STORE.observe_presence(scope, mac, device["ip"], reachable, name=device.get("name", ""))
            current.update(watch_reachable=reachable, watch_checked_at=time.time())
    with ThreadPoolExecutor(max_workers=4) as executor: list(executor.map(check, candidates))

def feature_loop():
    next_watch = next_daily = 0
    while True:
        now = time.monotonic()
        try:
            if now >= next_watch:
                next_watch = now + 60
                watch_cycle()
            if now >= next_daily and FEATURE_STORE is not None:
                next_daily = now + 30
                settings = FEATURE_STORE.get_daily_settings()
                FEATURE_STORE.daily_summary(site=CFG.get("site", "Mi red"), hour=settings["hour"], enabled=settings["enabled"])
        except Exception as error:
            print("Seguimiento de dispositivos:", error, flush=True)
        time.sleep(1)


# ------------------------------------------------------------ ciclo principal
def _step():
    if not refresh_link():
        time.sleep(INTERVAL); return
    token = operation_token()
    status, now = OK, time.time()
    with lock:
        ctx["n"] += 1
        scan_due = ctx["n"] % SCAN_EVERY == 1
        net, gw, iface = ctx["net"], ctx["gw"], ctx["iface"]
    if scan_due:
        try:
            devs = scan_devices(net, gw, iface)
        except DiscoveryBusy as error:
            with lock:
                if token_current(token):
                    ctx["n"] -= 1  # Reintentar el escaneo en el siguiente ciclo.
                    state["discovery_error"] = str(error)
            print("[warn] Escaneo aplazado:", error, flush=True)
            time.sleep(INTERVAL)
            return
        if not validate_operation(token): return
        with lock:
            if not token_current(token): return
            state["discovery_error"] = None
            first_run, previous_online = not db, ctx["online"]
            ctx["online"] = set(devs); ctx["scan_count"] += 1
            scope = port_scope()
            gateway_macs = {mac for mac, ip in devs.items() if ip == gw}
            if len(gateway_macs) > 1:
                add_alert("crit", "El gateway respondió desde varias MAC: " + ", ".join(sorted(gateway_macs)), "arp")
                status = CRITICAL
            elif gateway_macs:
                gateway_mac = next(iter(gateway_macs))
                if ctx.get("gw_mac") and ctx["gw_mac"] != gateway_mac:
                    add_alert("crit", f"La MAC del gateway cambió: {ctx['gw_mac']} -> {gateway_mac}", "arp")
                    status = CRITICAL
                ctx["gw_mac"] = gateway_mac
            for mac, ip in devs.items():
                device = db.get(mac)
                if device is None:
                    db[mac] = device = {"ip":ip, "first":now, "last":now, "name":"", "trusted":first_run,
                                       "ports":[], "ports_at":None, "seen":0}
                    if FEATURE_STORE:
                        FEATURE_STORE.record_event(scope, mac, "discovery", "Dispositivo detectado: " + ip, {"ip":ip}, at=now)
                    if not first_run:
                        add_alert("warn", f"Dispositivo NUEVO: {ip} ({mac})", "new", mac); status = NEW_DEVICE
                elif device.get("name") and mac not in previous_online and not state["learning"]:
                    add_alert("info", device["name"] + " se conectó a la red", "presence", mac)
                if device["ip"] != ip:
                    device.pop("watch_reachable", None); device.pop("watch_checked_at", None)
                device.update(ip=ip, last=now, seen=device.get("seen",0)+1, network_scope=scope)
            try: audit_seconds = min(86400, max(60, float(CFG.get("port_audit_seconds",300))))
            except (ValueError,TypeError): audit_seconds = 300
            pending = [m for m in devs if db[m].get("ports_at") is None or db[m].get("ports_ip") != db[m]["ip"]
                       or db[m].get("ports_scope") != scope or now-db[m]["ports_at"] >= audit_seconds]
            pending.sort(key=lambda m: db[m].get("ports_at") or 0)
        save_db()
        for mac in pending[:12]:
            if not token_current(token): return
            start_audit(mac)
    rg, rn = ping_rtt(gw), ping_rtt("8.8.8.8")
    rx, tx = read_counters(iface)
    if not validate_operation(token): return
    with lock:
        if not token_current(token): return
        state["router_reachable"] = rg is not None
        rxb = txb = 0.0
        if ctx["last"]:
            rxb, txb = max(0,(rx-ctx["last"][0])/INTERVAL), max(0,(tx-ctx["last"][1])/INTERVAL)
        ctx["last"] = (rx,tx)
        x = [rg if rg is not None else 1000., rn if rn is not None else 1000., rxb,txb,float(len(ctx["online"]))]
        if state["learning"]:
            features.append(x); status = LEARNING
            if len(features) >= TRAIN_SAMPLES: train(); state["learning"] = False
        elif is_anomaly(x):
            add_alert("warn", f"Comportamiento anormal: router={x[0]:.0f}ms internet={x[1]:.0f}ms", "anomaly"); status=ANOMALY
        if status in (ANOMALY,NEW_DEVICE,CRITICAL): ctx["hold"]=(status,now+60)
        elif status == OK and ctx["hold"] and now<ctx["hold"][1]: status=ctx["hold"][0]
        if ctx["demo"][1] > now: status=max(status,{"new":2,"anomaly":1,"arp":3}[ctx["demo"][0]])
        history.append({"t":time.strftime("%H:%M:%S"),"rtt_gw":rg,"rtt_net":rn})
        state.update(status=status,samples=len(features))
    time.sleep(INTERVAL)

def step():
    global PENDING_COUNT, PENDING_FINGERPRINT
    try: _step()
    except Exception as e:
        traceback.print_exc()
        with lock:
            add_alert("crit", f"Error: {type(e).__name__}: {e}", "error")
            _pause_link(f"Monitor pausado: {type(e).__name__}: {e}")
            PENDING_COUNT, PENDING_FINGERPRINT = 0, ""
        time.sleep(INTERVAL)

# ------------------------------------------------------------ acceso al panel
AUTH_FILE = P("auth.json")
AUTH_SESSIONS = {}
AUTH_SETTINGS = None
AUTH_FAILURES = {}
auth_lock = threading.Lock()
SESSION_SECONDS = 8 * 3600

def init_auth():
    global AUTH_SETTINGS
    if os.path.exists(AUTH_FILE):
        with open(AUTH_FILE, encoding="utf-8") as source:
            settings = json.load(source)
    else:
        salt = secrets.token_hex(16)
        rounds = 310000
        settings = {"username": "admin", "salt": salt, "iterations": rounds,
                    "algorithm": "pbkdf2_sha256",
                    "password_hash": hashlib.pbkdf2_hmac("sha256", b"1234", bytes.fromhex(salt), rounds).hex()}
        descriptor = os.open(AUTH_FILE, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as target:
            json.dump(settings, target)
            target.flush()
            os.fsync(target.fileno())
    if not isinstance(settings, dict) or settings.get("algorithm") != "pbkdf2_sha256":
        raise ValueError("El archivo auth.json no tiene un formato válido")
    if not isinstance(settings.get("username"), str) or not settings["username"]:
        raise ValueError("Usuario inválido en auth.json")
    if not isinstance(settings.get("iterations"), int) or not 100000 <= settings["iterations"] <= 2000000:
        raise ValueError("Parámetros de contraseña inválidos")
    if len(bytes.fromhex(settings.get("salt", ""))) != 16 or len(bytes.fromhex(settings.get("password_hash", ""))) != 32:
        raise ValueError("Hash de contraseña inválido")
    AUTH_SETTINGS = settings

def verify_credentials(username, password):
    if AUTH_SETTINGS is None:
        return False
    if not isinstance(username, str) or not isinstance(password, str) or len(username) > 100 or len(password) > 256:
        return False
    settings = AUTH_SETTINGS
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(settings["salt"]), settings["iterations"]).hex()
    password_ok = hmac.compare_digest(candidate, settings["password_hash"])
    return hmac.compare_digest(username.encode(), settings["username"].encode()) and password_ok

def new_session():
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    now = time.time()
    with auth_lock:
        for old in [key for key, value in AUTH_SESSIONS.items() if value["expires"] <= now]:
            AUTH_SESSIONS.pop(old, None)
        if len(AUTH_SESSIONS) >= 100:
            AUTH_SESSIONS.pop(min(AUTH_SESSIONS, key=lambda key: AUTH_SESSIONS[key]["expires"]))
        AUTH_SESSIONS[token] = {"csrf": csrf, "expires": now + SESSION_SECONDS}
    return token, csrf

def session_from_cookie(cookie_header):
    try:
        cookies = SimpleCookie()
        cookies.load(cookie_header or "")
        token = cookies["nw_session"].value
    except (KeyError, ValueError, CookieError):
        return None
    with auth_lock:
        session = AUTH_SESSIONS.get(token)
        if session is None:
            return None
        if session["expires"] <= time.time():
            AUTH_SESSIONS.pop(token, None)
            return None
        return dict(session)

def reserve_login_attempt(address):
    now = time.time()
    with auth_lock:
        # Acotar memoria sin permitir que cada solicitud borre un bloqueo vigente.
        for ip in [ip for ip, attempts in AUTH_FAILURES.items() if not attempts or now - attempts[-1] >= 60]:
            AUTH_FAILURES.pop(ip, None)
        attempts = [at for at in AUTH_FAILURES.get(address, []) if now - at < 60]
        if len(attempts) >= 5 or (address not in AUTH_FAILURES and len(AUTH_FAILURES) >= 2048):
            return False
        AUTH_FAILURES[address] = attempts + [now]
        return True

# ------------------------------------------------------------ API web
def ipkey(ip): return tuple(int(p) for p in ip.split(".")) if ip.count(".") == 3 else (999,)

def bridge_authorized(provided):
    """The LED bridge has its own credential and cannot access panel APIs."""
    if (not isinstance(provided, str) or not 32 <= len(provided) <= 128
            or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for c in provided)):
        return False
    try:
        with open(BRIDGE_AUTH_FILE, "rb") as source:
            content = source.read(4097)
        if len(content) > 4096:
            return False
        saved = json.loads(content)
        token = (saved.get("token") if isinstance(saved, dict) and set(saved)=={"version","token"}
                 and type(saved.get("version")) is int and saved["version"]==1 else None)
        if (not isinstance(token, str) or not 32 <= len(token) <= 128
                or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for c in token)):
            return False
        return hmac.compare_digest(provided, token)
    except (OSError, ValueError, UnicodeError):
        return False


def bridge_status():
    with lock:
        ready = bool(LINK["ready"] and ACTIVE_NETWORK in NETWORKS)
        status = state.get("status", LEARNING) if ready else LEARNING
        if type(status) is not int or status not in range(5):
            status = LEARNING
        return {"status": status, "ready": ready}


def snapshot(network=None, force_history=False):
    now = time.time()
    with lock:
        selected = network or ACTIVE_NETWORK or "ZTE"
        inactive = force_history or not LINK['ready'] or selected != ACTIVE_NETWORK
    saved_devices = None
    history_review = False
    if inactive:
        group = next((g for g in archived_records()['profiles'] if g['id'] == selected), None)
        saved_devices = {d['mac']: d for d in group['devices']} if group else {}
        history_review = bool(group and group['needs_review'])
    with lock:
        network = network or ACTIVE_NETWORK or "ZTE"
        if network not in NETWORKS: raise ValueError("Red desconocida")
        active = not force_history and LINK["ready"] and network == ACTIVE_NETWORK
        profiles = FEATURE_STORE.get_all_settings(scope_for(network)) if FEATURE_STORE else {}
        devs = []
        for mac, d in (NETWORK_DB[network] if active else (saved_devices or {})).items():
            vendor, private, kind = describe(mac)
            gateway = active and d["ip"] == ctx["gw"]
            online = active and mac in ctx["online"]
            if active and profiles.get(mac,{}).get("watch_enabled") and d.get("watch_reachable") is not None:
                online = d["watch_reachable"]
            devs.append(dict(mac=mac, ip=d["ip"], name=d.get("name",""), trusted=d.get("trusted",False), online=online,
                             last=d.get("last"),vendor=vendor,private=private,kind="router" if gateway else kind,gw=gateway,
                             ports=d.get("ports",[]),ports_at=d.get("ports_at"),ports_ip=d.get("ports_ip"),
                             ports_unknown=d.get("ports_unknown",[]),risky_ports=[p for p in d.get("ports",[]) if p in RISKY_PORTS],
                             presence_pct=round(min(100,100*d.get("seen",0)/ctx["scan_count"]),1) if active and ctx["scan_count"] else 0))
        if active and ctx["demo"][1] > now and ctx["demo"][0] == "new":
            devs.append(dict(mac="02:de:ad:be:ef:01",ip="demo",name="Dispositivo de prueba",trusted=False,online=True,
                             last=now,vendor="",private=True,kind="unknown",gw=False))
        devs.sort(key=lambda d:(not d["online"],not d["gw"],ipkey(d["ip"])))
        base = dict(state) if active else dict(status=LEARNING, learning=True, samples=0, net="",own_ip="",gw="",speed=None,router_reachable=None)
        out = dict(base,devices=devs,alerts=list(NETWORK_ALERTS[network])[:40],history=list(NETWORK_HISTORY[network]) if active else [],
                   health=health() if active else None,network=network,active_network=ACTIVE_NETWORK,networks=list(NETWORKS),historical=not active,
                   network_profiles=profile_list(),network_label=network_label(network),historical_review=history_review,
                   active_network_label=network_label(ACTIVE_NETWORK),
                   link_fingerprint=fingerprint(LINK.get("observed",{})),
                   session_epoch=SESSION_EPOCH,run_id=RUN_ID,link_status=copy.deepcopy(LINK),legacy_devices=legacy_devices,
                   uptime=int(now-START),tg=bool(CFG.get("tg_token") and CFG.get("tg_chat")),site=network_label(network),train=TRAIN_SAMPLES,
                   speed_running=ctx["speed_running"] if active else False)
        if FEATURE_STORE:
            out.update(overview=FEATURE_STORE.overview(scope_for(network)),daily_summary=FEATURE_STORE.get_daily_settings())
        return out

def inspected_device(mac, before=None, network=None):
    if FEATURE_STORE is None: raise ValueError("El seguimiento todavía no está preparado")
    with lock:
        network = network or ACTIVE_NETWORK or "ZTE"
        snap = snapshot(network)
        current = next((d for d in snap["devices"] if d["mac"]==mac),None)
        if current is None: raise ValueError("Dispositivo desconocido")
        result = FEATURE_STORE.snapshot_device(scope_for(network),mac,limit=50,before=before)
        result.update(scope=scope_for(network),device=current,network=network,session_epoch=SESSION_EPOCH,run_id=RUN_ID)
        return result

def csv_bytes(header, rows):
    b = io.StringIO(); w = csv.writer(b); w.writerow(header); w.writerows(rows)
    return ("\ufeff" + b.getvalue()).encode()

def _post_current(path, b):

    if path == "/api/device_settings":
        mac = b.get("mac")
        if mac not in db or FEATURE_STORE is None:
            raise ValueError("Dispositivo desconocido")
        previous = FEATURE_STORE.get_settings(mac, port_scope())
        settings = FEATURE_STORE.save_settings(mac, b, port_scope())
        if previous["watch_enabled"] != settings["watch_enabled"]:
            with lock:
                db[mac].pop("watch_reachable", None)
                db[mac].pop("watch_checked_at", None)
        # Revalidar al cambiar perfil y permitir un nuevo aviso al volver al modo general.
        if previous["expected_enabled"] and not settings["expected_enabled"]:
            connection = port_db()
            try:
                with connection:
                    connection.execute("DELETE FROM risk_devices WHERE scope=? AND mac=?", (port_scope(), mac))
            finally:
                connection.close()
        if (previous["expected_enabled"], previous["expected_ports"]) != (settings["expected_enabled"], settings["expected_ports"]):
            with lock:
                db[mac]["ports_at"] = None
            save_db()
        return {"ok": True, "settings": settings}
    if path == "/api/incident":
        mac = b.get("mac")
        if mac not in db or FEATURE_STORE is None:
            raise ValueError("Dispositivo desconocido")
        incident = FEATURE_STORE.update_incident(port_scope(), mac, b.get("id"), b.get("status"), b.get("note", ""))
        return {"ok": True, "incident": incident}
    if path == "/api/daily_summary":
        if FEATURE_STORE is None:
            raise ValueError("El resumen todavía no está preparado")
        return {"ok": True, "daily_summary": FEATURE_STORE.save_daily_settings(b.get("enabled"), b.get("hour"))}
    if path == "/api/device" and b.get("mac") in db:
        with lock:
            if "name" in b: db[b["mac"]]["name"] = str(b["name"])[:40]
            if "trusted" in b: db[b["mac"]]["trusted"] = bool(b["trusted"])
        save_db(); return {"ok": True}
    if path == "/api/scan_ports" and b.get("mac") in db:
        if not b.get("mac") in ctx["online"]:
            return {"ok": False, "error": "El dispositivo no está en línea"}
        started = start_audit(b["mac"])
        return {"ok": started, "started": started, "error": None if started else "Ya hay un análisis de este dispositivo en curso"}
    if path == "/api/speedtest":
        with lock:
            if ctx["speed_running"]: return {"ok": False, "error": "Ya hay una prueba en curso"}
            ctx["speed_running"] = True
        try:
            threading.Thread(target=run_speedtest, args=(operation_token(),), daemon=True).start()
        except Exception as error:
            with lock: ctx["speed_running"] = False
            return {"ok": False, "error": str(error)}
        return {"ok": True, "started": True}
    if path == "/api/demo" and b.get("kind") in ("new", "anomaly", "arp"):
        k = b["kind"]; ctx["demo"] = (k, time.time() + 25)
        add_alert({"new": "warn", "anomaly": "warn", "arp": "crit"}[k],
                  {"new": "[DEMO] Dispositivo NUEVO: 192.168.0.250 (02:de:ad:be:ef:01)", "anomaly": "[DEMO] Comportamiento anormal en la red",
                   "arp": "[DEMO] La MAC del gateway cambio (posible ARP spoofing)"}[k], "demo")
        return {"ok": True}
    if path == "/api/test_telegram":
        try:
            result = tg_send(telegram_message("info", "Mensaje de prueba enviado correctamente desde NetWatch.", "test"))
            return {"ok": True, "message_id": result.get("result", {}).get("message_id")}
        except Exception as e: return {"ok": False, "error": str(e)}
    return {"ok": False}


def manage_profile(path, body):
    """CSRF/login are enforced by Handler, even when monitoring is paused."""
    if body.get("run_id") != RUN_ID:
        raise ValueError("La sesión del monitor cambió. Recarga el panel")
    with profile_mutation_lock:
        if path == "/api/profiles/forget":
            if body.get('confirmed') is not True:
                raise ValueError('Confirma que deseas olvidar esta red y conservar su historial')
            profile = body.get('profile_id')
            config, backup = forget(IDENTITY_FILE, profile, body.get('previous_label'))
            with lock:
                sync_profiles(config)
                if ACTIVE_NETWORK == profile or LINK.get('candidate') == profile:
                    _pause_link('Red olvidada. Asocia la conexión de nuevo para monitorear.', LINK.get('observed'))
        elif path == "/api/profiles/rename":
            profile = body.get("profile_id")
            with lock:
                if profile not in NETWORKS or body.get("previous_label") != network_label(profile):
                    raise ValueError("El perfil cambió. Vuelve a abrir el formulario")
            config, backup = rename(IDENTITY_FILE, profile, body.get("label"))
        else:
            observed = collect_link()
            expected = body.get("link_fingerprint")
            if not observed.get("valid") or not expected or fingerprint(observed) != expected:
                refresh_link()
                raise ValueError("La conexión cambió o no se pudo verificar. Vuelve a abrir el formulario")
            # A second independent observation closes stale preview/enrollment races.
            confirmed = collect_link()
            if fingerprint(confirmed) != expected or not confirmed.get("valid"):
                refresh_link()
                raise ValueError("La conexión cambió durante la identificación. Vuelve a intentarlo")
            if path == "/api/profiles/register":
                config, profile, backup = register(IDENTITY_FILE, body.get("label"), confirmed)
            elif path == "/api/profiles/associate":
                profile = body.get("profile_id")
                config, backup = enroll(IDENTITY_FILE, profile, confirmed)
            else:
                raise ValueError("Operación de redes desconocida")
        sync_profiles(config)
        # Profile metadata stays separate from inventories. No deletion/rename of scopes.
        return {"ok":True,"profile_id":profile,"network_profiles":profile_list(),
                "backup_created":bool(backup)}


def archived_records():
    """Catalogo de solo lectura por perfil. Nunca adivina una red por su IP."""
    with lock:
        metadata = copy.deepcopy(PROFILE_CONFIG['profiles'])
        inventories = copy.deepcopy(NETWORK_DB)
        orphans = copy.deepcopy(ORPHAN_INVENTORIES)
    groups = {name: {'id': name, 'label': profile['label'],
                     'forgotten': bool(profile.get('forgotten')), 'records': {}}
              for name, profile in metadata.items()}
    unknown = '__unassigned__'
    groups[unknown] = {'id': unknown, 'label': 'Sin asignar', 'forgotten': False, 'records': {}}
    errors = []

    def owner(scope):
        if not isinstance(scope, str): return unknown
        if scope.startswith('profile:'):
            candidate = scope[len('profile:'):]
            return candidate if candidate in metadata else unknown
        # Una etiqueta antigua explicita permite agrupar para consulta, pero
        # no acredita identidad fisica ni se incorpora al inventario activo.
        candidate = scope.split('|', 1)[0]
        return candidate if candidate in metadata else unknown

    def number(value):
        try:
            value = float(value)
            return value if 0 < value < 10**12 else 0
        except (ValueError, TypeError): return 0

    def add(profile, mac, value, origin, scope=None, verified=False):
        if not isinstance(mac, str): return
        mac = mac.lower()
        parts = mac.split(':')
        try:
            if len(parts) != 6 or any(len(p) != 2 or not 0 <= int(p, 16) <= 255 for p in parts): return
        except ValueError: return
        value = value if isinstance(value, dict) else {'ip': value}
        first = number(value.get('first', value.get('first_seen')))
        last = number(value.get('last', value.get('last_seen')))
        records = groups[profile]['records']
        previous = records.get(mac)
        if previous is None:
            previous = records[mac] = {'mac': mac, 'ip': '', 'name': '', 'trusted': False,
                                      'first': None, 'last': None, 'ports': [], 'ports_at': None,
                                      'scopes': [], 'origins': [], 'verified_profile': False, 'legacy_sources': False,
                                      '_priority': (-1, -1)}
        priority = (int(verified), last)
        if priority >= previous['_priority'] and any(key in value for key in ('ip','name','ports')):
            for key in ('ip', 'name'):
                if value.get(key): previous[key] = str(value[key])
            if 'trusted' in value: previous['trusted'] = bool(value['trusted'])
            if isinstance(value.get('ports'), list):
                previous['ports'] = [p for p in value['ports'] if type(p) is int and 1 <= p <= 65535]
                previous['ports_at'] = value.get('ports_at')
            previous['_priority'] = priority
        if first: previous['first'] = min(previous['first'] or first, first)
        if last: previous['last'] = max(previous['last'] or last, last)
        previous['verified_profile'] = previous['verified_profile'] or verified
        previous['legacy_sources'] = previous['legacy_sources'] or not verified
        if origin not in previous['origins']: previous['origins'].append(origin)
        if scope and scope not in previous['scopes']: previous['scopes'].append(scope)

    for name, records in inventories.items():
        if name in groups:
            for mac, value in records.items(): add(name, mac, value, 'Inventario del perfil', verified=True)
    for scope, records in orphans.items():
        if isinstance(records, dict):
            for mac, value in records.items(): add(owner(scope), mac, value, 'Inventario anterior')
    for filename in ('network_profiles.json', 'devices.json', 'known_devices.json'):
        if not os.path.exists(P(filename)): continue
        try:
            with open(P(filename), encoding='utf-8') as handle: data = json.load(handle)
            sources = data.get('networks', {}) if filename == 'network_profiles.json' and isinstance(data, dict) else {'': data}
            if not isinstance(sources, dict): raise ValueError('Formato no reconocido')
            for name, records in sources.items():
                if isinstance(records, dict):
                    profile = name if filename == 'network_profiles.json' and name in metadata else unknown
                    for mac, value in records.items(): add(profile, mac, value, 'Clasificacion anterior' if profile != unknown else 'Origen sin confirmar')
        except (OSError, ValueError, TypeError) as error:
            errors.append(filename + ': ' + str(error))
    if os.path.exists(PORT_ALERTS_DB):
        connection = sqlite3.connect('file:' + urllib.parse.quote(os.path.abspath(PORT_ALERTS_DB)) + '?mode=ro', uri=True, timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if 'feature_devices' in tables:
                for row in connection.execute('SELECT scope,mac,ip,name,first_seen,last_seen FROM feature_devices'):
                    scope = row['scope']; profile = owner(scope)
                    add(profile, row['mac'], dict(row), 'Historial del perfil' if scope == 'profile:' + profile else 'Clasificacion anterior', scope,
                        verified=scope == 'profile:' + profile and profile != unknown)
            for table in ('feature_history','feature_incidents','risk_devices','feature_settings_scoped','feature_watch','feature_conditions'):
                if table not in tables: continue
                for row in connection.execute('SELECT DISTINCT scope,mac FROM ' + table + ' WHERE scope IS NOT NULL'):
                    scope = row['scope']; profile = owner(scope)
                    add(profile, row['mac'], {}, 'Historial del perfil' if scope == 'profile:' + profile else 'Clasificacion anterior', scope,
                        verified=scope == 'profile:' + profile and profile != unknown)
        except sqlite3.DatabaseError as error: errors.append(str(error))
        finally: connection.close()
    result = []
    for group in groups.values():
        devices = []
        for item in group.pop('records').values():
            item.pop('_priority', None)
            vendor, private, kind = describe(item['mac'])
            item.update(vendor=vendor, private=private, kind=kind, online=False, gw=False,
                        risky_ports=[p for p in item['ports'] if p in RISKY_PORTS], ports_unknown=[], presence_pct=0)
            devices.append(item)
        devices.sort(key=lambda d: (-(d.get('last') or 0), d['mac']))
        group.update(devices=devices, count=len(devices), needs_review=any(d['legacy_sources'] for d in devices))
        if group['id'] != unknown or devices: result.append(group)
    return {'profiles': result, 'errors': errors}


def archive_device_record(profile, mac, before=None):
    """Combina las fuentes del dispositivo dentro del perfil seleccionado."""
    catalog = archived_records()
    group = next((g for g in catalog['profiles'] if g['id'] == profile), None)
    device = next((d for d in group['devices'] if d['mac'] == mac), None) if group else None
    if device is None: raise ValueError('El dispositivo no pertenece a este historial')
    if before is not None and (type(before) is not int or before < 1):
        raise ValueError('Cursor de historial no valido')
    events, incidents = [], []
    scopes = device.get('scopes', [])
    if scopes and os.path.exists(PORT_ALERTS_DB):
        connection = sqlite3.connect('file:' + urllib.parse.quote(os.path.abspath(PORT_ALERTS_DB)) + '?mode=ro', uri=True, timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            marks = ','.join('?' for _ in scopes)
            args = [mac, *scopes]
            if 'feature_history' in tables:
                query = 'SELECT * FROM feature_history WHERE mac=? AND scope IN (' + marks + ')'
                if before is not None: query += ' AND id<?'; args.append(before)
                events = [dict(row) for row in connection.execute(query + ' ORDER BY id DESC LIMIT 101', args)]
                for event in events:
                    try: event['details'] = json.loads(event['details'])
                    except (ValueError, TypeError): pass
            if before is None and 'feature_incidents' in tables:
                incidents = [dict(row) for row in connection.execute('SELECT * FROM feature_incidents WHERE mac=? AND scope IN (' + marks + ') ORDER BY created_at DESC LIMIT 100', [mac, *scopes])]
        finally: connection.close()
    more = len(events) > 100
    events = events[:100]
    return {'device': device, 'incidents': incidents, 'history': events,
            'next_before': events[-1]['id'] if more else None, 'profile_id': profile}




def post(path, b):
    if path in ("/api/profiles/register","/api/profiles/associate","/api/profiles/rename","/api/profiles/forget"):
        return manage_profile(path,b)
    if path in ("/api/block", "/api/network"):
        raise ValueError("Operación retirada del monitor")
    if path == "/api/daily_summary":
        return _post_current(path,b)
    with lock:
        token = operation_token()
        if (not token_current(token) or b.get("network") != ACTIVE_NETWORK
                or type(b.get("epoch")) is not int or b["epoch"] != SESSION_EPOCH
                or b.get("run_id") != RUN_ID):
            raise ValueError("La red o la sesión cambió. Actualiza el panel antes de continuar")
    if not validate_operation(token):
        raise ValueError("El enlace cambió. Espera su identificación")
    if path == "/api/test_telegram":
        with lock:
            if not token_current(token): raise ValueError("La red cambió durante la solicitud")
            text = telegram_message("info", "Mensaje de prueba enviado correctamente desde NetWatch.", "test")
        try:
            result = tg_send(text)
            return {"ok":True,"message_id":result.get("result",{}).get("message_id")}
        except Exception as error:
            return {"ok":False,"error":str(error)}
    with lock:
        if not token_current(token): raise ValueError("La red cambió durante la solicitud")
        return _post_current(path,b)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, data, ctype, extra=None, status=200):
        self.send_response(status); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(data)
    def json(self, value, status=200, extra=None):
        self.send(json.dumps(value, ensure_ascii=False).encode(), "application/json; charset=utf-8", extra, status)
    def valid_host(self):
        try:
            parsed = urllib.parse.urlsplit("//" + self.headers.get("Host", ""))
            host = (parsed.hostname or "").lower().rstrip(".")
            if parsed.username or parsed.password:
                return False
            allowed = {"localhost", "127.0.0.1", "::1", socket.gethostname().lower(), socket.gethostname().lower() + ".local", str(state.get("own_ip", ""))}
            # The accepted socket proves the local address even if AP detection
            # is unavailable. This keeps the paused panel reachable for setup.
            allowed.add(str(self.connection.getsockname()[0]).lower())
            return host in allowed
        except ValueError:
            return False
    def same_origin(self):
        origin = self.headers.get("Origin")
        if not origin:
            return True
        try:
            parsed = urllib.parse.urlsplit(origin)
            authority = urllib.parse.urlsplit("//" + self.headers.get("Host", ""))
            return (parsed.scheme in ("http", "https") and not parsed.username and not parsed.password
                    and parsed.path in ("", "/") and not parsed.query and not parsed.fragment
                    and parsed.hostname == authority.hostname
                    and (parsed.port or (443 if parsed.scheme == "https" else 80)) == (authority.port or 80))
        except ValueError:
            return False
    def require_session(self, path):
        session = session_from_cookie(self.headers.get("Cookie"))
        if session is None:
            if path.startswith(("/api/", "/export/")):
                self.json({"ok": False, "error": "Inicia sesión para continuar"}, 401)
            else:
                self.send(b"", "text/plain", {"Location": "/login"}, 303)
        return session
    def do_GET(self):
        if not self.valid_host():
            self.json({"ok": False, "error": "Dirección del panel no permitida"}, 403)
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if path == "/api/bridge/status":
            if not bridge_authorized(self.headers.get("X-NetWatch-Bridge-Token", "")):
                self.json({"ok":False,"error":"El puente requiere un token válido"},401)
            else:
                self.json(bridge_status())
            return
        if path == "/login":
            self.send(LOGIN_PAGE.encode(), "text/html; charset=utf-8")
            return
        session = self.require_session(path)
        if session is None:
            return
        if path == "/api/state":
            query = urllib.parse.parse_qs(parsed.query)
            network = query.get("network", [ACTIVE_NETWORK])[0]
            try:
                result = snapshot(network, force_history=query.get("history", ["0"])[0] == "1")
            except ValueError as error:
                self.json({"ok":False,"error":str(error)},400)
                return
            result["csrf"] = session["csrf"]
            self.json(result)
        elif path == "/api/archive":
            self.json(archived_records())
        elif path == "/api/archive/device":
            query = urllib.parse.parse_qs(parsed.query)
            try:
                before = query.get('before', [None])[0]
                self.json(archive_device_record(query.get('profile', [''])[0], query.get('mac', [''])[0],
                                                int(before) if before is not None else None))
            except (ValueError, TypeError, sqlite3.DatabaseError, OSError) as error:
                self.json({'ok': False, 'error': str(error)}, 400)
        elif path == "/api/device":
            try:
                query = urllib.parse.parse_qs(parsed.query)
                before = query.get("before", [None])[0]
                self.json(inspected_device(query.get("mac", [""])[0], before=int(before) if before else None, network=query.get("network", [ACTIVE_NETWORK])[0]))
            except (ValueError, TypeError) as error:
                self.json({"ok": False, "error": str(error)}, 400)
        elif path == "/export/devices.csv":
            query = urllib.parse.parse_qs(parsed.query)
            s = snapshot(query.get("network", [ACTIVE_NETWORK])[0])
            self.send(csv_bytes(["nombre", "ip", "mac", "fabricante", "confiable", "en_linea"],
                [[d["name"], d["ip"], d["mac"], d["vendor"], d["trusted"], d["online"]] for d in s["devices"]]),
                "text/csv; charset=utf-8", {"Content-Disposition": "attachment; filename=dispositivos.csv"})
        elif path == "/export/alerts.csv":
            query = urllib.parse.parse_qs(parsed.query)
            selected_alerts = snapshot(query.get("network",[None])[0])["alerts"]
            self.send(csv_bytes(["hora", "nivel", "tipo", "mensaje"], [[a["t"], a["level"], a["kind"], a["msg"]] for a in selected_alerts]),
                "text/csv; charset=utf-8", {"Content-Disposition": "attachment; filename=alertas.csv"})
        elif path == "/":
            self.send(PAGE.encode(), "text/html; charset=utf-8")
        else:
            self.json({"ok": False, "error": "Ruta no encontrada"}, 404)
    def do_POST(self):
        # Consume a bounded body before any early rejection. Closing a socket
        # with unread POST bytes can reset it before the client reads the 401/403.
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length < 0 or length > 65536:
                self.json({"ok":False,"error":"Solicitud demasiado grande"},413)
                return
            previous_timeout = self.connection.gettimeout()
            try:
                self.connection.settimeout(10)
                raw_body = self.rfile.read(length)
            finally:
                self.connection.settimeout(previous_timeout)
            if len(raw_body) != length:
                raise ValueError("Cuerpo incompleto")
        except (ValueError, OSError):
            self.json({"ok":False,"error":"Solicitud inválida o incompleta"},400)
            return
        if not self.valid_host() or not self.same_origin():
            self.json({"ok": False, "error": "Origen de la solicitud no permitido"}, 403)
            return
        path = urllib.parse.urlsplit(self.path).path
        if path != "/api/login":
            session = self.require_session(path)
            if session is None:
                return
            token = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(token.encode(), session["csrf"].encode()):
                self.json({"ok": False, "error": "La sesión de la solicitud no es válida. Recarga el panel."}, 403)
                return
        try:
            if self.headers.get_content_type() != "application/json":
                self.json({"ok": False, "error": "Se requiere contenido JSON"}, 415)
                return
            body = json.loads(raw_body or b"{}")
            if not isinstance(body, dict):
                raise ValueError("Se esperaba un objeto JSON")
        except (ValueError, UnicodeError):
            self.json({"ok": False, "error": "Solicitud inválida"}, 400)
            return
        if path == "/api/login":
            address = self.client_address[0]
            if not reserve_login_attempt(address):
                self.json({"ok": False, "error": "Demasiados intentos. Espera un minuto."}, 429, {"Retry-After": "60"})
                return
            if not verify_credentials(body.get("username"), body.get("password")):
                self.json({"ok": False, "error": "Usuario o contraseña incorrectos"}, 401)
                return
            with auth_lock:
                AUTH_FAILURES.pop(address, None)
            token, _ = new_session()
            self.json({"ok": True}, extra={"Set-Cookie": f"nw_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_SECONDS}"})
        elif path == "/api/logout":
            cookies = SimpleCookie()
            cookies.load(self.headers.get("Cookie", ""))
            with auth_lock:
                AUTH_SESSIONS.pop(cookies["nw_session"].value, None)
            self.json({"ok": True}, extra={"Set-Cookie": "nw_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"})
        else:
            try:
                result = post(path, body)
                self.json(result, 200 if result.get("ok") else 400)
            except (ValueError, TypeError, KeyError) as error:
                self.json({"ok": False, "error": str(error)}, 400)
            except Exception:
                traceback.print_exc()
                self.json({"ok": False, "error": "No se pudo completar la operación"}, 500)

LOGIN_PAGE = r"""<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Acceso · NetWatch</title><style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b1020;color:#e8ecf5;font:16px system-ui;padding:24px}main{width:min(100%,400px);padding:32px;background:#121a2e;border:1px solid #243050;border-radius:18px}h1{margin-top:0}p{color:#aebbd4;line-height:1.5}label{display:block;margin:20px 0 7px}input,button{width:100%;font:inherit;border-radius:8px;padding:12px;color:#e8ecf5;border:1px solid #344568;background:#1b2744}button{margin-top:24px;background:#356bd9;cursor:pointer;font-weight:600}button:disabled{opacity:.6}#error{color:#ffb5b5;min-height:1.5em}small{color:#aebbd4}</style></head><body><main><h1>🛡️ NetWatch</h1><form id="login"><label for="username">Usuario</label><input id="username" name="username" autocomplete="username" required maxlength="100" autofocus><label for="password">Contraseña</label><input id="password" name="password" type="password" autocomplete="current-password" required maxlength="256"><button id="submit" type="submit">Entrar al panel</button><p id="error" role="alert" aria-live="polite"></p></form></main><script>
document.querySelector('#login').addEventListener('submit',async event=>{event.preventDefault();const button=document.querySelector('#submit'),error=document.querySelector('#error');button.disabled=true;error.textContent='';try{const response=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:document.querySelector('#username').value,password:document.querySelector('#password').value})});const result=await response.json();if(response.ok&&result.ok){location.replace('/');return}error.textContent=result.error||'No se pudo iniciar sesión'}catch(e){error.textContent='No se pudo conectar con NetWatch'}finally{button.disabled=false}});
</script></body></html>"""

PAGE = r"""<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NetWatch</title><style>
:root{--bg:#0b1020;--c:#121a2e;--l:#243050;--t:#e8ecf5;--m:#8a96b2;--ok:#2ecc8f;--warn:#ffb020;--crit:#ff4d5e;--info:#5ec2ff;--ac:#4f8cff}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(1200px 600px at 20% -10%,#16244a,var(--bg));color:var(--t);font-family:system-ui,sans-serif;padding:16px;max-width:1200px;margin:auto}
header{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:14px}.logo{font-size:1.4rem}.logo small{color:var(--m);margin-left:8px;font-size:.8rem}
.pill{padding:6px 14px;border-radius:99px;font-weight:700;font-size:.9rem;border:1px solid}.pill.ok{color:var(--ok);background:#2ecc8f22}.pill.warn{color:var(--warn);background:#ffb02022}.pill.crit{color:var(--crit);background:#ff4d5e22;animation:p 1s infinite}.pill.info{color:var(--info);background:#5ec2ff22}
@keyframes p{50%{opacity:.5}}.card{background:var(--c);border:1px solid var(--l);border-radius:14px;padding:14px;margin-bottom:12px}h3{margin:0 0 10px;font-size:.95rem;color:var(--m);font-weight:600;text-transform:uppercase;letter-spacing:.05em}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:12px}.kpis .card{margin:0}.kpi b{font-size:1.9rem;display:block}.kpi span{color:var(--m);font-size:.8rem}
.g2{display:grid;grid-template-columns:260px 1fr;gap:12px}@media(max-width:760px){.g2{grid-template-columns:1fr}}
.gauge{text-align:center}.gauge svg{width:170px}.gauge .n{font-size:2.2rem;font-weight:800}.bar{height:8px;background:var(--l);border-radius:9px;overflow:hidden}.bar i{display:block;height:100%;background:var(--ac)}
#map{width:100%;height:auto}.ln{stroke:#2e3d66;stroke-width:1}.ln.off{stroke-dasharray:3 4;opacity:.4}.nd circle{fill:#16213b;stroke-width:2}.nd.ok circle{stroke:var(--ok)}.nd.warn circle{stroke:var(--warn);fill:#ffb02033}.nd.off circle{stroke:#4a5578}.nd.hub circle{stroke:var(--ac);fill:#4f8cff33;stroke-width:3}.nd text{text-anchor:middle;font-size:13px}.nd.off{opacity:.5}
canvas{width:100%;height:170px}.lg{font-size:.75rem;margin-left:8px;text-transform:none;letter-spacing:0}
table{width:100%;border-collapse:collapse}td,th{padding:8px 6px;text-align:left;border-bottom:1px solid var(--l);font-size:.88rem}th{color:var(--m);font-weight:600}small{color:var(--m)}
.b{padding:2px 10px;border-radius:99px;font-size:.75rem;font-weight:700}.b.ok{background:#2ecc8f22;color:var(--ok)}.b.warn{background:#ffb02022;color:var(--warn)}.b.off{background:#4a557833;color:var(--m)}
button,input{background:#1b2744;color:var(--t);border:1px solid var(--l);border-radius:8px;padding:6px 10px;font:inherit;font-size:.82rem;cursor:pointer}button:hover{border-color:var(--ac)}input{cursor:text;min-width:160px}.chip.on{background:var(--ac)}
.tw{overflow-x:auto}.al{padding:8px 10px;border-left:3px solid var(--info);background:#ffffff08;margin-bottom:6px;border-radius:6px;font-size:.88rem}.al.warn{border-color:var(--warn)}.al.crit{border-color:var(--crit)}.al small{margin-right:8px}
a{color:var(--ac)}.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px}

button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible,a:focus-visible{outline:3px solid var(--info);outline-offset:3px}button:disabled{opacity:.55;cursor:wait}
textarea,select{background:#1b2744;color:var(--t);border:1px solid var(--l);border-radius:8px;padding:9px;font:inherit}textarea{display:block;width:100%;resize:vertical}input[type=checkbox]{min-width:0;width:18px;height:18px;accent-color:var(--ac)}label{font-size:.9rem}.field{display:grid;gap:7px;margin:15px 0}.hint{display:block;color:var(--m);font-size:.82rem;line-height:1.5}.notice{color:var(--info);min-height:1.4em;font-size:.88rem;white-space:pre-wrap}.notice.error{color:#ff969e}.primary{background:var(--ac);color:white;border-color:var(--ac)}
dialog{width:min(920px,calc(100vw - 24px));max-height:90vh;background:var(--bg);color:var(--t);border:1px solid #40547f;border-radius:16px;padding:0;box-shadow:0 24px 100px #000a}dialog::backdrop{background:#040814cc}.dialog-head{padding:18px 20px 12px;border-bottom:1px solid var(--l);position:sticky;top:0;background:var(--bg);z-index:2}.dialog-head h2{font-size:1.2rem;margin:0 0 5px}.dialog-head .row{justify-content:space-between;margin:0}.dialog-head small{display:block;margin-top:4px}.dialog-body{padding:18px 20px}.tabs{display:flex;gap:7px;flex-wrap:wrap;padding:12px 20px 0}.tabs button[aria-selected=true]{background:#2e4d88;border-color:var(--ac)}.device-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.device-grid div{background:#ffffff06;padding:12px;border-radius:9px;overflow-wrap:anywhere}.device-grid dt{font-size:.8rem;color:var(--m);margin-bottom:5px}.device-grid dd{margin:0;font-size:.95rem}.incident{border:1px solid var(--l);padding:12px;border-radius:10px;margin-bottom:12px}.incident summary{cursor:pointer;line-height:1.6}.incident form{margin-top:12px}.history-entry{border-left:3px solid var(--l);padding:0 0 18px 14px}.history-entry p{margin:5px 0;line-height:1.5;overflow-wrap:anywhere}.history-entry pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:.8rem;color:var(--m);margin:8px 0}.history-entry time{font-size:.78rem;color:var(--m)}.inspector-actions{border-top:1px solid var(--l);padding-top:14px;margin-top:18px}.overview{display:flex;gap:18px;flex-wrap:wrap;color:var(--m);font-size:.86rem;margin-bottom:14px}.overview strong{color:var(--t)}.settings-box{padding-top:12px}.settings-box summary{cursor:pointer;font-weight:600}.settings-box form{margin-top:14px}.empty{padding:24px 12px;color:var(--m);text-align:center;background:#ffffff04;border-radius:10px}.pane-title{font-size:1rem;margin:0 0 10px}.wrap{overflow-wrap:anywhere}@media(max-width:600px){.device-grid{grid-template-columns:1fr}.dialog-head{padding:15px}.dialog-body{padding:15px}.tabs{padding:10px 15px 0;gap:5px}.tabs button{padding:8px}.inspector-actions button{flex:1 1 auto}.history-entry pre{font-size:.72rem}}

.devices-heading{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:10px}.devices-heading h3{margin:0}.devices-heading button{min-height:44px}#devicesSummary{margin:0 0 12px}
.danger{color:#ffadb5;border-color:#b94f62}.history-list{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:8px;margin:15px 0;max-height:300px;overflow:auto}.history-device{text-align:left;display:grid;gap:4px;padding:12px}.history-device small{overflow-wrap:anywhere}#archiveMap{display:block;width:100%;max-height:430px}.history-node{cursor:pointer}.history-node circle{stroke:#79a9d1;fill:#172b49}.history-node:focus circle{stroke:#fff;stroke-width:4}.history-review{padding:12px;border-left:3px solid var(--warn);background:#ffb02014;font-size:.9rem}#archiveSearch{width:100%;margin-top:7px}#archiveDetail:not(:empty){padding:16px;border:1px solid var(--l);border-radius:12px;margin-top:16px}
[hidden]{display:none!important}
</style>
<header><div class="logo">🛡️ <b>NetWatch</b><small id="site"></small></div><div><span id="pill" class="pill info">Cargando…</span> <small id="up"></small> <button id="logout" type="button">Cerrar sesión</button></div></header>
<div class="card"><div class="row"><label for="networkSelect"><b>Red para consultar:</b></label><select id="networkSelect"><option value="ZTE">ZTE</option><option value="DOCENTES">DOCENTES</option></select><button id="registerNetwork" type="button">+ Registrar red</button><button id="renameNetwork" type="button">Renombrar perfil</button><button id="forgetNetwork" type="button">Olvidar red</button><button id="archiveOpen" type="button">Historial por red</button><span id="networkHint" class="hint" role="status" aria-live="polite"></span></div><p id="reviewHint" class="hint" hidden></p></div>
<div id="netMsg" class="notice" role="status" aria-live="polite"></div>
<div id="learn" class="card" hidden></div>

<section class="kpis"><div class="card kpi"><b id="k1">-</b><span>Dispositivos en línea</span></div><div class="card kpi"><b id="k2">-</b><span>Sin confianza</span></div><div class="card kpi"><b id="k3">-</b><span>Alertas (24 h)</span></div><div class="card kpi"><b id="k4">-</b><span>Latencia router (ms)</span></div><div class="card kpi"><b id="k5">-</b><span>Latencia internet (ms)</span></div></section>
<section class="g2"><div class="card gauge"><h3>Salud de la red</h3><svg viewBox="0 0 140 140"><circle cx="70" cy="70" r="56" fill="none" stroke="#243050" stroke-width="12"/><circle id="gc" cx="70" cy="70" r="56" fill="none" stroke="#2ecc8f" stroke-width="12" stroke-linecap="round" stroke-dasharray="351.9" stroke-dashoffset="351.9" transform="rotate(-90 70 70)" style="transition:all .8s"/></svg><div class="n" id="gn" style="margin-top:-105px;margin-bottom:70px">--</div><div id="gl" style="color:var(--m)"></div></div>
<div class="card"><h3 id="mapTitle">Mapa de red</h3><p id="mapStatus" class="hint" role="status" aria-live="polite">Esperando los dispositivos de la red…</p><svg id="map" viewBox="0 0 600 380" role="img" aria-labelledby="mapTitle" aria-describedby="mapStatus"></svg></div></section>
<section class="g2">
<div class="card"><h3>Velocidad de internet</h3><div class="gauge"><svg viewBox="0 0 140 140"><circle cx="70" cy="70" r="56" fill="none" stroke="#243050" stroke-width="12"/><circle id="sc" cx="70" cy="70" r="56" fill="none" stroke="#4f8cff" stroke-width="12" stroke-linecap="round" stroke-dasharray="351.9" stroke-dashoffset="351.9" transform="rotate(-90 70 70)" style="transition:all .8s"/></svg><div class="n" id="sn" style="margin-top:-105px;margin-bottom:70px">--</div><div id="sl" style="color:var(--m)">Mbps de descarga</div><button id="sbtn" onclick="speedtest()" style="margin-top:8px">Probar ahora</button></div></div>
<div class="card"><h3>Dispositivos mas activos</h3><div id="top"></div></div>
</section>
<div class="card"><h3>Latencia (ms)<span class="lg" style="color:#4f8cff">● router</span><span class="lg" style="color:#ffb020">● internet</span><span class="lg" style="color:#ff4d5e">| sin respuesta</span></h3><canvas id="ch"></canvas></div>
<div class="card" id="devicesSection"><div class="devices-heading"><h3 id="devicesTitle">Dispositivos detectados</h3><button id="devicesToggle" type="button" aria-expanded="false" aria-controls="devicesPanel">Ver dispositivos</button></div>
<p id="devicesSummary" class="hint">Cargando dispositivos…</p><div id="overview" class="overview"></div>
<div id="devicesPanel" role="region" aria-labelledby="devicesTitle" hidden><div class="row"><input id="q" aria-label="Buscar dispositivos" placeholder="Buscar nombre, IP, MAC…"><button class="chip on" data-f="all">Todos</button><button class="chip" data-f="on">En línea</button><button class="chip" data-f="new">Sin confianza</button><button class="chip" data-f="off">Offline</button></div>
<div class="tw"><table><thead><tr><th>Dispositivo</th><th>IP</th><th>MAC</th><th>Visto</th><th>Puertos</th><th>Estado</th><th></th></tr></thead><tbody id="tb"></tbody></table></div></div></div>
<div class="card"><h3>Alertas</h3><div id="al"></div></div>
<div class="card"><h3>Herramientas</h3><div class="row"><b>Demo:</b><button onclick="post('/api/demo',{kind:'new'})">Simular dispositivo nuevo</button><button onclick="post('/api/demo',{kind:'anomaly'})">Simular anomalía</button><button onclick="post('/api/demo',{kind:'arp'})">Simular ARP spoofing</button></div>
<div class="row"><b>Reportes:</b><a id="devicesExport" href="/export/devices.csv?network=ZTE">Dispositivos (CSV)</a><a id="alertsExport" href="/export/alerts.csv?network=ZTE">Alertas (CSV)</a></div>
<div class="row"><b>Telegram:</b><span id="tg"></span><button onclick="tgtest()">Enviar prueba</button></div>

<details class="settings-box"><summary>Resumen diario por Telegram</summary>
<form id="dailyForm"><div class="row"><label class="row"><input id="dailyEnabled" type="checkbox"> Enviar un resumen cada día</label><label for="dailyHour">Hora local del Arduino</label><input id="dailyHour" type="time" value="20:00" required style="min-width:110px"><button class="primary" type="submit">Guardar resumen</button></div><small id="dailyLast">Todavía no se ha preparado un resumen.</small><div id="dailyMsg" class="notice" role="status" aria-live="polite"></div></form></details>
</div>

<dialog id="networkDialog" aria-labelledby="networkTitle"><div class="dialog-head"><div class="row"><h2 id="networkTitle">Registrar red</h2><button id="networkClose" type="button">Cerrar ✕</button></div></div><div class="dialog-body">
<form id="networkForm"><p class="hint" id="networkExplanation">Conecta el Arduino a la red que deseas registrar. Se guarda la identidad detectada, sin cambiar la conexión.</p>
<div id="connectionPreview" class="card wrap"></div>
<div class="field" id="networkModeField"><label for="networkMode">Guardar como</label><select id="networkMode"><option value="new">Nueva red</option><option value="existing">Asociar a un perfil existente</option></select></div>
<div class="field" id="existingProfileField" hidden><label for="existingProfile">Perfil que corresponde a esta conexión</label><select id="existingProfile"></select><small>Solo asocia si has confirmado que esta conexión pertenece al perfil elegido.</small></div>
<div class="field" id="profileNameField"><label for="profileName">Nombre personalizado</label><input id="profileName" maxlength="100" autocomplete="off" required placeholder="Por ejemplo: Laboratorio"></div>
<label class="row" id="associationConfirm" hidden><input id="associationChecked" type="checkbox"> Confirmo que la conexión mostrada pertenece a este perfil.</label>
<p class="hint" id="renameNotice" hidden>Solo cambia el nombre visible. El identificador y todos los datos del perfil se conservan.</p>
<button class="primary" id="networkSave" type="submit">Guardar red</button><div id="networkFormMsg" class="notice" role="status" aria-live="polite"></div></form></div></dialog>
<dialog id="forgetDialog" aria-labelledby="forgetTitle"><div class="dialog-head"><h2 id="forgetTitle">Olvidar red</h2></div><div class="dialog-body"><p>Se olvidará el reconocimiento automático de <b id="forgetLabel"></b>.</p><p>El mapa guardado, los dispositivos y sus eventos se conservarán en Historial por red. Si es la conexión activa, el monitoreo quedará en pausa hasta asociarla de nuevo. La conexión Wi-Fi del Arduino no se modifica.</p><div class="row"><button id="forgetCancel" type="button">Cancelar</button><button id="forgetConfirm" type="button" class="danger">Olvidar y conservar historial</button></div><div id="forgetMsg" class="notice" role="status"></div></div></dialog>
<dialog id="archiveDialog" aria-labelledby="archiveTitle"><div class="dialog-head"><div class="row"><h2 id="archiveTitle">Historial por red</h2><button id="archiveClose" type="button">Cerrar ✕</button></div><small>Mapa de dispositivos guardados. Su posición es una representación del inventario; no indica el cableado real ni disponibilidad actual.</small></div><div class="dialog-body"><div class="row"><label for="archiveSource">Perfil de red</label><select id="archiveSource"></select><button id="archiveUse" type="button">Ver en el panel</button><button id="archiveRestore" type="button" hidden>Volver a asociar</button></div><p id="archiveSummary" class="hint"></p><p id="archiveReview" class="history-review" hidden></p><svg id="archiveMap" viewBox="0 0 600 400" role="group" aria-label="Mapa histórico de dispositivos"></svg><label for="archiveSearch">Buscar en este perfil</label><input id="archiveSearch" placeholder="Nombre, fabricante, IP o MAC"><div id="archiveList" class="history-list"></div><div id="archiveDetail" class="wrap" aria-live="polite"></div><button id="archiveMore" type="button" hidden>Cargar eventos anteriores</button><div id="archiveMsg" class="notice" role="status"></div></div></dialog>
<dialog id="inspector" aria-labelledby="inspectTitle">
<div class="dialog-head"><div class="row"><h2 id="inspectTitle">Inspeccionar dispositivo</h2><div class="row"><button id="inspectRefresh" type="button">Actualizar</button><button id="inspectClose" type="button" aria-label="Cerrar inspección">Cerrar ✕</button></div></div><small id="inspectMeta" class="wrap"></small></div>
<div class="tabs" role="tablist" aria-label="Secciones del dispositivo">
<button type="button" role="tab" id="tab-info" aria-controls="pane-info" aria-selected="true" data-pane="info">Información</button>
<button type="button" role="tab" id="tab-ports" aria-controls="pane-ports" aria-selected="false" tabindex="-1" data-pane="ports">Puertos esperados</button>
<button type="button" role="tab" id="tab-watch" aria-controls="pane-watch" aria-selected="false" tabindex="-1" data-pane="watch">Vigilancia</button>
<button type="button" role="tab" id="tab-incidents" aria-controls="pane-incidents" aria-selected="false" tabindex="-1" data-pane="incidents">Incidentes</button>
<button type="button" role="tab" id="tab-history" aria-controls="pane-history" aria-selected="false" tabindex="-1" data-pane="history">Historial</button>
</div>
<div class="dialog-body"><div id="inspectMsg" class="notice" role="status" aria-live="polite"></div>
<section id="pane-info" role="tabpanel" aria-labelledby="tab-info"><div id="deviceInfo"></div><div id="deviceActions" class="row inspector-actions"></div></section>
<section id="pane-ports" role="tabpanel" aria-labelledby="tab-ports" hidden><h3 class="pane-title">Servicios que esperas encontrar</h3><p class="hint">Activa un perfil para avisar si aparece un puerto que no esperabas o si uno esperado rechaza la conexión. Una falta de respuesta queda pendiente de comprobar.</p><form id="portsForm"><label class="row"><input type="checkbox" id="expectedEnabled"> Usar un perfil de puertos para este dispositivo</label><div class="field"><label for="expectedPorts">Puertos TCP esperados</label><textarea id="expectedPorts" rows="3" placeholder="Por ejemplo: 22, 80, 443" aria-describedby="portsHint"></textarea><span id="portsHint" class="hint">Separa los números con comas o espacios. Puedes guardar hasta 64 puertos, entre 1 y 65535. Una lista vacía permite avisar ante cualquier puerto abierto de los examinados.</span></div><div class="row"><button id="useDetectedPorts" type="button">Usar puertos detectados</button><button class="primary" type="submit">Guardar perfil</button></div><div id="portsMsg" class="notice" role="status" aria-live="polite"></div></form></section>
<section id="pane-watch" role="tabpanel" aria-labelledby="tab-watch" hidden><h3 class="pane-title">Vigilar la disponibilidad</h3><p class="hint">Recibe un aviso si este equipo deja de responder varias veces seguidas y otro cuando se recupere. La vigilancia utiliza comprobaciones de conexión, además de la lista de dispositivos. Se comprueba aproximadamente cada minuto, según la carga del monitor.</p><div id="watchStatus" class="card" aria-live="polite">Disponibilidad todavía sin confirmar.</div><form id="watchForm"><label class="row"><input id="watchEnabled" type="checkbox"> Vigilar este dispositivo</label><div class="field"><label for="watchFailures">Fallos consecutivos antes de avisar</label><select id="watchFailures"><option value="2">2 comprobaciones</option><option value="3" selected>3 comprobaciones</option><option value="4">4 comprobaciones</option><option value="5">5 comprobaciones</option><option value="6">6 comprobaciones</option><option value="7">7 comprobaciones</option><option value="8">8 comprobaciones</option><option value="9">9 comprobaciones</option><option value="10">10 comprobaciones</option></select><span class="hint">El tiempo de aviso depende de la frecuencia de las comprobaciones. Los resultados desconocidos no se cuentan como una caída confirmada.</span></div><button class="primary" type="submit">Guardar vigilancia</button><div id="watchMsg" class="notice" role="status" aria-live="polite"></div></form></section>
<section id="pane-incidents" role="tabpanel" aria-labelledby="tab-incidents" hidden><h3 class="pane-title">Seguimiento de este dispositivo</h3><p class="hint">Marca un incidente como revisado para registrar que lo viste, o como resuelto e indica qué hiciste. Un problema que reaparece puede generar un nuevo incidente.</p><div id="incidentList"></div></section>
<section id="pane-history" role="tabpanel" aria-labelledby="tab-history" hidden><h3 class="pane-title">Historial individual</h3><p class="hint">Solo se muestran eventos de este dispositivo en la red seleccionada. La búsqueda se aplica a los eventos que ya se han cargado.</p><div class="row"><input id="historySearch" aria-label="Buscar en el historial del dispositivo" placeholder="Buscar en este historial…"><span id="historyCount" class="hint"></span></div><div id="deviceHistory"></div><button id="moreHistory" type="button" hidden>Cargar eventos anteriores</button></section>
</div></dialog>

<script>
const $=s=>document.querySelector(s),E=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const ST=[['Red segura','ok'],['Comportamiento anormal','warn'],['Dispositivo nuevo','warn'],['Alerta crítica','crit'],['Aprendiendo','info']];
const IC={phone:'📱',pc:'💻',router:'📡',iot:'🔧',tv:'📺',camera:'📷',printer:'🖨️',private:'🔒',unknown:'❓'};
let S=null,flt='all',stateRequest=0,selectedNetwork='ZTE',historyPinned=false,networkReady=false,stateLoading=false,reloadPending=false,lastActiveNetwork,lastMonitorRun;
async function api(p,options={}){
const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),20000);
try{const response=await fetch(p,{credentials:'same-origin',cache:'no-store',...options,signal:controller.signal});
if(response.status===401){location.reload();throw new Error('Tu sesión terminó. Vuelve a iniciar sesión.')}
let result;try{result=await response.json()}catch(error){throw new Error('El monitor devolvió una respuesta que no se pudo leer.')}
if(response.status===403)throw new Error(result.error||'No se pudo verificar tu sesión. Actualiza la página e inténtalo de nuevo.');
if(!response.ok)throw new Error(result.error||'No se pudo completar la solicitud.');
return result;
}catch(error){if(controller.signal.aborted)throw new Error('NetWatch tardó demasiado en responder. Se reintentará automáticamente.');throw error}finally{clearTimeout(timer)}
}
async function post(p,b){
try{const result=await api(p,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':S?.csrf||''},body:JSON.stringify({...b,network:selectedNetwork,epoch:S?.session_epoch,run_id:S?.run_id})});if(p!='/api/logout')await load();return result}
catch(error){message('#netMsg',error.message,true);return {ok:false,error:error.message}}
}
async function tgtest(){const r=await post('/api/test_telegram');alert(r.ok?'Mensaje enviado a Telegram':'No se pudo enviar: '+(r.error||'configura config.json'))}
async function load(){
if(stateLoading){reloadPending=true;return}
stateLoading=true;const request=++stateRequest,network=selectedNetwork;
try{const state=await api('/api/state?network='+encodeURIComponent(network)+(historyPinned?'&history=1':''));
if(request!==stateRequest||network!==selectedNetwork)return;
if(state.network!==network)throw new Error('La respuesta corresponde a otra red. Se actualizará automáticamente.');
const active=state.link_status?.ready&&(state.networks||['ZTE','DOCENTES']).includes(state.active_network)?state.active_network:null;
const changed=lastActiveNetwork!==undefined&&active!==lastActiveNetwork,restarted=lastMonitorRun!==undefined&&state.run_id!==lastMonitorRun,follow=!networkReady||changed||restarted;
lastActiveNetwork=active;lastMonitorRun=state.run_id;networkReady=true;
if(!historyPinned&&follow&&active&&active!==network){selectedNetwork=active;stateRequest++;invalidateInspection();S=null;clearNetworkView('Cargando los dispositivos de la nueva red…');reloadPending=true;return}
if(S&&(S.session_epoch!==state.session_epoch||S.run_id!==state.run_id))invalidateInspection();
S=state;draw();message('#netMsg','');
}catch(e){if(request!==stateRequest||network!==selectedNetwork)return;invalidateInspection();S=null;clearNetworkView('Sin conexión con el monitor. Esperando datos actualizados…');$('#pill').textContent='Sin conexión';$('#pill').className='pill crit';message('#netMsg',e.message,true)}
finally{stateLoading=false;if(reloadPending){reloadPending=false;queueMicrotask(load)}}
}
const ago=t=>{if(t==null||!Number.isFinite(Number(t))||Number(t)<=0)return 'sin fecha guardada';const s=Math.max(0,Date.now()/1000-t);return s<60?'hace un momento':s<3600?'hace '+Math.floor(s/60)+' min':s<86400?'hace '+Math.floor(s/3600)+' h':'hace '+Math.floor(s/86400)+' d'};
const last=a=>{for(let i=a.length-1;i>=0;i--)if(a[i]!=null)return Math.round(a[i]);return '-'};
function draw(){if(!S || !Array.isArray(S.devices)) return;
const allProfiles=S.network_profiles||(S.networks||['ZTE','DOCENTES']).map(id=>({id,label:id}));const profiles=allProfiles.filter(p=>!p.forgotten);if(S.historical&&allProfiles.some(p=>p.id===selectedNetwork&&p.forgotten))profiles.push(allProfiles.find(p=>p.id===selectedNetwork));
const profileMarkup=profiles.map(p=>`<option value="${E(p.id)}">${E(p.label)}${p.forgotten?' (historial)':''}</option>`).join('');if($('#networkSelect').innerHTML!==profileMarkup)$('#networkSelect').innerHTML=profileMarkup;
$('#networkSelect').value=selectedNetwork;
const link=S.link_status||{},selectedLabel=S.network_label||selectedNetwork,activeLabel=S.active_network_label||S.active_network;
$('#registerNetwork').disabled=!link.observed?.valid;$('#renameNetwork').disabled=!S.network;$('#forgetNetwork').disabled=!S.network||!!allProfiles.find(p=>p.id===selectedNetwork)?.forgotten;
const legacy=Number(S.legacy_devices??S.review_pending?.legacy_devices??0);$('#reviewHint').hidden=!(legacy>0);$('#reviewHint').textContent=legacy+' registros anteriores conservados para revisión. Puedes consultarlos en Historial por red.';
for(const button of document.querySelectorAll('button[onclick]')){if((button.getAttribute('onclick')||'').includes('/api/demo')||(button.getAttribute('onclick')||'').includes('tgtest'))button.disabled=!!S.historical||!link.ready}

$('#networkHint').textContent=link.ready?(S.historical?'Consulta de '+selectedLabel+'. El Arduino supervisa '+activeLabel+' automáticamente.':'Selección automática: '+activeLabel+'.'):'Identificación pendiente; monitoreo en pausa: '+(link.reason||'No se ha identificado el enlace.');
if(link.ready&&!S.historical&&S.discovery_error)$('#networkHint').textContent+=' Escaneo aplazado: '+S.discovery_error+'. Los datos corresponden al ultimo escaneo completado.';
$('#devicesExport').href='/export/devices.csv?network='+encodeURIComponent(selectedNetwork);$('#alertsExport').href='/export/alerts.csv?network='+encodeURIComponent(selectedNetwork);
const [n,c]=!link.ready?['Red sin confirmar','warn']:S.historical?['Historial de '+selectedLabel,'info']:(ST[S.status]||['Esperando datos','info']);$('#pill').textContent=n;$('#pill').className='pill '+c;$('#site').textContent=selectedLabel+(S.net?' · '+S.net:'');
const u=S.uptime;$('#up').textContent='Activo '+(u>3600?Math.floor(u/3600)+' h ':'')+Math.floor(u%3600/60)+' min';

const L=$('#learn');L.hidden=!!S.historical||!S.learning;if(S.learning)L.innerHTML=`<b>Aprendiendo lo normal de tu red…</b> <small>${S.samples}/${S.train} muestras (se notifican dispositivos nuevos tras el primer escaneo)</small><div class="bar"><i style="width:${100*S.samples/S.train}%"></i></div>`;
const D=S.devices,now=Date.now()/1000;$('#k1').textContent=S.historical?'—':D.filter(d=>d.online).length;$('#k2').textContent=S.historical?'—':D.filter(d=>d.online&&!d.trusted).length;
$('#k3').textContent=S.historical?'—':(S.alerts||[]).filter(a=>!['info','demo'].includes(a.kind)&&a.ts>now-86400).length;
const g=(S.history||[]).map(h=>h.rtt_gw),w=(S.history||[]).map(h=>h.rtt_net);$('#k4').textContent=last(g);$('#k5').textContent=last(w);
const h=S.health,gc=$('#gc');gc.style.strokeDashoffset=351.9*(1-(h??0)/100);gc.style.stroke=h==null?'#5ec2ff':h>=75?'#2ecc8f':h>=50?'#ffb020':'#ff4d5e';
$('#gn').textContent=h??'--';$('#gl').textContent=h==null?(S.historical?'Sin medición en vivo':'Esperando medición…'):h>=90?'Excelente':h>=75?'Buena':h>=50?'Regular':'En riesgo';
map();chart($('#ch'),[{v:g,c:'#4f8cff'},{v:w,c:'#ffb020'}]);table();speed();renderTopDevices()
$('#al').innerHTML=(S.alerts||[]).slice(0,25).map(a=>`<div class="al ${a.level}"><small>${a.t}</small>${E(a.msg)}</div>`).join('')||'<small>Sin alertas</small>';
$('#tg').innerHTML=S.tg?'<span class="b ok">configurado</span>':'<span class="b off">no configurado (config.json)</span>';

drawExtras()}
function speed(){const sp=S.speed,mx=300,v=sp&&sp.mbps?Math.min(mx,sp.mbps):0;$('#sc').style.strokeDashoffset=351.9*(1-v/mx);
$('#sn').textContent=sp&&sp.mbps?sp.mbps:(sp&&sp.error?'--':'--');
$('#sl').textContent=S.speed_running?'Midiendo descarga desde la placa…':sp&&sp.error?'Error: '+sp.error:sp&&sp.mbps?'Mbps de descarga (estimada) · '+ago(sp.at):'Sin medir aun';
$('#sbtn').disabled=!!S.historical||!S.link_status?.ready||!!S.speed_running;$('#sbtn').textContent=S.speed_running?'Midiendo…':'Probar ahora'}
async function speedtest(){const r=await post('/api/speedtest');if(!r.ok&&r.error)alert(r.error)}
function renderTopDevices(){if(S.historical){$('#top').innerHTML='<small>Sin medición en vivo para esta red</small>';return}const R=S.devices.filter(d=>!d.gw).sort((a,b)=>b.presence_pct-a.presence_pct).slice(0,6);
$('#top').innerHTML=R.map(d=>`<div style="margin-bottom:8px"><div style="display:flex;justify-content:space-between;font-size:.85rem"><span>${IC[d.kind]} ${E(d.name||d.vendor||d.ip)}</span><span>${d.presence_pct}%</span></div><div class="bar"><i style="width:${d.presence_pct}%"></i></div></div>`).join('')||'<small>Sin datos todavia</small>'}
function clearNetworkDiagram(reason){$('#map').innerHTML='';$('#mapTitle').textContent='Mapa de red';$('#mapStatus').textContent=reason}
function clearNetworkView(reason){clearNetworkDiagram(reason);$('#tb').innerHTML='';$('#top').innerHTML='';$('#al').innerHTML='';$('#devicesSummary').textContent=reason;for(const id of ['k1','k2','k3','k4','k5'])$('#'+id).textContent='—';$('#learn').hidden=true;$('#sbtn').disabled=true;$('#registerNetwork').disabled=true;$('#renameNetwork').disabled=true;$('#forgetNetwork').disabled=true;chart($('#ch'),[{v:[],c:'#4f8cff'},{v:[],c:'#ffb020'}])}
function map(){
if(!S||S.network!==selectedNetwork){clearNetworkDiagram('Esperando los dispositivos de la red seleccionada…');return}
if(!S.historical&&(!S.link_status?.ready||!S.active_network)){clearNetworkDiagram('Red sin identificar. El diagrama se mostrará al confirmar una red registrada.');return}
if(!S.historical&&S.active_network!==S.network){clearNetworkDiagram('La red cambió. Esperando los dispositivos de la nueva conexión…');return}
const label=S.network_label||S.network,D=S.devices.filter(d=>!d.gw),cx=300,cy=190,R=[[12,150,100],[24,235,155],[48,285,180]];let i=0,P=[],h='';
$('#mapTitle').textContent='Mapa de red · '+label;$('#mapStatus').textContent=S.historical?'Consulta histórica de '+label+'. Solo dispositivos guardados en este perfil; sin comprobación en vivo.':'Solo dispositivos de '+label+'. '+S.devices.length+' registrados.';
if(S.historical&&S.historical_review)$('#mapStatus').textContent+=' Incluye clasificación anterior pendiente de revisión.';
for(const [cap,rx,ry] of R){const n=Math.min(cap,D.length-i);if(n<=0)break;for(let k=0;k<n;k++){const a=2*Math.PI*k/n-Math.PI/2;P.push([cx+rx*Math.cos(a),cy+ry*Math.sin(a),D[i+k]])}i+=n}
for(const [x,y,d] of P)h+=`<line x1="${cx}" y1="${cy}" x2="${x}" y2="${y}" class="ln ${d.online?'':'off'}"/>`;
for(const [x,y,d] of P){const c=!d.online?'off':d.trusted?'ok':'warn';h+=`<g class="nd ${c}"><title>${E(d.name||d.vendor||d.mac)} · ${E(d.ip)}</title><circle cx="${x}" cy="${y}" r="13">${c=='warn'?'<animate attributeName="r" values="13;18;13" dur="1.6s" repeatCount="indefinite"/>':''}</circle><text x="${x}" y="${y+5}">${IC[d.kind]}</text></g>`}
h+=`<g class="nd hub"><title>${E(label)}</title><circle cx="${cx}" cy="${cy}" r="24"/><text x="${cx}" y="${cy+7}" style="font-size:20px">📡</text></g><text x="${cx}" y="${cy+42}" style="fill:#8a96b2;font-size:11px;text-anchor:middle">${E(S.historical?'Perfil guardado':S.gw)}</text>`;$('#map').innerHTML=h}
function chart(cv,series){const r=devicePixelRatio||1,w=cv.clientWidth,H0=cv.clientHeight;cv.width=w*r;cv.height=H0*r;const x=cv.getContext('2d');x.scale(r,r);
const vals=series.flatMap(s=>s.v).filter(v=>v!=null),mx=Math.max(50,Math.ceil(Math.max(0,...vals)*1.2/10)*10),L=36,B=14,T=6,W=w-L-4,H=H0-B-T,n=series[0].v.length;
x.font='11px system-ui';x.lineWidth=1;for(let i=0;i<=4;i++){const y=T+H*i/4;x.strokeStyle='#243050';x.beginPath();x.moveTo(L,y);x.lineTo(L+W,y);x.stroke();x.fillStyle='#8a96b2';x.fillText(Math.round(mx*(1-i/4)),4,y+4)}
const X=i=>L+W*i/Math.max(1,n-1),Y=v=>T+H*(1-v/mx);
for(const s of series){x.strokeStyle=s.c;x.lineWidth=2;x.beginPath();let pen=false;s.v.forEach((v,i)=>{if(v==null){pen=false;return}pen?x.lineTo(X(i),Y(v)):x.moveTo(X(i),Y(v));pen=true});x.stroke();x.fillStyle='#ff4d5e';s.v.forEach((v,i)=>{if(v==null)x.fillRect(X(i)-1,T+H-8,2,8)})}}
function table(){const q=$('#q').value.toLowerCase();const R=S.devices.filter(d=>(flt=='all'||(flt=='on'&&d.online)||(flt=='new'&&!d.trusted)||(flt=='off'&&!d.online))&&`${d.name} ${d.vendor} ${d.ip} ${d.mac}`.toLowerCase().includes(q));
$('#tb').innerHTML=R.map(d=>{const c=!d.online?'off':d.trusted?'ok':'warn';
const ports=d.ports_at==null?'<small>Sin analizar</small>':
d.ports.length?`<span class="b ${d.risky_ports.length?'warn':'ok'}" title="Último análisis: ${new Date(d.ports_at*1000).toLocaleString()}">${d.risky_ports.length?'⚠ ':''}${d.ports.map(Number).join(', ')}</span>`:
'<small title="Sólo se revisan los puertos configurados">Sin abiertos confirmados</small>';
const portNote=((d.ports_unknown||[]).length?`<br><small>${d.ports_unknown.length} sin respuesta concluyente</small>`:'')+(d.ports_ip&&d.ports_ip!==d.ip?`<br><small>Último análisis: ${E(d.ports_ip)}</small>`:'');
const estado=`<span class="b ${S.historical?'off':c}">${S.historical?'Guardado':!d.online?'Offline':d.trusted?'Confiable':'Nuevo'}</span>`;
return `<tr><td>${IC[d.kind]} <b>${E(d.name||(d.gw?'Router':d.vendor)||'Dispositivo')}</b><br><small>${E(d.vendor||(d.private?'MAC privada (aleatoria)':'Fabricante desconocido'))}</small></td><td>${E(d.ip)}</td><td><small>${E(d.mac)}</small></td><td>${S.historical?'Última vez: '+ago(d.last):d.online?'en línea':ago(d.last)}</td><td>${ports}${portNote}</td><td>${estado}</td><td style="white-space:nowrap">
<button class="primary" data-a="inspect" data-m="${E(d.mac)}">Inspeccionar</button>
</td></tr>`}).join('')}
async function deviceAction(b){if(!S||S.network!==selectedNetwork)return;if(S.historical&&b.dataset.a!=='inspect'){alert('El historial es de solo lectura.');return}const m=b.dataset.m,version=inspectionRequest;
if(b.dataset.a==='inspect'){if(S.historical){await openHistory(selectedNetwork,m);return}await inspect(m);return}
if(b.dataset.a==='n'){const d=S.devices.find(x=>x.mac===m),v=prompt('Nombre del dispositivo',d?d.name:'');if(v!==null){const r=await post('/api/device',{mac:m,name:v});if(!currentInspection(m,version))return;if(!r.ok)message('#inspectMsg',r.error||'No se pudo guardar el nombre.',true);else await refreshInspection()}return}
if(b.dataset.a==='scan'){const r=await post('/api/scan_ports',{mac:m});if(!currentInspection(m,version))return;message('#inspectMsg',r.ok?'Análisis iniciado. Actualiza esta vista en unos segundos.':r.error||'No se pudo analizar.',!r.ok);return}
const r=await post('/api/device',{mac:m,trusted:b.dataset.v==='1'});if(!currentInspection(m,version))return;if(!r.ok)message('#inspectMsg',r.error||'No se pudo guardar.',true);else await refreshInspection();
}
$('#tb').onclick=e=>{const b=e.target.closest('button[data-a]');if(b)deviceAction(b)};
$('#deviceActions').onclick=e=>{const b=e.target.closest('button[data-a]');if(b)deviceAction(b)};
$('#networkSelect').onchange=()=>{historyPinned=false;selectedNetwork=$('#networkSelect').value;networkReady=true;stateRequest++;invalidateInspection();S=null;clearNetworkView('Cargando los dispositivos de la red seleccionada…');$('#pill').textContent='Cargando…';load()};
$('#devicesToggle').onclick=()=>{const panel=$('#devicesPanel'),button=$('#devicesToggle');panel.hidden=!panel.hidden;button.setAttribute('aria-expanded',String(!panel.hidden));button.textContent=panel.hidden?'Ver dispositivos':'Ocultar dispositivos'};
$('#q').oninput=()=>S&&table();document.querySelectorAll('.chip').forEach(b=>b.onclick=()=>{flt=b.dataset.f;document.querySelectorAll('.chip').forEach(x=>x.classList.toggle('on',x==b));S&&table()});

let inspectedMac=null,inspection=null,inspectionRequest=0,inspectionHistory=[],nextHistory=null,dailyInitialized=false,settingsBusy=false,incidentRequest=0,inspectionNetwork=null,inspectionEpoch=null,inspectionRun=null;
const dates=t=>{if(t==null||t==='')return 'Sin datos';const d=new Date(typeof t==='number'||/^\d+(\.\d+)?$/.test(String(t))?Number(t)*1000:t);return Number.isNaN(d.getTime())?'Sin datos':d.toLocaleString()};
const inspectionContext=()=>!!S&&inspectionNetwork===selectedNetwork&&inspectionEpoch===S.session_epoch&&inspectionRun===S.run_id;
const matchingInspectionResponse=data=>inspectionContext()&&(data.session_epoch==null||data.session_epoch===inspectionEpoch)&&(data.run_id==null||data.run_id===inspectionRun);
const currentInspection=(mac,version)=>mac===inspectedMac&&version===inspectionRequest&&inspection!==null&&inspectionContext();
function invalidateInspection(){inspectionRequest++;incidentRequest++;inspectedMac=null;inspection=null;inspectionHistory=[];nextHistory=null;inspectionNetwork=null;inspectionEpoch=null;inspectionRun=null;if($('#inspector').open)$('#inspector').close()}
function message(selector,text,error=false){const el=$(selector);el.textContent=text||'';el.classList.toggle('error',!!error)}
function drawExtras(){const total=S.devices.length,online=S.devices.filter(d=>d.online).length;$('#devicesSummary').textContent=`${total} ${total===1?'dispositivo registrado':'dispositivos registrados'} · ${S.historical?'consulta histórica, sin comprobación en vivo':online+' en línea · '+(total-online)+' offline'}`;const o=S.overview||{};$('#overview').innerHTML=`<span><strong>${Number(o.pending_incidents)||0}</strong> incidentes pendientes</span><span><strong>${Number(o.acknowledged_incidents)||0}</strong> revisados</span><span><strong>${Number(o.watching)||0}</strong> equipos vigilados</span>`;const daily=S.daily_summary||{};if(!dailyInitialized){$('#dailyEnabled').checked=!!daily.enabled;$('#dailyHour').value=daily.hour||'20:00';dailyInitialized=true}$('#dailyLast').textContent=daily.last_sent?'Último resumen programado: '+dates(daily.last_sent):'Todavía no se ha preparado un resumen.'}
function setPane(name,focus=false){const tabs=[...document.querySelectorAll('#inspector [role=tab]')];for(const b of tabs){const selected=b.dataset.pane===name;b.setAttribute('aria-selected',String(selected));b.tabIndex=selected?0:-1;$('#pane-'+b.dataset.pane).hidden=!selected;if(selected&&focus)b.focus()}}
document.querySelector('#inspector .tabs').onclick=e=>{const b=e.target.closest('button[data-pane]');if(b)setPane(b.dataset.pane)};
document.querySelector('#inspector .tabs').onkeydown=e=>{const tabs=[...document.querySelectorAll('#inspector [role=tab]')];const index=tabs.indexOf(document.activeElement);if(index<0)return;let next=index;if(e.key==='ArrowRight')next=(index+1)%tabs.length;else if(e.key==='ArrowLeft')next=(index+tabs.length-1)%tabs.length;else if(e.key==='Home')next=0;else if(e.key==='End')next=tabs.length-1;else return;e.preventDefault();setPane(tabs[next].dataset.pane,true)};
$('#inspectClose').onclick=()=>$('#inspector').close();
$('#inspector').addEventListener('close',invalidateInspection);
$('#inspectRefresh').onclick=()=>refreshInspection();
async function inspect(mac){if(!S||S.network!==selectedNetwork)return;inspectionNetwork=selectedNetwork;inspectionEpoch=S.session_epoch;inspectionRun=S.run_id;inspectionRequest++;incidentRequest++;inspectedMac=mac;inspection=null;inspectionHistory=[];nextHistory=null;$('#expectedEnabled').checked=false;$('#expectedPorts').value='';$('#watchEnabled').checked=false;$('#watchFailures').value='3';$('#watchStatus').textContent='Disponibilidad todavía sin confirmar.';$('#moreHistory').hidden=true;$('#historyCount').textContent='';$('#inspectTitle').textContent='Inspeccionar dispositivo';$('#inspectMeta').textContent=mac;$('#deviceInfo').innerHTML='';$('#deviceActions').innerHTML='';$('#incidentList').innerHTML='';$('#deviceHistory').innerHTML='';$('#historySearch').value='';for(const id of ['inspectMsg','portsMsg','watchMsg'])message('#'+id,'');setPane('info');if(!$('#inspector').open)$('#inspector').showModal();await refreshInspection()}
async function refreshInspection(){if(!inspectedMac||!inspectionContext())return;const request=++inspectionRequest,mac=inspectedMac,network=inspectionNetwork,epoch=inspectionEpoch,run=inspectionRun;message('#inspectMsg','Cargando dispositivo…');$('#inspectRefresh').disabled=true;try{const data=await api('/api/device?network='+encodeURIComponent(selectedNetwork)+'&mac='+encodeURIComponent(mac));if(request!==inspectionRequest||mac!==inspectedMac||network!==selectedNetwork||!inspectionContext()||(data.session_epoch!=null&&data.session_epoch!==epoch)||(data.run_id!=null&&data.run_id!==run))return;inspection=data;inspectionHistory=data.history||[];nextHistory=data.next_before??null;renderInspection();message('#inspectMsg','')}catch(error){if(request===inspectionRequest)message('#inspectMsg',error.message,true)}finally{if(request===inspectionRequest)$('#inspectRefresh').disabled=false}}
function renderInspection(){for(const form of ['portsForm','watchForm']){const el=$('#'+form);if(el){el.hidden=false;for(const field of el.querySelectorAll('input,textarea,select,button'))field.disabled=!!S.historical}}const d=inspection.device||{},settings=inspection.settings||{};$('#inspectTitle').textContent=d.name||d.vendor||'Dispositivo';$('#inspectMeta').textContent=(d.ip||'IP no disponible')+' · '+(d.mac||inspectedMac)+' · '+selectedNetwork;const rows=[['IP',d.ip],['MAC',d.mac||inspectedMac],['Fabricante',d.vendor||(d.private?'MAC privada; fabricante sin identificar':'Sin identificar')],['Estado',S.historical?'Registro guardado; sin comprobación en vivo en esta red':d.online?'En línea':'No visto en el último descubrimiento'],['Confianza',d.trusted?'Confiable':'Sin confirmar'],['Última detección',dates(d.last)],['Puertos TCP abiertos confirmados',(d.ports||[]).join(', ')||'Ninguno confirmado'],['Último análisis de puertos',dates(d.ports_at)]];$('#deviceInfo').innerHTML='<dl class="device-grid">'+rows.map(([label,value])=>`<div><dt>${E(label)}</dt><dd>${E(value||'Sin datos')}</dd></div>`).join('')+'</dl>'+((d.ports_unknown||[]).length?`<p class="hint">${Number(d.ports_unknown.length)} puertos no dieron una respuesta concluyente.</p>`:'')+(d.ports_ip&&d.ports_ip!==d.ip?`<p class="hint">El último análisis corresponde a la IP anterior ${E(d.ports_ip)}.</p>`:'');
const m=E(inspectedMac);$('#deviceActions').innerHTML=S.historical?'':`<button data-a="n" data-m="${m}">Cambiar nombre</button><button data-a="t" data-m="${m}" data-v="${d.trusted?0:1}">${d.trusted?'Quitar confianza':'Confiar'}</button><button data-a="scan" data-m="${m}" ${d.online?'':'disabled'}>Analizar puertos</button>`;$('#expectedEnabled').checked=!!settings.expected_enabled;$('#expectedPorts').value=(settings.expected_ports||[]).join(', ');$('#watchEnabled').checked=!!settings.watch_enabled;$('#watchFailures').value=String(settings.watch_failures||3);const watch=inspection.watch||{},watchLabel=S.historical?'Registro guardado; consulta de disponibilidad histórica.':!settings.watch_enabled?'Vigilancia desactivada.':watch.online===true?'Disponible en la última comprobación.':watch.online===false?'Caída confirmada.':'Disponibilidad todavía sin confirmar.';$('#watchStatus').innerHTML=`<b>${E(watchLabel)}</b><span class="hint">${settings.watch_enabled?'Fallos consecutivos: '+(Number(watch.failures)||0)+' de '+(Number(settings.watch_failures)||3)+' · ':''}Última comprobación: ${E(dates(watch.last_checked))}</span>`;renderIncidents();renderDeviceHistory()}
function settingsPayload(){const settings=inspection.settings||{};return {mac:inspectedMac,expected_enabled:!!settings.expected_enabled,expected_ports:settings.expected_ports||[],watch_enabled:!!settings.watch_enabled,watch_failures:Number(settings.watch_failures)||3}}
async function saveDeviceSettings(form,payload,feedback){if(!inspectionContext()||S.historical){message(feedback,'Actualiza la inspección en la red activa antes de guardar.',true);return}if(settingsBusy){message(feedback,'Espera a que termine el guardado en curso.',true);return}const mac=inspectedMac,version=inspectionRequest,buttons=[...document.querySelectorAll('#portsForm button[type=submit],#watchForm button[type=submit]')];settingsBusy=true;buttons.forEach(b=>b.disabled=true);message(feedback,'Guardando…');try{const r=await post('/api/device_settings',payload);if(!currentInspection(mac,version))return;if(!r.ok)throw new Error(r.error||'No se pudo guardar.');inspection.settings={...inspection.settings,...payload};message(feedback,'Configuración guardada. Se aplicará en las próximas comprobaciones.')}catch(error){if(currentInspection(mac,version))message(feedback,error.message,true)}finally{settingsBusy=false;buttons.forEach(b=>b.disabled=false)}}
$('#portsForm').onsubmit=async e=>{e.preventDefault();if(!inspection||!inspectionContext()||S.historical){message('#portsMsg','Espera a que se cargue el dispositivo.',true);return}const raw=$('#expectedPorts').value.trim(),parts=raw?raw.split(/[\s,;]+/).filter(Boolean):[];if(parts.some(p=>!/^\d+$/.test(p))){message('#portsMsg','Escribe únicamente números de puerto separados por comas o espacios.',true);return}const ports=[...new Set(parts.map(Number))].sort((a,b)=>a-b);if(ports.length>64||ports.some(p=>!Number.isInteger(p)||p<1||p>65535)){message('#portsMsg','Usa hasta 64 puertos, entre 1 y 65535.',true);return}await saveDeviceSettings(e.currentTarget,{...settingsPayload(),expected_enabled:$('#expectedEnabled').checked,expected_ports:ports},'#portsMsg')};
$('#useDetectedPorts').onclick=()=>{if(!inspection||!inspectionContext()||S.historical)return;$('#expectedPorts').value=(inspection.device.ports||[]).join(', ');message('#portsMsg','Lista copiada. Activa el perfil y guarda para aplicarla.')};
$('#watchForm').onsubmit=async e=>{e.preventDefault();if(!inspection||!inspectionContext()||S.historical){message('#watchMsg','Espera a que se cargue el dispositivo.',true);return}await saveDeviceSettings(e.currentTarget,{...settingsPayload(),watch_enabled:$('#watchEnabled').checked,watch_failures:Number($('#watchFailures').value)},'#watchMsg')};
const statusNames={pending:'Pendiente',acknowledged:'Revisado',resolved:'Resuelto'};
function renderIncidents(){const items=inspection.incidents||[];$('#incidentList').innerHTML=items.length?items.map(i=>{const id=Number(i.id);return `<details class="incident" ${i.status==='pending'?'open':''}><summary><span class="b ${i.status==='resolved'?'ok':i.status==='pending'?'warn':'off'}">${E(statusNames[i.status]||i.status)}</span> ${E(i.title)}<br><small>Creado: ${E(dates(i.created_at))} · Actualizado: ${E(dates(i.updated_at))}</small></summary><form data-incident="${id}"><div class="field"><label for="incident-status-${id}">Estado</label><select id="incident-status-${id}" name="status">${Object.entries(statusNames).filter(([value])=>i.status!=="resolved"||value==="resolved").map(([value,label])=>`<option value="${value}" ${i.status===value?'selected':''}>${label}</option>`).join('')}</select></div><div class="field"><label for="incident-note-${id}">Notas de seguimiento</label><textarea id="incident-note-${id}" name="note" rows="3" maxlength="1000" placeholder="Por ejemplo: desactivé Telnet y volví a analizar.">${E(i.note||'')}</textarea></div><button class="primary" type="submit">Guardar seguimiento</button><div class="notice" data-feedback role="status" aria-live="polite"></div></form></details>`}).join(''):'<div class="empty">No hay incidentes registrados para este dispositivo en la red seleccionada.</div>';
if(S.historical)$('#incidentList').querySelectorAll('form[data-incident]').forEach(el=>{for(const field of el.querySelectorAll('input,select,textarea,button'))field.disabled=true;el.querySelector('button').hidden=true});
}
$('#incidentList').onsubmit=async e=>{if(!inspectionContext()||S.historical){e.preventDefault();return}const form=e.target.closest('form[data-incident]');if(!form)return;e.preventDefault();const mac=inspectedMac,version=inspectionRequest,button=form.querySelector('button'),feedback=form.querySelector('[data-feedback]');button.disabled=true;feedback.textContent='Guardando…';try{const r=await post('/api/incident',{mac,id:Number(form.dataset.incident),status:form.elements.status.value,note:form.elements.note.value});if(!currentInspection(mac,version))return;if(!r.ok)throw new Error(r.error||'No se pudo guardar el seguimiento.');const request=++incidentRequest,data=await api('/api/device?network='+encodeURIComponent(selectedNetwork)+'&mac='+encodeURIComponent(mac));if(!currentInspection(mac,version)||request!==incidentRequest||!matchingInspectionResponse(data))return;if(inspection.scope&&data.scope&&inspection.scope!==data.scope){message('#inspectMsg','La red cambió. Actualiza la inspección para continuar.',true);return}inspection.incidents=data.incidents||[];renderIncidents();message('#inspectMsg','Seguimiento guardado.')}catch(error){if(currentInspection(mac,version)){feedback.textContent=error.message;feedback.classList.add('error')}}finally{button.disabled=false}};
function renderDeviceHistory(){const q=$('#historySearch').value.toLowerCase(),items=inspectionHistory.filter(h=>(h.summary+' '+h.kind+' '+JSON.stringify(h.details||'')).toLowerCase().includes(q));$('#historyCount').textContent=`${items.length} de ${inspectionHistory.length} eventos cargados`;$('#deviceHistory').innerHTML=items.length?items.map(h=>`<article class="history-entry"><time>${E(dates(h.ts))}</time><p>${E(h.summary)}</p>${h.details&&Object.keys(h.details).length?`<details><summary class="hint">Ver detalles</summary><pre>${E(typeof h.details==='string'?h.details:JSON.stringify(h.details,null,2))}</pre></details>`:''}</article>`).join(''):'<div class="empty">'+(q?'No hay coincidencias en los eventos cargados.':'Todavía no hay eventos registrados para este dispositivo.')+'</div>';$('#moreHistory').hidden=nextHistory==null}
$('#historySearch').oninput=renderDeviceHistory;
$('#moreHistory').onclick=async()=>{if(nextHistory==null||!inspectedMac||!inspection||!inspectionContext())return;const mac=inspectedMac,version=inspectionRequest,before=nextHistory,scope=inspection.scope,button=$('#moreHistory');button.disabled=true;try{const data=await api('/api/device?network='+encodeURIComponent(selectedNetwork)+'&mac='+encodeURIComponent(mac)+'&before='+encodeURIComponent(before));if(!currentInspection(mac,version)||!matchingInspectionResponse(data))return;if(scope&&data.scope&&scope!==data.scope){message('#inspectMsg','La red cambió. Actualiza la inspección para ver su historial.',true);return}const seen=new Set(inspectionHistory.map(h=>h.id));inspectionHistory.push(...(data.history||[]).filter(h=>!seen.has(h.id)));nextHistory=data.next_before??null;renderDeviceHistory()}catch(error){if(currentInspection(mac,version))message('#inspectMsg',error.message,true)}finally{button.disabled=false}};
$('#dailyForm').onsubmit=async e=>{e.preventDefault();const button=e.currentTarget.querySelector('button');button.disabled=true;message('#dailyMsg','Guardando…');const r=await post('/api/daily_summary',{enabled:$('#dailyEnabled').checked,hour:$('#dailyHour').value});button.disabled=false;message('#dailyMsg',r.ok?'Resumen diario guardado.':r.error||'No se pudo guardar.',!r.ok);if(r.ok){dailyInitialized=false;drawExtras()}};

let profileEdit=null,archiveData=null,archiveRecord=null,archiveRequest=0,forgetEdit=null;
function profileOptions(){return S?.network_profiles||(S?.networks||[]).map(id=>({id,label:id}))}
function updateProfileMode(){const existing=$('#networkMode').value==='existing';$('#existingProfileField').hidden=!existing;$('#associationConfirm').hidden=!existing;$('#profileNameField').hidden=existing;$('#profileName').required=!existing}
$('#networkMode').onchange=updateProfileMode;
function openNetworkForm(renaming=false){if(!S)return;const observed=S.link_status?.observed||{};
profileEdit={renaming,profile_id:selectedNetwork,previous_label:S.network_label||selectedNetwork,link_fingerprint:S.link_fingerprint,run_id:S.run_id};
$('#networkTitle').textContent=renaming?'Renombrar perfil':'Registrar conexión actual';$('#networkModeField').hidden=renaming;$('#connectionPreview').hidden=renaming;$('#renameNotice').hidden=!renaming;$('#networkExplanation').hidden=renaming;
$('#profileName').value=renaming?profileEdit.previous_label:'';$('#networkMode').value='new';$('#associationChecked').checked=false;updateProfileMode();
$('#existingProfile').innerHTML=profileOptions().map(p=>`<option value="${E(p.id)}">${E(p.label)}${p.forgotten?' (olvidada)':''}</option>`).join('');$('#existingProfile').value=selectedNetwork;
const fields=[['Tipo',observed.kind==='wifi'?'Wi-Fi':observed.kind==='ethernet'?'Ethernet':'Sin verificar'],['SSID',observed.ssid],['BSSID',observed.bssid],['Interfaz',observed.iface],['IP del Arduino',observed.own_ip],['MAC del Arduino',observed.own_mac],['Subred',observed.net],['Gateway',observed.gw],['MAC del gateway',observed.gw_mac]];
$('#connectionPreview').innerHTML=fields.filter(([,v])=>v).map(([k,v])=>`<div><b>${E(k)}:</b> ${E(v)}</div>`).join('');message('#networkFormMsg','');$('#networkSave').disabled=!renaming&&!observed.valid;$('#networkDialog').showModal();$('#profileName').focus()}
$('#registerNetwork').onclick=()=>openNetworkForm(false);$('#renameNetwork').onclick=()=>openNetworkForm(true);$('#networkClose').onclick=()=>$('#networkDialog').close();
$('#networkForm').onsubmit=async e=>{e.preventDefault();if(!profileEdit)return;const edit={...profileEdit},existing=!edit.renaming&&$('#networkMode').value==='existing';if(existing&&!$('#associationChecked').checked){message('#networkFormMsg','Confirma el perfil de esta conexión antes de asociarlo.',true);return}
const button=$('#networkSave');button.disabled=true;const endpoint=edit.renaming?'rename':existing?'associate':'register';const payload={...edit,label:$('#profileName').value,profile_id:existing?$('#existingProfile').value:edit.profile_id};
try{const result=await api('/api/profiles/'+endpoint,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':S?.csrf||''},body:JSON.stringify(payload)});if(!result.ok)throw new Error(result.error||'No se pudo guardar');selectedNetwork=result.profile_id;historyPinned=false;networkReady=true;stateRequest++;invalidateInspection();$('#networkDialog').close();await load();message('#netMsg',edit.renaming?'Nombre actualizado. Todos los datos se conservan.':'Red guardada. Se confirmará la conexión automáticamente.')}catch(error){message('#networkFormMsg',error.message,true)}finally{button.disabled=false}};

$('#forgetNetwork').onclick=()=>{if(!S)return;forgetEdit={profile_id:selectedNetwork,previous_label:S.network_label||selectedNetwork,run_id:S.run_id};$('#forgetLabel').textContent=forgetEdit.previous_label;message('#forgetMsg','');$('#forgetDialog').showModal();$('#forgetCancel').focus()};
$('#forgetCancel').onclick=()=>$('#forgetDialog').close();
$('#forgetConfirm').onclick=async()=>{if(!forgetEdit)return;const edit={...forgetEdit},button=$('#forgetConfirm');button.disabled=true;try{const result=await api('/api/profiles/forget',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':S?.csrf||''},body:JSON.stringify({...edit,confirmed:true})});if(!result.ok)throw new Error(result.error||'No se pudo olvidar la red');$('#forgetDialog').close();historyPinned=false;networkReady=false;await load();message('#netMsg','Red olvidada. Su mapa e historial siguen disponibles en Historial por red.')}catch(error){message('#forgetMsg',error.message,true)}finally{button.disabled=false}};

function selectedArchive(){return archiveData?.profiles?.find(g=>g.id===$('#archiveSource').value)}
async function openHistory(profile=null,mac=null){
const request=++archiveRequest;archiveData=null;archiveRecord=null;$('#archiveSource').innerHTML='';$('#archiveSource').disabled=true;$('#archiveUse').disabled=true;$('#archiveRestore').hidden=true;$('#archiveSummary').textContent='';$('#archiveReview').hidden=true;$('#archiveDetail').innerHTML='';$('#archiveMap').innerHTML='';$('#archiveList').innerHTML='';$('#archiveMore').hidden=true;$('#archiveSearch').value='';$('#archiveDialog').showModal();message('#archiveMsg','Cargando perfiles guardados…');
try{const data=await api('/api/archive');if(request!==archiveRequest||!$('#archiveDialog').open)return;archiveData=data;const groups=data.profiles||[];
$('#archiveSource').innerHTML=groups.map(g=>`<option value="${E(g.id)}">${E(g.label)}${g.forgotten?' (olvidada)':''}</option>`).join('');
$('#archiveSource').value=groups.some(g=>g.id===(profile||selectedNetwork))?(profile||selectedNetwork):(groups[0]?.id||'');$('#archiveSource').disabled=false;drawArchive();message('#archiveMsg',(data.errors||[]).length?'Algunas fuentes no se pudieron leer: '+data.errors.join(' · '):'');if(mac)await showArchiveDevice(mac);
}catch(error){if(request===archiveRequest)message('#archiveMsg',error.message,true)}}
$('#archiveOpen').onclick=()=>openHistory();
$('#archiveClose').onclick=()=>{archiveRequest++;$('#archiveDialog').close()};
$('#archiveDialog').addEventListener('cancel',()=>{archiveRequest++});
$('#archiveSource').onchange=()=>{archiveRequest++;archiveRecord=null;$('#archiveDetail').innerHTML='';$('#archiveMore').hidden=true;$('#archiveSearch').value='';drawArchive()};
$('#archiveSearch').oninput=drawArchive;

function historyDiagram(devices,label,unassigned){
const points=[],rings=[[12,150,100],[24,235,155],[48,285,180]],cx=300,cy=190;let at=0,markup='';
for(const [capacity,rx,ry] of rings){const count=Math.min(capacity,devices.length-at);if(count<=0)break;for(let i=0;i<count;i++){const a=2*Math.PI*i/count-Math.PI/2;points.push([cx+rx*Math.cos(a),cy+ry*Math.sin(a),devices[at+i]])}at+=count}
for(const [x,y] of points)markup+=`<line x1="${cx}" y1="${cy}" x2="${x}" y2="${y}" class="ln off"/>`;
for(const [x,y,d] of points)markup+=`<g class="nd history-node" data-history-mac="${E(d.mac)}" tabindex="0" role="button" aria-label="Ver historial de ${E(d.name||d.ip||d.mac)}"><title>${E(d.name||d.vendor||d.mac)} · ${E(d.ip||'Sin IP guardada')}</title><circle cx="${x}" cy="${y}" r="14"/><text x="${x}" y="${y+5}">${IC[d.kind]||IC.unknown}</text></g>`;
markup+=`<g class="nd hub"><circle cx="${cx}" cy="${cy}" r="25"/><text x="${cx}" y="${cy+7}" style="font-size:20px">${unassigned?'?':'📡'}</text></g><text x="${cx}" y="${cy+43}" style="fill:#8a96b2;font-size:11px;text-anchor:middle">${E(unassigned?'Origen sin confirmar':'Vista guardada')}</text>`;return markup}
function drawArchive(){const group=selectedArchive();$('#archiveMore').hidden=!archiveRecord||archiveRecord.record.next_before==null;
if(!group){$('#archiveList').innerHTML='<p>No hay perfiles disponibles.</p>';$('#archiveMap').innerHTML='';$('#archiveUse').disabled=true;return}
const query=$('#archiveSearch').value.trim().toLowerCase(),all=group.devices||[],devices=all.filter(d=>`${d.name||''} ${d.vendor||''} ${d.ip||''} ${d.mac}`.toLowerCase().includes(query));
$('#archiveMap').innerHTML=historyDiagram(devices,group.label,group.id==='__unassigned__');
$('#archiveSummary').textContent=group.label+' · '+all.length+' dispositivos guardados'+(query?' · '+devices.length+(devices.length===1?' coincidencia':' coincidencias'):'')+'. El mapa muestra hasta 84; la lista incluye todos los resultados.';
$('#archiveReview').hidden=!group.needs_review;$('#archiveReview').textContent=group.id==='__unassigned__'?'Estos registros no tienen un perfil confirmado. Se conservan juntos para revisión; no se asignan por compartir una IP.':'Incluye clasificación de versiones anteriores pendiente de revisión. Esta consulta no cambia su pertenencia ni los mezcla con el escaneo en vivo.';
$('#archiveUse').disabled=group.id==='__unassigned__';$('#archiveRestore').hidden=!group.forgotten;$('#archiveRestore').disabled=!S?.link_status?.observed?.valid;
$('#archiveList').innerHTML=devices.length?devices.map(d=>`<button class="history-device" type="button" data-history-mac="${E(d.mac)}"><span>${IC[d.kind]||IC.unknown} <b>${E(d.name||d.vendor||'Dispositivo')}</b></span><small>${E(d.ip||'Sin IP guardada')} · ${E(d.mac)}</small><small>Última detección: ${E(dates(d.last))}</small></button>`).join(''):'<p class="empty">'+(query?'No hay coincidencias.':'Este perfil todavía no tiene dispositivos guardados.')+'</p>'}
$('#archiveUse').onclick=()=>{const group=selectedArchive();if(!group||group.id==='__unassigned__')return;selectedNetwork=group.id;historyPinned=true;networkReady=true;stateRequest++;invalidateInspection();S=null;archiveRequest++;$('#archiveDialog').close();clearNetworkView('Cargando el mapa guardado…');load()};
$('#archiveRestore').onclick=()=>{const group=selectedArchive();if(!group)return;archiveRequest++;$('#archiveDialog').close();openNetworkForm(false);$('#networkMode').value='existing';updateProfileMode();$('#existingProfile').value=group.id};
async function showArchiveDevice(mac){const group=selectedArchive(),device=group?.devices.find(d=>d.mac===mac);if(!device)return;const profile=group.id,request=++archiveRequest;archiveRecord=null;$('#archiveMore').hidden=true;$('#archiveDetail').innerHTML='<p>Cargando historial del dispositivo…</p>';
try{const record=await api('/api/archive/device?profile='+encodeURIComponent(profile)+'&mac='+encodeURIComponent(mac));if(request!==archiveRequest||selectedArchive()?.id!==profile||!$('#archiveDialog').open)return;archiveRecord={profile,device,record};renderArchiveRecord()}catch(error){if(request===archiveRequest)$('#archiveDetail').innerHTML=`<p class="notice error">${E(error.message)}</p>`}}
function historyClick(event){const button=event.target.closest('[data-history-mac]');if(button)showArchiveDevice(button.dataset.historyMac)}
$('#archiveList').onclick=historyClick;$('#archiveMap').onclick=historyClick;
$('#archiveMap').onkeydown=e=>{if((e.key==='Enter'||e.key===' ')&&e.target.dataset.historyMac){e.preventDefault();showArchiveDevice(e.target.dataset.historyMac)}};
function renderArchiveRecord(){if(!archiveRecord)return;const {device,record}=archiveRecord;let content=`<h3>${E(device.name||device.vendor||device.mac)}</h3><p>IP guardada: ${E(device.ip||'Sin datos')} · MAC: ${E(device.mac)}</p><p>Primera detección: ${E(dates(device.first))}<br>Última detección: ${E(dates(device.last))}<br>Puertos guardados: ${E((device.ports||[]).join(', ')||'Sin puertos confirmados')}</p>`;
content+='<h4>Incidentes guardados</h4>'+((record.incidents||[]).map(i=>`<p><b>${E(i.title)}</b> · ${E(statusNames[i.status]||i.status)}<br>${E(i.note||'')}</p>`).join('')||'<p class="hint">Sin incidentes guardados.</p>');
content+='<h4>Eventos del dispositivo</h4>'+((record.history||[]).map(h=>`<article class="history-entry"><time>${E(dates(h.ts))}</time><p>${E(h.summary)}</p></article>`).join('')||'<p class="hint">No hay eventos detallados guardados para este dispositivo.</p>');$('#archiveDetail').innerHTML=content;$('#archiveMore').hidden=record.next_before==null}
$('#archiveMore').onclick=async()=>{const current=archiveRecord;if(!current||current.record.next_before==null)return;const request=archiveRequest,button=$('#archiveMore');button.disabled=true;
try{const page=await api('/api/archive/device?profile='+encodeURIComponent(current.profile)+'&mac='+encodeURIComponent(current.device.mac)+'&before='+encodeURIComponent(current.record.next_before));if(request!==archiveRequest||current!==archiveRecord)return;const seen=new Set(current.record.history.map(h=>h.id));current.record.history.push(...page.history.filter(h=>!seen.has(h.id)));current.record.next_before=page.next_before;renderArchiveRecord()}catch(error){if(request===archiveRequest)message('#archiveMsg',error.message,true)}finally{button.disabled=false}};


$('#logout').onclick=async()=>{const r=await post('/api/logout');if(r.ok)location.reload()};

addEventListener('resize',()=>S&&draw());load();setInterval(load,3000);
</script></html>"""

def main():
    global FEATURE_STORE
    # Una sola instancia evita dos consumidores y escrituras simultáneas del inventario.
    instance_file = open(P("netwatch.lock"), "a")
    try:
        fcntl.flock(instance_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("NetWatch ya está ejecutándose en esta carpeta.")
    try:
        init_port_alerts()
        FEATURE_STORE = FeatureStore(PORT_ALERTS_DB, risk_info=RISK_PORT_INFO,
                                     network_labels=lambda scope: network_label(scope.removeprefix("profile:")),
                                     valid_scopes=lambda: [scope_for(n) for n in NETWORKS])
        init_auth()
    except (sqlite3.DatabaseError, ValueError, OSError, TypeError) as error:
        raise SystemExit(f"No se pudo abrir el estado o el acceso del panel: {error}. Conserva port_alerts.sqlite3 y auth.json para revisarlos.")
    load_db(); load_oui()
    print("Telegram:", "configurado" if CFG.get("tg_token") and CFG.get("tg_chat") else "NO configurado (config.json)", flush=True)
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Thread(target=port_alert_loop, daemon=True).start()
    threading.Thread(target=feature_loop, daemon=True).start()
    print(f"Dashboard en http://0.0.0.0:{PORT}", flush=True)
    while True: step()

if __name__ == "__main__":
    main()
