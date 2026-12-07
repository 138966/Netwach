#!/usr/bin/env python3
"""Offline, reviewed, additive recovery of misclassified NetWatch records.

No source record is deleted or changed. Telegram outbox messages are immutable.
Run ``inspect``, then ``plan``, review the JSON, and ``apply`` its exact digest
with NetWatch stopped. Only standard-library modules are required.
"""
import argparse
import copy
from contextlib import closing, contextmanager
from datetime import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import sqlite3
import time

JSON_FILES = ("devices.json", "known_devices.json", "network_profiles.json", "devices_by_network.json")
DATABASE = "port_alerts.sqlite3"
SCOPES = ("profile:ZTE", "profile:DOCENTES")
TABLES = ("feature_devices", "feature_history", "feature_incidents", "feature_conditions",
          "feature_watch", "feature_settings_scoped", "risk_devices")
MAC_PATTERN = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\Z")


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def digest(value):
    return hashlib.sha256(encoded(value)).hexdigest()


def read_json(path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return copy.deepcopy(default)


def atomic_json(path, value):
    temporary = path.with_name(path.name + ".migration-tmp")
    with open(temporary, "x", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


@contextmanager
def readonly(path):
    connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=10)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
    finally:
        connection.close()


def tables(connection):
    return {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def source_digests(directory):
    result = {name: hashlib.sha256((directory / name).read_bytes()).hexdigest()
              if (directory / name).exists() else None for name in JSON_FILES}
    path = directory / DATABASE
    if path.exists():
        # The logical dump includes committed WAL contents and is independent of
        # page allocation. Changing a pending Telegram attempt also invalidates a
        # plan, enforcing the requirement to stop the monitor before applying it.
        with readonly(path) as connection:
            hasher = hashlib.sha256()
            for line in connection.iterdump():
                hasher.update(line.encode("utf-8"))
                hasher.update(b"\n")
            result[DATABASE] = hasher.hexdigest()
    else:
        result[DATABASE] = None
    return result


@contextmanager
def monitor_lock(directory):
    """Share the host's process lock through review validation and both commits."""
    with open(Path(directory) / "netwatch.lock", "a+b") as handle:
        acquired = False
        try:
            if os.name == "posix":
                import fcntl
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    acquired = True
                except BlockingIOError:
                    raise ValueError("NetWatch sigue ejecutándose. Detén el monitor antes de migrar.") from None
            elif os.name == "nt":
                # Makes offline tooling testable on Windows; production UNO Q
                # uses the exact flock protocol implemented by the Linux host.
                import msvcrt
                if os.fstat(handle.fileno()).st_size == 0:
                    handle.write(b"\0")
                    handle.flush()
                handle.seek(0)
                try:
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    acquired = True
                except OSError:
                    raise ValueError("Los datos están en uso por otra operación. Detén el monitor y espera.") from None
            else:
                raise ValueError("No hay un bloqueo de procesos seguro disponible en esta plataforma")
            yield
        finally:
            if acquired:
                if os.name == "posix":
                    fcntl.flock(handle, fcntl.LOCK_UN)
                else:
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)


def inventories(directory):
    result = {}
    for name in JSON_FILES:
        raw = read_json(directory / name)
        if raw is None:
            continue
        if not isinstance(raw, dict):
            raise ValueError(f"{name}: se esperaba un objeto JSON")
        if name == "network_profiles.json":
            networks = raw.get("networks", {})
        elif name == "devices_by_network.json":
            networks = raw.get("profiles", {})
        elif name == "known_devices.json":
            networks = {"legacy": {mac: {"ip": ip} for mac, ip in raw.items()}}
        else:
            networks = {"legacy": raw}
        if not isinstance(networks, dict):
            raise ValueError(f"{name}: perfiles no válidos")
        for network, devices in networks.items():
            if not isinstance(devices, dict) or any(not isinstance(d, dict) for d in devices.values()):
                raise ValueError(f"{name}: inventario no válido para {network}")
            result[f"{name}::{network}"] = devices
    return result


def inspect(directory):
    directory = Path(directory).resolve()
    report = {"data_dir": str(directory), "json_inventories": inventories(directory),
              "sqlite_scopes": {}, "legacy_settings": [],
              "notice": "Los nombres anteriores no prueban la red real. Verificar MAC, fecha y lugar antes de copiar."}
    if (directory / DATABASE).exists():
        with readonly(directory / DATABASE) as connection:
            available = tables(connection)
            for table in TABLES:
                if table in available:
                    report["sqlite_scopes"][table] = [dict(row) for row in connection.execute(
                        f"SELECT scope,mac,COUNT(*) records FROM {table} GROUP BY scope,mac ORDER BY scope,mac")]
            if "feature_settings" in available:
                report["legacy_settings"] = [dict(row) for row in connection.execute("SELECT * FROM feature_settings ORDER BY mac")]
    return report


def timestamp(value):
    if value is None:
        return None
    try:
        result = float(value)
    except ValueError:
        date = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if date.tzinfo is None:
            raise ValueError("Las fechas requieren zona horaria, por ejemplo 2026-10-30T08:00:00-06:00") from None
        result = date.timestamp()
    if not math.isfinite(result):
        raise ValueError("Fecha no válida")
    return result


def selections(connection, options):
    available = tables(connection)
    result = {table: [] for table in TABLES}
    for mac in options["macs"]:
        scope = options["source_scope"]
        for table in TABLES:
            if table not in available or table in ("risk_devices", "feature_watch", "feature_conditions"):
                continue  # Live reachability and port state require new evidence.
            if table == "feature_settings_scoped" and not options["include_settings"]:
                continue
            query = f"SELECT * FROM {table} WHERE scope=? AND mac=?"
            args = [scope, mac]
            if not options["all_history"]:
                if table == "feature_history":
                    query += " AND ts>=? AND ts<=?"
                    args.extend((options["start"], options["end"]))
                elif table == "feature_incidents":
                    # A mutable incident crossing the boundary cannot be split
                    # reliably. It stays archived in its original scope.
                    query += " AND created_at>=? AND updated_at<=?"
                    args.extend((options["start"], options["end"]))
            result[table].extend(dict(row) for row in connection.execute(query + " ORDER BY rowid", args))
        if options["include_settings"] and not any(row["mac"] == mac for row in result["feature_settings_scoped"]) and "feature_settings" in available:
            key = options.get("legacy_settings_prefix", "") + mac
            row = connection.execute("SELECT settings FROM feature_settings WHERE mac=?", (key,)).fetchone()
            if row:
                result["feature_settings_scoped"].append({"scope": scope, "mac": mac, "settings": row[0]})
    return result


def collision_check(connection, target, macs):
    available = tables(connection)
    for table in TABLES:
        if table in available:
            for mac in macs:
                if connection.execute(f"SELECT 1 FROM {table} WHERE scope=? AND mac=? LIMIT 1", (target, mac)).fetchone():
                    raise ValueError(f"Destino ocupado: {target}, {mac}, tabla {table}. No se fusiona ni sobrescribe.")


def build_plan(directory, source_json, source_network, source_scope, target, macs,
               start=None, end=None, all_history=False, include_settings=False,
               legacy_settings_prefix="", reason=""):
    directory = Path(directory).resolve()
    if source_json not in JSON_FILES or target not in SCOPES:
        raise ValueError("Origen JSON o perfil de destino no permitido")
    macs = sorted(set(str(mac).lower() for mac in macs))
    if not macs or any(not MAC_PATTERN.fullmatch(mac) for mac in macs):
        raise ValueError("Selecciona una o más MAC completas separadas por --mac")
    start, end = timestamp(start), timestamp(end)
    if all_history and (start is not None or end is not None):
        raise ValueError("Usa --all-history o un intervalo, no ambos")
    if not all_history and (start is None or end is None or start > end):
        raise ValueError("Indica --start y --end, o revisa y declara --all-history")
    if not source_scope or source_scope == target:
        raise ValueError("El scope de origen debe ser explícito y distinto del destino")
    if not reason.strip():
        raise ValueError("Indica --reason con la evidencia revisada que justifica la red de destino")
    options = dict(source_json=source_json, source_network=source_network, source_scope=source_scope,
                   target=target, macs=macs, start=start, end=end, all_history=bool(all_history),
                   include_settings=bool(include_settings), legacy_settings_prefix=legacy_settings_prefix,
                   reason=reason.strip())
    all_devices = inventories(directory)
    source = all_devices.get(f"{source_json}::{source_network}")
    if source is None or any(mac not in source for mac in macs):
        raise ValueError("Alguna MAC no existe en el archivo/perfil JSON de origen seleccionado")
    destination = read_json(directory / "devices_by_network.json", {"version": 1, "profiles": {}})
    if destination.get("version") != 1 or not isinstance(destination.get("profiles"), dict):
        raise ValueError("Inventario de destino no válido; revisar sin sobrescribirlo")
    if any(mac in destination["profiles"].get(target, {}) for mac in macs):
        raise ValueError("Alguna MAC ya existe en el inventario de destino. Revisar por separado.")
    rows = {table: [] for table in TABLES}
    if (directory / DATABASE).exists():
        with readonly(directory / DATABASE) as connection:
            collision_check(connection, target, macs)
            if source_scope != "json-only":
                available = tables(connection)
                for mac in macs:
                    if not any(connection.execute(f"SELECT 1 FROM {table} WHERE scope=? AND mac=? LIMIT 1", (source_scope, mac)).fetchone()
                               for table in TABLES if table in available):
                        raise ValueError(f"No existen filas SQLite para {mac} en el scope indicado. Copia el scope exacto de inspect o declara --source-scope json-only si solo se revisó el JSON.")
                rows = selections(connection, options)
    plan = {"format": 1, "mode": "copy-preserve-source", "data_dir": str(directory),
            "options": options, "source_digests": source_digests(directory),
            "devices": {mac: source[mac] for mac in macs}, "rows": rows,
            "notice": ["No se borra ni reasigna el origen. La copia al destino queda auditada.",
                       "No se modifican ni reenvían mensajes Telegram ya en cola o enviados.",
                       "Presencia, latencia, puertos y contadores requieren observaciones nuevas.",
                       "Los incidentes que cruzan un intervalo seleccionado se conservan solo en el origen.",
                       "Las filas sin evidencia suficiente deben permanecer archivadas para revisión."]}
    plan["sha256"] = digest(plan)
    return plan


def apply_plan(plan, confirmation, stopped=False):
    if not isinstance(plan, dict) or not isinstance(plan.get("data_dir"), str):
        raise ValueError("El plan no tiene una carpeta de datos válida")
    with monitor_lock(Path(plan["data_dir"]).resolve()):
        return _apply_plan_locked(plan, confirmation, stopped)


def _apply_plan_locked(plan, confirmation, stopped=False):
    if not stopped:
        raise ValueError("Detén NetWatch y confirma ese paso con --stopped antes de aplicar")
    reviewed = {key: value for key, value in plan.items() if key != "sha256"}
    if plan.get("format") != 1 or confirmation != plan.get("sha256") or digest(reviewed) != confirmation:
        raise ValueError("El SHA256 no corresponde al plan exacto revisado")
    directory = Path(plan["data_dir"]).resolve()
    options = plan["options"]
    current = build_plan(directory, **options)
    if current != plan:
        raise ValueError("Los datos o el destino cambiaron después de la revisión. Genera y revisa un plan nuevo.")
    migration_id = confirmation[:20]
    backup = directory / "migration_backups" / migration_id
    backup.mkdir(parents=True, exist_ok=False)
    atomic_json(backup / "reviewed-plan.json", plan)
    for name in JSON_FILES:
        if (directory / name).exists():
            shutil.copy2(directory / name, backup / name)
    database = directory / DATABASE
    connection = None
    json_replaced = committed = False
    previous_json = (directory / "devices_by_network.json").read_bytes() if (directory / "devices_by_network.json").exists() else None
    target_json = directory / "devices_by_network.json"
    try:
        if database.exists():
            with readonly(database) as source, closing(sqlite3.connect(backup / DATABASE)) as destination:
                source.backup(destination)
            connection = sqlite3.connect(database, timeout=10)
            connection.row_factory = sqlite3.Row
            connection.execute("BEGIN IMMEDIATE")
            collision_check(connection, options["target"], options["macs"])
            connection.execute("CREATE TABLE IF NOT EXISTS feature_settings_scoped(scope TEXT NOT NULL, mac TEXT NOT NULL, settings TEXT NOT NULL, PRIMARY KEY(scope,mac))")
            connection.execute("CREATE TABLE IF NOT EXISTS network_migration_audit(id TEXT PRIMARY KEY, applied_at REAL NOT NULL, manifest TEXT NOT NULL)")
            id_map = {}
            for row in plan["rows"]["feature_incidents"]:
                values = dict(row, scope=options["target"])
                old_id = values.pop("id")
                names = list(values)
                cursor = connection.execute("INSERT INTO feature_incidents(" + ",".join(names) + ") VALUES(" + ",".join("?" for _ in names) + ")", list(values.values()))
                id_map[old_id] = cursor.lastrowid
                if row["status"] != "resolved":
                    connection.execute("INSERT INTO feature_conditions(scope,mac,kind,port,active) VALUES(?,?,?,?,1)",
                                       (options["target"], row["mac"], row["kind"], row["port"] or 0))
            for table in ("feature_devices", "feature_history", "feature_settings_scoped"):
                for row in plan["rows"][table]:
                    values = dict(row, scope=options["target"])
                    values.pop("id", None)
                    if table == "feature_history":
                        details = json.loads(values["details"])
                        if isinstance(details, dict):
                            if details.get("incident_id") is not None:
                                source_incident = details["incident_id"]
                                details["source_incident_id"] = source_incident
                                details["incident_id"] = id_map.get(source_incident)
                            details["migration"] = {"id": migration_id, "source_scope": row["scope"], "source_history_id": row["id"]}
                            values["details"] = json.dumps(details, ensure_ascii=False)
                    names = list(values)
                    connection.execute("INSERT INTO " + table + "(" + ",".join(names) + ") VALUES(" + ",".join("?" for _ in names) + ")", list(values.values()))
            for mac in options["macs"]:
                if "feature_history" in tables(connection):
                    connection.execute("INSERT INTO feature_history(scope,mac,ts,kind,summary,details) VALUES(?,?,?,?,?,?)",
                                       (options["target"], mac, time.time(), "migration", "Copia revisada desde registros anteriores",
                                        json.dumps({"migration_id": migration_id, "source_scope": options["source_scope"], "reason": options["reason"]}, ensure_ascii=False)))
            connection.execute("INSERT INTO network_migration_audit(id,applied_at,manifest) VALUES(?,?,?)", (migration_id, time.time(), json.dumps(plan, ensure_ascii=False)))
        destination = read_json(target_json, {"version": 1, "profiles": {}})
        target_devices = destination["profiles"].setdefault(options["target"], {})
        for mac, record in plan["devices"].items():
            historical = dict(record)
            historical.update(network_scope=options["target"], ports=[], ports_at=None,
                              ports_scope=None, ports_ip=None, ports_unknown=[], seen=0,
                              migration={"id": migration_id, "source_json": options["source_json"],
                                         "source_network": options["source_network"], "source_scope": options["source_scope"],
                                         "reason": options["reason"]})
            target_devices[mac] = historical
        # This file and SQLite cannot share one atomic commit. The durable
        # reviewed plan and complete backup precede either mutation, so a power
        # loss is recoverable without touching any source records.
        atomic_json(backup / "status.json", {"status": "prepared", "sha256": confirmation})
        atomic_json(target_json, destination)
        json_replaced = True
        if connection is not None:
            connection.commit()
        committed = True
        atomic_json(backup / "status.json", {"status": "complete", "sha256": confirmation})
        return {"migration_id": migration_id, "backup": str(backup), "status": "complete"}
    except BaseException:
        if connection is not None:
            connection.rollback()
        # Restore only a destination file we changed in this invocation. A
        # previously absent file is left as a harmless empty inventory; no file
        # or record needs to be deleted to recover from a failed copy.
        if json_replaced and not committed:
            if previous_json is not None:
                atomic_json(target_json, json.loads(previous_json))
            else:
                atomic_json(target_json, {"version": 1, "profiles": {}})
        raise
    finally:
        if connection is not None:
            connection.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    listing = commands.add_parser("inspect", help="Informe de revisión sin modificar los datos")
    listing.add_argument("--data-dir", default=".")
    listing.add_argument("--out")
    planning = commands.add_parser("plan", help="Crear plan de copia, sin cambiar los registros")
    planning.add_argument("--data-dir", default=".")
    planning.add_argument("--source-json", required=True, choices=JSON_FILES)
    planning.add_argument("--source-network", required=True, help="legacy, ZTE, DOCENTES o profile:ZTE/profile:DOCENTES según el JSON")
    planning.add_argument("--source-scope", required=True, help="Scope exacto que aparece en inspect para SQLite")
    planning.add_argument("--target", required=True, choices=SCOPES)
    planning.add_argument("--mac", dest="macs", action="append", required=True)
    planning.add_argument("--start")
    planning.add_argument("--end")
    planning.add_argument("--all-history", action="store_true")
    planning.add_argument("--include-settings", action="store_true", help="Copiar también perfil y vigilancia revisados")
    planning.add_argument("--legacy-settings-prefix", default="", help="DOCENTES| si esos ajustes usaban el prefijo anterior")
    planning.add_argument("--reason", required=True)
    planning.add_argument("--out", required=True)
    applying = commands.add_parser("apply", help="Aplicar únicamente el plan previamente revisado")
    applying.add_argument("--plan", required=True)
    applying.add_argument("--confirm", required=True, help="SHA256 completo impreso al generar el plan")
    applying.add_argument("--stopped", action="store_true")
    args = vars(parser.parse_args(argv))
    command = args.pop("command")
    try:
        if command == "inspect":
            output = args.pop("out")
            result = inspect(args["data_dir"])
        elif command == "plan":
            output = args.pop("out")
            directory = args.pop("data_dir")
            result = build_plan(directory, **args)
        else:
            result = apply_plan(read_json(Path(args["plan"])), args["confirm"], args["stopped"])
            output = None
        if output:
            target = Path(output)
            if target.exists():
                raise ValueError("El archivo de informe/plan ya existe. Usa un nombre nuevo.")
            atomic_json(target, result)
            print("Guardado:", target.resolve())
            if "sha256" in result:
                print("SHA256 para confirmar después de revisar:", result["sha256"])
        else:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (ValueError, OSError, KeyError, TypeError, sqlite3.DatabaseError) as error:
        parser.exit(2, f"No se aplicó la copia: {error}\n")


if __name__ == "__main__":
    main()
