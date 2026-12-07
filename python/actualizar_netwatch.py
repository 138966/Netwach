#!/usr/bin/env python3
"""Actualización de NetWatch con respaldo consistente y recuperación del código."""
import argparse
import ast
from contextlib import contextmanager, closing
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import sys
import tempfile

FILES = ('netwatch_features.py', 'netwatch_network.py', 'netwatch_migrate.py', 'main.py', 'netwatch_host.py')
BRIDGE_AUTH_FILE = 'bridge_auth.json'
BASELINE = {'netwatch_host.py': 'aae81fe28b7a793aefd3f7b2203db0e2a39191d3b86c8a9c7843c1e930935487',
            'netwatch_features.py': '8174fd3dd5c63370a2b1b5406aeadc8628e7d14baea4031030253e4d46f02a08'}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compatible_source(path):
    """Reconoce la familia sin importar ni ejecutar el programa instalado."""
    source = path.read_text(encoding='utf-8-sig')
    tree = ast.parse(source, filename=str(path))
    definitions = {node.name for node in tree.body
                   if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    required = {
        'netwatch_host.py': {'load_db', 'save_db', 'snapshot', 'Handler', 'main'},
        'netwatch_features.py': {'FeatureStore'},
        'netwatch_network.py': {'collect_link', 'fingerprint', 'resolve_profile'},
        'netwatch_migrate.py': {'main'},
        'main.py': set(),
    }[path.name]
    if not required <= definitions or 'NetWatch' not in source:
        raise ValueError('No se reconoce como fuente de NetWatch: ' + path.name)
    if path.name == 'netwatch_host.py':
        imports = [node for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
        if not any(node.module == 'netwatch_features' and
                   any(alias.name == 'FeatureStore' for alias in node.names) for node in imports):
            raise ValueError('El programa no usa el módulo netwatch_features esperado.')
    if path.name == 'main.py':
        imports = [node for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
        utilities = {alias.name for node in imports if node.module == 'arduino.app_utils'
                     for alias in node.names}
        calls = [node.func for node in ast.walk(tree) if isinstance(node, ast.Call)]
        if not {'App', 'Bridge'} <= utilities or not any(
                isinstance(call, ast.Attribute) and call.attr == 'run'
                and isinstance(call.value, ast.Name) and call.value.id == 'App' for call in calls):
            raise ValueError('No se reconoce el puente App Lab de NetWatch: main.py')
    return 'compatible-netwatch'


def validate_bridge_auth(path):
    """Valida la credencial compartida sin incluirla en informes ni errores."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError('Revisa el enlace simbólico de bridge_auth.json antes de actualizar.')
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError, UnicodeError):
        raise ValueError('bridge_auth.json no se puede leer o no contiene JSON válido; se conservará.') from None
    if (not isinstance(data, dict) or set(data) != {'version', 'token'}
            or type(data.get('version')) is not int or data['version'] != 1
            or not isinstance(data.get('token'), str)
            or not re.fullmatch(r'[A-Za-z0-9_-]{32,128}', data['token'])):
        raise ValueError('bridge_auth.json no tiene el formato esperado; se conservará sin reemplazarlo.')
    return data


def bridge_auth_state(target):
    path = Path(target)/BRIDGE_AUTH_FILE
    if not path.exists() and not path.is_symlink():
        return 'missing'
    validate_bridge_auth(path)
    if os.name == 'posix':
        current, directory = path.stat(), Path(target).stat()
        if (current.st_mode & 0o777) != 0o600 or (current.st_uid, current.st_gid) != (directory.st_uid, directory.st_gid):
            return 'permissions'
    return 'ready'


def _bridge_permissions(path, target):
    os.chmod(path, 0o600)
    if callable(getattr(os, 'chown', None)):
        owner = Path(target).stat()
        os.chown(path, owner.st_uid, owner.st_gid)


def ensure_bridge_auth(target):
    """Aprovisiona una sola credencial; el llamador mantiene el bloqueo de instancia."""
    target = Path(target)
    path = target/BRIDGE_AUTH_FILE
    if path.exists() or path.is_symlink():
        validate_bridge_auth(path)
        _bridge_permissions(path, target)
        return False
    descriptor, temporary = tempfile.mkstemp(prefix='.bridge-auth-', dir=target)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as handle:
            json.dump({'version': 1, 'token': secrets.token_urlsafe(32)}, handle)
            handle.write('\n')
            handle.flush()
            os.fsync(handle.fileno())
        _bridge_permissions(temporary, target)
        try:
            # Hard-link publication is atomic and never overwrites a concurrent
            # creation. The temporary file lives on the same filesystem.
            os.link(temporary, path)
        except FileExistsError:
            validate_bridge_auth(path)
            _bridge_permissions(path, target)
            return False
        return True
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def preflight(package, target):
    package, target = Path(package).resolve(), Path(target).resolve()
    if package == target or not target.is_dir():
        raise ValueError('Extrae el paquete en otra carpeta y señala la carpeta actual de NetWatch.')
    manifest = json.loads((package/'VERSION_NETWATCH.json').read_text(encoding='utf-8'))
    expected = manifest['files']
    for name in FILES:
        if sha(package/name) != expected[name]:
            raise ValueError('Paquete modificado o incompleto: ' + name)
        compile((package/name).read_text(encoding='utf-8'), name, 'exec')
    actual = {name: sha(target/name) if (target/name).exists() else None for name in FILES}
    auth_state = bridge_auth_state(target)
    code_current = all(actual[name] == expected[name] for name in FILES)
    if code_current and auth_state == 'ready':
        return {'status': 'already_current', 'target': str(target), 'actual': actual,
                'bridge_auth': auth_state}
    source_classification = {}
    for name in FILES:
        if name in BASELINE and actual[name] is None:
            raise ValueError('Falta el programa instalado: ' + name)
        if actual[name] is None:
            source_classification[name] = 'absent'
        elif actual[name] in (BASELINE.get(name), expected[name]):
            source_classification[name] = 'verified-hash'
        else:
            source_classification[name] = compatible_source(target/name)
    return {'status': 'ready', 'target': str(target), 'actual': actual, 'release': manifest['release'],
            'source_classification': source_classification, 'code_current': code_current,
            'bridge_auth': auth_state}


def active_processes(target, proc_root='/proc'):
    """También detecta versiones antiguas que todavía no tomaban flock."""
    root = Path(proc_root)
    if not root.is_dir():
        if sys.platform.startswith('linux'):
            raise ValueError('No se puede consultar /proc para comprobar que NetWatch esté detenido.')
        return []  # Pruebas con flock simulado en Windows.
    host = (Path(target)/'netwatch_host.py').resolve()
    active = []
    for directory in root.iterdir():
        if not directory.name.isdigit() or int(directory.name) == os.getpid():
            continue
        try:
            args = (directory/'cmdline').read_bytes().decode('utf-8', 'surrogateescape').strip('\0').split('\0')
            possible = [arg for arg in args if Path(arg).name == host.name]
            module = any(args[index:index+2] == ['-m', 'netwatch_host'] for index in range(len(args)-1))
            if not possible and not module:
                continue
            cwd = (directory/'cwd').resolve(strict=True)
            if module:
                possible.append(str(cwd/host.name))
            if any((Path(arg) if Path(arg).is_absolute() else cwd/arg).resolve() == host for arg in possible):
                active.append(int(directory.name))
        except FileNotFoundError:
            continue
        except PermissionError as error:
            raise ValueError('No se pudo revisar un proceso de NetWatch; ejecuta el instalador con sus permisos.') from error
    return active


def require_stopped(target):
    active = active_processes(target)
    if active:
        raise ValueError('NetWatch sigue en ejecución (PID ' + ', '.join(map(str, active)) +
                         '). Detén el programa o su servicio y vuelve a intentar.')


@contextmanager
def instance_lock(target):
    try:
        import fcntl
    except ImportError:
        raise ValueError('La instalación se realiza en el Linux del Arduino UNO Q.') from None
    with open(Path(target)/'netwatch.lock', 'a') as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('NetWatch sigue en ejecución. Detén su proceso y vuelve a intentar.') from None
        try:
            require_stopped(target)
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def atomic_copy(source, target):
    descriptor, temporary = tempfile.mkstemp(prefix=target.name+'.update-', dir=target.parent)
    try:
        with os.fdopen(descriptor, 'wb') as handle:
            handle.write(source.read_bytes())
            handle.flush()
            os.fsync(handle.fileno())
        shutil.copymode(source, temporary)
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def backup_database(source, destination):
    with closing(sqlite3.connect(source.resolve().as_uri()+'?mode=ro', uri=True, timeout=10)) as database:
        with closing(sqlite3.connect(destination)) as copy:
            database.backup(copy)
            if copy.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
                raise ValueError('No se pudo verificar el respaldo SQLite: ' + source.name)
    os.chmod(destination, 0o600)


def make_backup(target, backup, report):
    backup.mkdir(parents=True, exist_ok=False, mode=0o700)
    os.chmod(backup, 0o700)
    for file in target.iterdir():
        if not file.is_file():
            continue
        if file.is_symlink() and file.suffix.lower() in ('.py', '.json', '.sqlite', '.sqlite3', '.db'):
            raise ValueError('Revisa el enlace simbólico antes de actualizar: ' + file.name)
        if file.suffix.lower() in ('.py', '.json'):
            shutil.copy2(file, backup/file.name)
            os.chmod(backup/file.name, 0o600)
        elif not file.name.endswith(('-wal', '-shm', '-journal')):
            with file.open('rb') as handle:
                sqlite_header = handle.read(16) == b'SQLite format 3\x00'
            if sqlite_header or file.suffix.lower() in ('.sqlite', '.sqlite3', '.db'):
                backup_database(file, backup/file.name)
    (backup/'actualizacion.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    os.chmod(backup/'actualizacion.json', 0o600)


def apply(package, target):
    package, target = Path(package).resolve(), Path(target).resolve()
    with instance_lock(target):
        report = preflight(package, target)
        if report['status'] == 'already_current':
            return report
        expected = json.loads((package/'VERSION_NETWATCH.json').read_text(encoding='utf-8'))['files']
        backup = target/'update_backups'/datetime.now().strftime('%Y%m%d-%H%M%S-%f')
        make_backup(target, backup, report)
        replaced = []
        bridge_created = False
        try:
            # La instantánea validada evita copiar un paquete que cambie a mitad de instalación.
            with tempfile.TemporaryDirectory(prefix='.netwatch-stage-', dir=target) as staging:
                stage = Path(staging)
                for name in FILES:
                    shutil.copy2(package/name, stage/name)
                    if sha(stage/name) != expected[name]:
                        raise ValueError('El paquete cambió durante la instalación: ' + name)
                    compile((stage/name).read_text(encoding='utf-8'), name, 'exec')
                require_stopped(target)
                bridge_created = ensure_bridge_auth(target)
                for name in FILES:
                    atomic_copy(stage/name, target/name)
                    replaced.append(name)
        except BaseException as error:
            failures = []
            for name in reversed(replaced):
                try:
                    if (backup/name).exists():
                        atomic_copy(backup/name, target/name)
                    else:
                        (target/name).unlink()
                except OSError as failure:
                    failures.append(name + ': ' + str(failure))
            if bridge_created:
                try:
                    (target/BRIDGE_AUTH_FILE).unlink()
                except OSError as failure:
                    failures.append(BRIDGE_AUTH_FILE + ': ' + str(failure))
            status = {'status': 'rollback_failed' if failures else 'rolled_back',
                      'error': str(error), 'failures': failures}
            (backup/'resultado.json').write_text(json.dumps(status, ensure_ascii=False, indent=2), encoding='utf-8')
            os.chmod(backup/'resultado.json', 0o600)
            if failures:
                raise RuntimeError('Actualización incompleta. Recupera el código del respaldo: '+str(backup)) from error
            raise
        (backup/'resultado.json').write_text(json.dumps({'status': 'updated'}), encoding='utf-8')
        os.chmod(backup/'resultado.json', 0o600)
        return {'status': 'updated', 'backup': str(backup), 'target': str(target), 'release': report['release'],
                'bridge_auth_file': str(target/BRIDGE_AUTH_FILE), 'bridge_auth_created': bridge_created}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', required=True, help='Carpeta python actual en la placa')
    parser.add_argument('--apply', action='store_true', help='Respaldar y actualizar con NetWatch detenido')
    args = parser.parse_args()
    package = Path(__file__).resolve().parent
    try:
        result = apply(package, args.target) if args.apply else preflight(package, args.target)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    except (OSError, ValueError, KeyError, RuntimeError, SyntaxError, sqlite3.DatabaseError) as error:
        parser.exit(2, 'Actualización detenida: '+str(error)+'\n')


if __name__ == '__main__':
    main()

