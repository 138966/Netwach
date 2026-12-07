#!/usr/bin/env python3
"""Prepara una instalacion nueva sin reemplazar credenciales ni inventarios."""
import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'python'))
import actualizar_netwatch as updater
import netwatch_network as network


def write_new(path, data):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
        handle.flush()
        os.fsync(handle.fileno())


def validate_auth(settings):
    if not isinstance(settings, dict) or settings.get('algorithm') != 'pbkdf2_sha256':
        raise ValueError('Conserva auth.json y revisa su formato antes de continuar.')
    if not isinstance(settings.get('username'), str) or not settings['username']:
        raise ValueError('El usuario guardado no es valido.')
    iterations = settings.get('iterations')
    if type(iterations) is not int or not 100000 <= iterations <= 2000000:
        raise ValueError('Los parametros de auth.json no son validos.')
    if len(bytes.fromhex(settings.get('salt', ''))) != 16 or len(bytes.fromhex(settings.get('password_hash', ''))) != 32:
        raise ValueError('El hash de auth.json no es valido.')


def prepare(python_dir, username, password=None):
    """El llamador mantiene el bloqueo del monitor durante la preparacion."""
    python_dir = Path(python_dir)
    if not python_dir.is_dir():
        raise ValueError('No existe la carpeta python indicada.')
    auth = python_dir / 'auth.json'
    bridge = python_dir / 'bridge_auth.json'
    config = python_dir / 'config.json'
    identity = python_dir / 'network_identity.json'
    for path in (auth, bridge, config, identity):
        if path.is_symlink():
            raise ValueError('Revisa el enlace simbolico de ' + path.name)
    # Validar antes de crear archivos; los existentes se conservan.
    if auth.exists():
        validate_auth(json.loads(auth.read_text(encoding='utf-8')))
    else:
        if not isinstance(username, str) or not username.strip() or len(username) > 100:
            raise ValueError('El usuario debe tener de 1 a 100 caracteres.')
        if not isinstance(password, str) or not 12 <= len(password) <= 256:
            raise ValueError('La contrasena nueva debe tener de 12 a 256 caracteres.')
    if bridge.exists():
        updater.validate_bridge_auth(bridge)
    if identity.exists():
        network.load_config(identity)
    if config.exists() and not isinstance(json.loads(config.read_text(encoding='utf-8')), dict):
        raise ValueError('config.json debe ser un objeto JSON.')
    created = []
    if not auth.exists():
        salt = secrets.token_hex(16)
        iterations = 310000
        settings = {
            'username': username, 'salt': salt, 'iterations': iterations,
            'algorithm': 'pbkdf2_sha256',
            'password_hash': hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), bytes.fromhex(salt), iterations).hex(),
        }
        write_new(auth, settings)
        created.append(auth.name)
    if not config.exists():
        write_new(config, {'site': 'Mi red', 'tg_token': '', 'tg_chat': '', 'port_audit_seconds': 300})
        created.append(config.name)
    if not identity.exists():
        write_new(identity, network.empty_config())
        created.append(identity.name)
    if updater.ensure_bridge_auth(python_dir):
        created.append(bridge.name)
    return created


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--python-dir', type=Path, default=ROOT / 'python')
    parser.add_argument('--username', default='admin')
    args = parser.parse_args()
    if not sys.platform.startswith('linux'):
        parser.exit(2, 'Ejecuta la preparacion en el Linux del Arduino UNO Q.\n')
    try:
        with updater.instance_lock(args.python_dir):
            password = None
            if not (args.python_dir / 'auth.json').exists():
                password = getpass.getpass('Contrasena nueva del panel (minimo 12 caracteres): ')
                if getpass.getpass('Repite la contrasena: ') != password:
                    raise ValueError('Las contrasenas no coinciden; no se guardaron cambios.')
            created = prepare(args.python_dir, args.username, password)
        print('Preparacion terminada. Archivos creados: ' + (', '.join(created) if created else 'ninguno; se conservaron los existentes'))
        print('La contrasena y el token del puente no se muestran en la salida.')
    except (OSError, ValueError, TypeError) as error:
        parser.exit(2, 'Preparacion detenida: ' + str(error) + '\n')


if __name__ == '__main__':
    main()
