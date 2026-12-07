#!/usr/bin/env python3
"""Comprueba las sumas de la distribucion sin importar ni ejecutar el monitor."""
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def verify(root=ROOT):
    root = Path(root).resolve()
    manifest = root / 'SHA256SUMS'
    count = 0
    for line in manifest.read_text(encoding='utf-8').splitlines():
        if not line:
            continue
        expected, name = line.split('  ', 1)
        target = (root / name).resolve()
        if not target.is_relative_to(root) or target == root or not target.is_file():
            raise ValueError('Archivo ausente o ruta no valida: ' + name)
        if len(expected) != 64 or hashlib.sha256(target.read_bytes()).hexdigest() != expected:
            raise ValueError('Contenido diferente al paquete: ' + name)
        count += 1
    if not count:
        raise ValueError('El manifiesto no contiene archivos.')
    return count


if __name__ == '__main__':
    try:
        print('Paquete verificado: ' + str(verify()) + ' archivos.')
    except (OSError, ValueError) as error:
        raise SystemExit('Verificacion detenida: ' + str(error)) from None
