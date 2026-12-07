#!/usr/bin/env bash
set -euo pipefail
repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
venv_python="${NETWATCH_VENV_PYTHON:-$HOME/.venvs/netwatch/bin/python}"
if [[ ! -x "$venv_python" ]]; then
    printf 'Crea el entorno virtual indicado en el README: %s\n' "$venv_python" >&2
    exit 2
fi
if [[ ! -f "$repo_dir/python/auth.json" || ! -f "$repo_dir/python/bridge_auth.json" ]]; then
    printf 'Ejecuta primero scripts/preparar_netwatch.py con el Python del entorno virtual.\n' >&2
    exit 2
fi
# Capturar la ruta del entorno antes de sudo mantiene sus paquetes disponibles.
exec sudo -- "$venv_python" "$repo_dir/python/netwatch_host.py"
