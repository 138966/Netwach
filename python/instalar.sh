#!/usr/bin/env bash
set -euo pipefail
package_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
target_dir="${1:-$HOME/ArduinoApps/interfazdis/python}"
if [[ $# -gt 1 ]]; then
  printf 'Uso: bash instalar.sh [carpeta_actual_de_NetWatch]\n' >&2
  exit 2
fi
python3 "$package_dir/actualizar_netwatch.py" --target "$target_dir" --apply
printf '\nINSTALACION COMPLETADA. Inicia NetWatch desde su carpeta habitual.\n'
