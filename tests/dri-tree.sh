#!/bin/bash
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sh "$src/tools/prepare-dri.sh" "$work/tree" 5143 abcd
python3 - "$work/tree" <<'PY'
from pathlib import Path
import sys

tree = Path(sys.argv[1]).resolve()
pci = tree / 'sys/devices/pci0000:00/0000:00:00.0'
node = pci / 'drm/renderD128'
assert (tree / 'dev/dri/renderD128').is_file()
assert (tree / 'sys/dev/char/226:128').resolve(strict=True) == node
assert (tree / 'sys/class/drm/renderD128').resolve(strict=True) == node
assert (tree / 'sys/bus/pci/devices/0000:00:00.0').resolve(strict=True) == pci
assert (tree / (node / 'device').readlink().relative_to('/')).resolve(strict=True) == pci
assert (pci / 'subsystem').resolve(strict=True) == tree / 'sys/bus/pci'
assert (tree / (node / 'subsystem').readlink().relative_to('/')).resolve(strict=True) == tree / 'sys/class/drm'
assert (pci / 'vendor').read_text() == '0x5143\n'
assert (pci / 'device').read_text() == '0xabcd\n'
assert (pci / 'subsystem_vendor').read_text() == '0x5143\n'
assert (pci / 'subsystem_device').read_text() == '0xabcd\n'
assert (pci / 'revision').read_text() == '0x00\n'
assert (pci / 'class').read_text() == '0x030000\n'
assert 'PCI_ID=5143:abcd\n' in (pci / 'uevent').read_text()
assert (node / 'dev').read_text() == '226:128\n'
print('ok   backing tree links, enumeration entry and PCI metadata')
PY
if sh "$src/tools/prepare-dri.sh" "$work/tree" 1234 5678 2>/dev/null; then
    echo 'FAIL overwrote existing tree'; exit 1
fi
for id in bad 12345 ghij; do
    if sh "$src/tools/prepare-dri.sh" "$work/bad" "$id" 0001 2>/dev/null; then
        echo 'FAIL invalid ID accepted'; exit 1
    fi
    test ! -e "$work/bad"
done
echo 'ok   invalid IDs and existing trees rejected before writes'
