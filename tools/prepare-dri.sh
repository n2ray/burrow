#!/bin/sh
set -eu
if [ "$#" -ne 3 ]; then
    echo "usage: prepare-dri.sh NEW_DIRECTORY VENDOR_HEX DEVICE_HEX" >&2
    exit 2
fi
tree=$1 vendor=$2 device=$3
for id in "$vendor" "$device"; do
    case $id in
        ???? ) ;;
        * ) echo "PCI IDs must have four hex digits" >&2; exit 2 ;;
    esac
    case $id in *[!0-9a-fA-F]*) echo "Invalid PCI ID" >&2; exit 2 ;; esac
done
umask 022
mkdir "$tree"
mkdir -p "$tree/dev/dri" "$tree/sys/dev/char" "$tree/sys/class/drm" \
    "$tree/sys/bus/pci/devices" "$tree/sys/devices/pci0000:00/0000:00:00.0/drm/renderD128"
: > "$tree/dev/dri/renderD128"
pci="$tree/sys/devices/pci0000:00/0000:00:00.0"
printf '0x%s\n' "$vendor" > "$pci/vendor"
printf '0x%s\n' "$device" > "$pci/device"
printf '0x%s\n' "$vendor" > "$pci/subsystem_vendor"
printf '0x%s\n' "$device" > "$pci/subsystem_device"
printf '0x00\n' > "$pci/revision"
printf '0x030000\n' > "$pci/class"
printf 'PCI_SLOT_NAME=0000:00:00.0\nPCI_ID=%s:%s\nPCI_SUBSYS_ID=%s:%s\nPCI_CLASS=30000\n' \
    "$vendor" "$device" "$vendor" "$device" > "$pci/uevent"
printf '226:128\n' > "$pci/drm/renderD128/dev"
printf 'MAJOR=226\nMINOR=128\nDEVNAME=dri/renderD128\n' > "$pci/drm/renderD128/uevent"
ln -s ../../../bus/pci "$pci/subsystem"
ln -s /sys/devices/pci0000:00/0000:00:00.0 "$pci/drm/renderD128/device"
ln -s /sys/class/drm "$pci/drm/renderD128/subsystem"
ln -s ../../devices/pci0000:00/0000:00:00.0/drm/renderD128 "$tree/sys/dev/char/226:128"
ln -s ../../devices/pci0000:00/0000:00:00.0/drm/renderD128 "$tree/sys/class/drm/renderD128"
ln -s ../../../devices/pci0000:00/0000:00:00.0 "$tree/sys/bus/pci/devices/0000:00:00.0"
