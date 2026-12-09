#!/bin/sh
# The backing files of the phone's DRM render node: what Burrow binds into the guest so that a program which only
# looks at /dev/dri (libdrm's enumeration, and therefore a browser's) finds the phone's GPU.
#
#   prepare-dri.sh NEW_DIRECTORY VENDOR_HEX DEVICE_HEX
#
# NEW_DIRECTORY does not exist yet; on failure nothing of it is left behind. The device itself lives in the PCI bus
# tree, and the two names libdrm knows it by are links to it, as the kernel's sysfs has them:
#
#   dev/dri/renderD128                       an empty file, so the name is in the directory listing - the binding on
#                                            that exact path is what opens /dev/kgsl-3d0
#   sys/bus/pci/devices/0000:00:00.0/        a directory, not a link: it sits under a binding root, so it is only
#                                            ever reached through the walker
#       vendor, device, subsystem_vendor, subsystem_device, class, revision, uevent
#                                            what libdrm reads for a device, and what a browser's PCI scan reads;
#                                            uevent carries PCI_SLOT_NAME, which libdrm requires
#       subsystem -> /sys/bus/pci
#       drm/renderD128/{dev,uevent}          226:128 - the name libdrm looks a render node up by
#       drm/renderD128/device -> /sys/bus/pci/devices/0000:00:00.0
#       drm/renderD128/subsystem -> /sys/class/drm
#   sys/dev/char/226:128                     -> the render node (drmNodeIsDRM and the fd lookups stat this)
#   sys/class/drm/renderD128                 -> the render node
#
# The links are absolute guest paths, which is what makes one tree serve all three names: a Burrow binding's guest path
# cannot hold the ':' the device's own name has, so /sys/bus/pci, /sys/dev/char and /sys/class/drm are the only paths
# bound, and every link names the device by a guest path that is bound.
set -eu

if [ "$#" -ne 3 ]; then
    echo "usage: prepare-dri.sh NEW_DIRECTORY VENDOR_HEX DEVICE_HEX" >&2
    exit 2
fi

tree=$1 vendor=$2 device=$3
for id in "$vendor" "$device"; do
    case $id in
        [0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]) ;;
        *) echo "PCI IDs are four hex digits: '$id'" >&2; exit 2 ;;
    esac
done

pci_device=/sys/bus/pci/devices/0000:00:00.0
node=$pci_device/drm/renderD128

umask 022
mkdir "$tree"
mkdir -p "$tree/dev/dri" "$tree/sys/bus/pci/devices" "$tree$node" "$tree/sys/dev/char" "$tree/sys/class/drm"

# The name, for readdir; the device comes from the binding on this path.
: > "$tree/dev/dri/renderD128"

pci="$tree$pci_device"
printf '0x%s\n' "$vendor"    > "$pci/vendor"
printf '0x%s\n' "$device"    > "$pci/device"
printf '0x%s\n' "$vendor"    > "$pci/subsystem_vendor"
printf '0x%s\n' "$device"    > "$pci/subsystem_device"
printf '0x030000\n'          > "$pci/class"          # display controller: what a GPU scan keeps
printf '0x00\n'              > "$pci/revision"
printf 'PCI_SLOT_NAME=0000:00:00.0\nPCI_ID=%s:%s\nPCI_SUBSYS_ID=%s:%s\nPCI_CLASS=30000\n' \
    "$vendor" "$device" "$vendor" "$device" > "$pci/uevent"
printf '226:128\n'           > "$tree$node/dev"
printf 'MAJOR=226\nMINOR=128\nDEVNAME=dri/renderD128\n' > "$tree$node/uevent"

ln -s /sys/bus/pci "$pci/subsystem"
ln -s "$pci_device" "$tree$node/device"
ln -s /sys/class/drm "$tree$node/subsystem"
ln -s "$node" "$tree/sys/dev/char/226:128"
ln -s "$node" "$tree/sys/class/drm/renderD128"
