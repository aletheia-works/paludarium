#!/usr/bin/env bash
# Fetch the kernel kernel.json pins, refuse a deb whose SHA-256 differs, unpack
# the debs and make an initramfs with the modules the root disk needs.
#   kernel.sh <directory>
set -euo pipefail
out="$1"
here="$(cd "$(dirname "$0")" && pwd)"
pin="$here/kernel.json"
release="$(jq -er .release "$pin")"
mkdir -p "$out/debs" "$out/root"
while read -r sha256 url; do
  deb="$out/debs/$(basename "$url")"
  curl -fsSL --proto '=https' --retry 3 --max-time 300 -o "$deb" "$url"
  echo "$sha256  $deb" | sha256sum --strict -c -
  dpkg -x "$deb" "$out/root"
done < <(jq -er '.debs[] | "\(.sha256) \(.url)"' "$pin")
cd "$out"
modules="$(find root -type d -path "*/lib/modules/$release" | head -1)"
test -n "$modules"
base="${modules%/lib/modules/*}"
depmod -b "$base" "$release" || depmod -b "$base" -m /lib/modules "$release"

init="$out/initramfs"
mkdir -p "$init"/{bin,proc,sys,dev,newroot,mods}
cp "$(command -v busybox)" "$init/bin/busybox"
: > "$init/mods/order"
# One built into the kernel has no file, and modprobe says so.
for module in virtio_pci virtio_blk virtio_rng ext4; do
  modprobe -d "$out/$base" -S "$release" --show-depends "$module" 2> /dev/null |
    awk '$1 == "insmod" {print $2}' | while read -r file; do
      name="$(basename "$file" | sed 's/\.ko.*/.ko/')"
      [ -e "$init/mods/$name" ] && continue
      case "$file" in
        *.zst) zstd -dqc "$file" > "$init/mods/$name" ;;
        *) cp "$file" "$init/mods/$name" ;;
      esac
      echo "$name" >> "$init/mods/order"
    done || true
done
echo "initramfs modules: $(tr '\n' ' ' < "$init/mods/order")"
cat > "$init/init" <<'INIT'
#!/bin/busybox sh
b=/bin/busybox
$b mount -t proc proc /proc
$b mount -t sysfs sys /sys
$b mount -t devtmpfs dev /dev
while read -r m; do $b insmod /mods/$m || echo "insmod $m failed"; done < /mods/order
i=0
while [ ! -b /dev/vda ] && [ $i -lt 100 ]; do $b sleep 0.1; i=$((i + 1)); done
$b mount -t ext4 -o rw /dev/vda /newroot || { echo "NO ROOT"; $b reboot -f; }
$b mount --move /dev /newroot/dev
$b umount /sys
$b umount /proc
# As systemd does: pivot_root, not switch_root, so that this initramfs does not
# stay mounted below the root, where a mount namespace's copy would show it.
# vm-init unmounts it.
$b mkdir -p /newroot/initrd
$b pivot_root /newroot /newroot/initrd || { echo "NO PIVOT"; /bin/busybox reboot -f; }
cd /
exec /sbin/vm-init
INIT
chmod +x "$init/init"
(cd "$init" && find . | cpio -o -H newc --quiet | gzip -1) > "$out/initramfs.gz"
cp "root/boot/vmlinuz-$release" "$out/vmlinuz"
echo "$modules" > "$out/modules-dir"
