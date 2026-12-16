#!/usr/bin/env bash
# Boot the disk under KVM, then copy what the suites left in /vm to <results>.
# Without KVM this fails: QEMU's own CPU is not evidence of what x86-64 does.
#   boot.sh <kernel directory> <disk> <memory in MiB> <seconds> <results>
set -euo pipefail
kernel="$1"
disk="$2"
memory="$3"
limit="$4"
results="$5"
started=$SECONDS
timeout --foreground "$limit" qemu-system-x86_64 -accel kvm -cpu host -smp "$(nproc)" -m "$memory" \
  -nodefaults -no-user-config -display none -no-reboot -nic none -device virtio-rng-pci -serial stdio \
  -drive "file=$disk,format=raw,if=virtio,cache=unsafe,aio=threads" \
  -kernel "$kernel/vmlinuz" -initrd "$kernel/initramfs.gz" \
  -append "console=ttyS0 quiet panic=-1" < /dev/null || echo "QEMU ended with $?"
echo "QEMU ran for $((SECONDS - started)) s"
mkdir -p "$results"
mnt="$(mktemp -d)"
# A machine stopped by the limit leaves a journal that a read-only mount cannot replay.
sudo mount -o loop,ro "$disk" "$mnt" || sudo mount -o loop,ro,noload "$disk" "$mnt"
sudo cp -r "$mnt/vm/." "$results/"
sudo umount "$mnt"
sudo chown -R "$(id -u)" "$results"
if [ ! -s "$results/finished" ]; then
  echo "The virtual machine did not get through every suite (its limit is $limit s)."
  exit 1
fi
