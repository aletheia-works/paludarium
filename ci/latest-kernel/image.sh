#!/usr/bin/env bash
# Make the root disk: Ubuntu 26.04 with what the tests call, the kernel's modules and run-suites.sh.
#   image.sh <kernel directory> <disk> <size> <directory stage.sh made> <path on the disk>
set -euo pipefail
kernel="$1"
disk="$2"
size="$3"
stage="$4"
workspace="$5"
here="$(cd "$(dirname "$0")" && pwd)"
root="$(mktemp -d)/root"
mkdir -p "$root"
docker pull -q ubuntu:26.04
docker inspect --format '{{index .RepoDigests 0}}' ubuntu:26.04
name="vm-root-$$"
# sudo is sudo.ws or sudo-rs: take the runner's, as they give a command
# different limits.
docker run --name "$name" -e SUDO="$(readlink -f "$(command -v sudo)")" ubuntu:26.04 bash -euc '
  export DEBIAN_FRONTEND=noninteractive
  apt-get -qq update
  apt-get -qq install -y --no-install-recommends musl-tools gcc libc6-dev binutils python3 sudo kmod iproute2 \
    procps util-linux psmisc libcap2-bin attr acl file > /dev/null
  if [ "$(readlink -f /usr/bin/sudo)" != "$SUDO" ]; then
    apt-get -qq install -y --no-install-recommends sudo-rs > /dev/null
    update-alternatives --set sudo "$SUDO"
  fi
  useradd -m -u 1001 -s /bin/bash runner
  echo "runner ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/runner
  chmod 440 /etc/sudoers.d/runner'
docker export "$name" | sudo tar -x -C "$root"
docker rm "$name" > /dev/null
printf '127.0.0.1 localhost vm\n::1 localhost ip6-localhost\n' | sudo tee "$root/etc/hosts" > /dev/null
sudo rm -f "$root/.dockerenv"
sudo mkdir -p "$root/usr/lib/modules" "$root/vm"
sudo cp -a "$kernel/$(cat "$kernel/modules-dir")" "$root/usr/lib/modules/"
sudo install -m 755 "$here/vm-init.sh" "$root/usr/sbin/vm-init"
sudo install -m 755 "$here/run-suites.sh" "$root/vm/run-suites.sh"
# The guests that Cargo and rustc build come from the host; their build scripts find them in place.
printf '#!/bin/sh\nexit 0\n' | sudo tee "$root/usr/local/bin/cargo" "$root/usr/local/bin/rustc" > /dev/null
sudo chmod 755 "$root/usr/local/bin/cargo" "$root/usr/local/bin/rustc"
sudo mkdir -p "$root$workspace"
sudo cp -a "$stage/." "$root$workspace/"
echo "$workspace" | sudo tee "$root/vm/workspace" > /dev/null
sudo chown -R 1001:1001 "$root/home/runner"
sudo du -sh "$root"
truncate -s "$size" "$disk"
sudo mkfs.ext4 -q -F -d "$root" "$disk"
sudo chown "$(id -u)" "$disk"
sudo rm -rf "$root"
