#!/bin/bash
# PID 1 of the virtual machine: sets up what systemd and the differential job
# of ci.yml set up on the runner, runs /vm/run-suites.sh as the user runner and
# ends the machine.
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root
# The mounts, with systemd's flags, which some cases print.
mount --make-rshared /
mount -t proc -o nosuid,nodev,noexec proc /proc
# The initramfs, which pivot_root left here. umount reads /proc.
umount -l /initrd && rmdir /initrd
mount -t sysfs -o nosuid,nodev,noexec sysfs /sys
mount -o remount,nosuid,strictatime /dev
mkdir -p /dev/pts /dev/shm /dev/mqueue
mount -t devpts -o nosuid,noexec,gid=5,mode=620 devpts /dev/pts
mount -t tmpfs -o nosuid,nodev,strictatime,mode=1777 tmpfs /dev/shm
mount -t mqueue -o nosuid,nodev,noexec mqueue /dev/mqueue
mount -t tmpfs -o nosuid,nodev,mode=755 tmpfs /run
mount -t cgroup2 -o nosuid,nodev,noexec cgroup2 /sys/fs/cgroup
mount -t securityfs securityfs /sys/kernel/security
mount -t bpf -o nosuid,nodev,noexec,mode=700 bpf /sys/fs/bpf
ln -sf /proc/self/fd /dev/fd
ln -sf /proc/self/fd/0 /dev/stdin
ln -sf /proc/self/fd/1 /dev/stdout
ln -sf /proc/self/fd/2 /dev/stderr
# As udev's rules leave them.
chown root:tty /dev/tty /dev/ptmx
chmod 666 /dev/tty /dev/ptmx
hostname vm
ip link set lo up
# systemd's, then the differential job's (ci.yml says why each).
sysctl -q -w kernel.pid_max=4194304
sysctl -q -w kernel.core_pattern=core kernel.core_uses_pid=0 net.unix.max_dgram_qlen=10
sysctl -q -w fs.protected_hardlinks=1 fs.protected_symlinks=1 fs.protected_fifos=1 fs.protected_regular=2
[ -e /proc/sys/kernel/apparmor_restrict_unprivileged_userns ] &&
  sysctl -q -w kernel.apparmor_restrict_unprivileged_userns=0
ulimit -Sc 0
echo "Linux $(uname -r) is up, $(cut -d' ' -f1 /proc/uptime) s after it started"
chmod 666 /dev/console
install -d -o runner -g runner /vm/logs
uname -r > /vm/kernel
setpriv --reuid=runner --regid=runner --init-groups --reset-env \
  env PATH="$PATH" HOME=/home/runner bash /vm/run-suites.sh > /vm/log 2>&1
dmesg > /vm/dmesg
date > /vm/finished
sync
mount -o remount,ro / 2> /dev/null
# At once, in this write, whatever the other CPUs do: boot.sh's -no-reboot ends
# QEMU at a reset. A power-off comes later and waits for a CPU that is locked up.
echo b > /proc/sysrq-trigger
