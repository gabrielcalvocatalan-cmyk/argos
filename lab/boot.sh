#!/bin/bash
# Runs inside the lab container: root filesystem -> disk image -> VM -> results.
set -euo pipefail
kernel=$(ls /guest/boot/vmlinuz-* | head -1)
echo "[lab] guest kernel: ${kernel##*/vmlinuz-}"
mke2fs -q -t ext4 -d /guest /tmp/disk.img 4G

accel=(-accel tcg -cpu max)
[ -w /dev/kvm ] && accel=(-accel kvm -cpu host)
timeout "${LAB_TIMEOUT:-600}" qemu-system-x86_64 "${accel[@]}" -smp 2 -m 2G \
  -nographic -no-reboot -nic none -kernel "$kernel" \
  -drive file=/tmp/disk.img,format=raw,if=virtio \
  -append "root=/dev/vda rw console=ttyS0 quiet panic=-1 lsm=landlock,lockdown,yama,bpf init=/opt/argos/lab/init.sh"

debugfs -R "rdump /out /" /tmp/disk.img 2>/dev/null
ls -l /out
[ -s /out/results.json ]
