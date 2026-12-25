#!/bin/bash
# PID 1 of the lab VM.
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /dev/shm 2>/dev/null || { mkdir -p /dev/shm; mount -t tmpfs tmpfs /dev/shm; }
mkdir -p /dev/pts /run/sshd /out && mount -t devpts devpts /dev/pts
hostname argos-lab
ip link set lo up
ip addr add 10.66.0.1/32 dev lo
mkdir -p -m 700 /root/.ssh
ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519
cp /root/.ssh/id_ed25519.pub /root/.ssh/authorized_keys
ssh-keygen -A >/dev/null
/usr/sbin/sshd
(cd /srv && python3 -m http.server -b 127.0.0.1 8000 >/dev/null 2>&1 &)
echo "[guest] kernel $(uname -r)"
cd /opt/argos && python3 lab/evaluate.py 2>&1
sync
echo o > /proc/sysrq-trigger
sleep 10
