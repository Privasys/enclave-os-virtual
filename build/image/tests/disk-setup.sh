#!/bin/bash
# Which disk may a boot prepare? Runs luks-setup (as far as its format
# decision) and container-volumes-setup on loop devices, as root:
#
#   sudo bash build/image/tests/disk-setup.sh
#
# Refuses to run on a machine that has a volume group named "containers".
set -u
SRC=$(cd "$(dirname "$0")/../mkosi.extra/usr" && pwd)
W=$(mktemp -d)
cp "$SRC/lib/enclave-os/blank-disk.sh" "$SRC/bin/luks-setup" "$SRC/bin/container-volumes-setup" "$W/"
sed -i 's/\r$//' "$W"/*
cd "$W" || exit 1
vgs containers >/dev/null 2>&1 && { echo "a containers group exists, stop"; exit 1; }
pass=0; fail=0
ok() { if [ "$2" = "$3" ]; then pass=$((pass+1)); echo "ok   $1"; else fail=$((fail+1)); echo "FAIL $1: got $2 want $3"; fi; }
disk() { truncate -s 300M $W/$1.img; losetup -f --show $W/$1.img; }
. $W/blank-disk.sh
b() { disk_is_blank "$@"; echo $?; }
D=$(disk a)
ok "new disk is blank" "$(b $D)" 0
echo x | dd of=$D bs=1 seek=$((299*1048576+77)) conv=notrunc status=none; ok "a byte near the end" "$(b $D)" 1
dd if=/dev/zero of=$D bs=1M count=300 status=none; echo x | dd of=$D bs=1 seek=100 conv=notrunc status=none; ok "a byte at the start" "$(b $D)" 1; ok "start skipped" "$(b $D 1)" 0
dmsetup create shbad --table "0 614400 error"; ok "unreadable" "$(b /dev/mapper/shbad)" 2; ok "missing" "$(b /dev/nope)" 2
# half readable: errors from 150 MiB on
dmsetup create shhalf --table "0 307200 zero
307200 307200 error"; ok "half unreadable" "$(b /dev/mapper/shhalf)" 2
# luks-setup: cut at the key step, print the decision
sed -e "s#/usr/lib/enclave-os/#$W/#; s#^LUKS_DIR=.*#LUKS_DIR=$W/run#" luks-setup | sed '/^# ── 1. Resolve the DEK/,$d' | sed 's#/dev/disk/by-id/google-data#$TESTDISK#g' > ls-cut; echo 'echo "DECISION new=${NEW_DISK:-0}"' >> ls-cut
ls_run() { TESTDISK=$1 bash ls-cut 2>&1 | grep -o 'DECISION new=.\|refusing to format it' | head -1; }
dd if=/dev/zero of=$D bs=1M count=300 status=none
ok "/data: new disk" "$(ls_run $D)" "DECISION new=1"
echo k | cryptsetup luksFormat --type luks2 --pbkdf pbkdf2 --iter-time 100 --batch-mode --key-file=- $D
ok "/data: LUKS disk" "$(ls_run $D)" "DECISION new=0"
echo k | cryptsetup open --key-file=- $D shd; dd if=/dev/zero of=/dev/mapper/shd bs=1M status=none 2>/dev/null; cryptsetup close shd
dd if=/dev/zero of=$D bs=1M count=32 conv=notrunc status=none
S=$(sha256sum <$D); ok "/data: wiped header" "$(ls_run $D)" "refusing to format it"; ok "/data: nothing written" "$(sha256sum <$D)" "$S"
ok "/data: unreadable" "$(ls_run /dev/mapper/shbad)" "refusing to format it"
dd if=/dev/zero of=$D bs=1M count=300 status=none; mkfs.ext4 -q $D; ok "/data: another filesystem" "$(ls_run $D)" "refusing to format it"
# container-volumes-setup
cv() { sed -e "s#/usr/lib/enclave-os/#$W/#; s#/dev/disk/by-id/google-containers#$1#g; s#/run/containers#$W/rc#" container-volumes-setup > cv-t; bash cv-t >cv.log 2>&1; echo $?; }
C=$(disk c)
ok "app disk: new" "$(cv $C)" 0; ok "app disk: group made" "$(vgs --noheadings -o vg_name containers 2>/dev/null | tr -d ' ')" containers
ok "app disk: second boot" "$(cv $C)" 0
lvcreate -q -y -L 200M -n vol-x containers >/dev/null 2>&1; dd if=/dev/urandom of=/dev/containers/vol-x bs=1M count=200 status=none 2>/dev/null; vgchange -an containers >/dev/null 2>&1
dd if=/dev/zero of=$C bs=1M count=1 conv=notrunc status=none; S=$(sha256sum <$C)
ok "app disk: LVM label wiped" "$(cv $C)" 1; ok "app disk: nothing written" "$(sha256sum <$C)" "$S"
ok "app disk: unreadable" "$(cv /dev/mapper/shbad)" 1
dd if=/dev/zero of=$C bs=1M count=300 status=none; pvcreate -q $C >/dev/null 2>&1; ok "app disk: PV, no group" "$(cv $C)" 0; ok "group made" "$(vgs --noheadings -o vg_name 2>/dev/null | tr -d ' ')" containers
vgremove -f -y containers >/dev/null 2>&1; dmsetup remove shbad shhalf; losetup -d $D $C; rm -rf "$W"
cd /; echo "$pass passed, $fail failed"; [ "$fail" -eq 0 ]
