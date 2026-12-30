# shellcheck shell=bash
# blank-disk.sh: may this disk be prepared for the first time?
#
# Sourced by luks-setup (/data) and container-volumes-setup (the app disk).
# Both prepare a NEW disk at the first boot. "No LUKS header" and "no volume
# group" do not mean new: a damaged disk, or one that cannot be read at that
# moment, gives the same answers (cryptsetup isLuks says "not LUKS" on a device
# that only returns errors), and preparing that one destroys what it holds. So
# a disk is prepared only when it reads back blank.
#
# This guards against accidents. Whoever controls the host can destroy or
# replace the disk anyway.

# disk_is_blank DEVICE [SKIP]
#
# 0: every byte looked at is zero. 1: something is written there. 2: it could
# not be read, which is never "blank".
#
# Looks at the first 32 MiB, the last 4 MiB, and 256 samples of 1 MiB spread
# over the whole device. A volume formatted by us has ciphertext and integrity
# tags all over it, so a wiped header alone never makes it look blank. SKIP
# leaves out that many MiB at the start.
disk_is_blank() {
    local dev=$1 skip=${2:-0} mib=1048576 size blocks i at step
    size=$(blockdev --getsize64 "$dev" 2>/dev/null) || return 2
    [[ "$size" =~ ^[0-9]+$ ]] && [ "$size" -gt 0 ] || return 2
    blocks=$((size / mib))
    [ "$blocks" -gt "$skip" ] || return 2

    _range_is_zero "$dev" "$skip" 32 || return $?
    if [ "$blocks" -gt $((skip + 36)) ]; then
        _range_is_zero "$dev" $((blocks - 4)) 5 || return $?
        step=$(((blocks - skip) / 256))
        [ "$step" -ge 1 ] || step=1
        i=0
        while [ "$i" -lt 256 ]; do
            at=$((skip + i * step))
            [ "$at" -lt "$blocks" ] || break
            _range_is_zero "$dev" "$at" 1 || return $?
            i=$((i + 1))
        done
    fi
    return 0
}

# _range_is_zero DEVICE FIRST COUNT, in MiB. Same answers as disk_is_blank.
_range_is_zero() {
    local n
    n=$(
        set -o pipefail
        dd if="$1" bs=1M skip="$2" count="$3" iflag=fullblock 2>/dev/null | tr -d '\000' | wc -c
    ) || return 2
    [ "$n" -eq 0 ] || return 1
}
