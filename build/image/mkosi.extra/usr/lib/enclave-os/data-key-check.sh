# Check-only boot, sourced by luks-setup before anything else.
#
# A disk attached under the name "data-check" instead of "data" is a copy of
# some enclave's /data. This boot then only answers whether the vaults still
# give the key of that disk and whether the key opens its header, prints the
# answer on the console, and powers off. Nothing is mounted, formatted,
# written, created or registered, and luks-setup never returns, so neither
# /data nor anything ordered after it starts: no container volumes, no
# containerd, no Caddy, no manager.
#
# The disk's name is the switch, and it can only make the boot do less. A copy
# under that name is never found by the normal path, so if this check does not
# run, the machine still cannot come up as the enclave the disk belongs to.

DATA_CHECK_DISKS="/dev/disk/by-id/google-data-check /dev/disk/by-id/virtio-data-check"

check_only_boot() {
    local d disk=""
    udevadm settle --timeout=30 || true
    for d in $DATA_CHECK_DISKS; do
        if [ -e "$d" ]; then disk=$d; break; fi
    done
    [ -n "$disk" ] || return 0

    echo "luks-setup: $disk is attached: CHECK-ONLY BOOT, this machine powers off after it"
    timeout 1200 /usr/sbin/manager-bootstrap check-dek --device "$disk" ||
        echo "DATA KEY CHECK: result=unknown reason=\"the check did not finish\""
    sync
    systemctl --force poweroff || true
    sleep 120
    systemctl --force --force poweroff || true
    # Never back to luks-setup, whatever happened above.
    while :; do sleep 60; done
}
