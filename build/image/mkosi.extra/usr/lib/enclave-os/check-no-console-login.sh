# Sourced by postinst-common.sh in the production profile only: fails the
# build unless no account can log in and no console path to a shell is left.
# The dev profile keeps its shell and never runs this.

fail=0

# Every account in /etc/shadow is locked ("!" or "*" first) and none is empty.
while IFS=: read -r name pw _; do
    case "$pw" in
        '!'*|'*'*) ;;
        *) echo "FATAL: account $name can log in (password field not locked)" >&2; fail=1 ;;
    esac
done < /etc/shadow

# Every login and shell unit on a console is masked.
for unit in getty.target getty@.service serial-getty@.service \
    serial-getty@ttyS0.service console-getty.service debug-shell.service; do
    if [ "$(readlink "/etc/systemd/system/$unit")" != /dev/null ]; then
        echo "FATAL: $unit is not masked" >&2
        fail=1
    fi
done

# Emergency and rescue power the TD off.
for unit in emergency rescue; do
    if ! grep -qx 'ExecStart=/usr/bin/systemctl --force poweroff' \
        "/etc/systemd/system/$unit.service.d/50-poweroff.conf" 2>/dev/null; then
        echo "FATAL: $unit.service does not power off" >&2
        fail=1
    fi
done

# No PAM module accepts an empty password.
if grep -rqw nullok /etc/pam.d; then
    echo "FATAL: a PAM module still accepts an empty password (nullok)" >&2
    fail=1
fi

if [ "$fail" -ne 0 ]; then
    exit 1
fi
echo "production profile: no console login, every account locked"
