#!/usr/bin/env bash
# Serve a dedicated Termux lab share only through the approved HCP SMB relay.
set +x
set -euo pipefail
umask 077

die() {
    printf '{"schema":"hcp.smb-termux.v1","event":"denied","reason":"%s"}\n' "$1" >&2
    exit 1
}

if [ "$#" -ne 6 ] || { [ "$1" != start ] && [ "$1" != resume ]; }; then
    printf '%s\n' 'Usage: bash HCP_SMB_Termux.sh start smoke|full PHONE_USB_IP WINDOWS_USB_IP PREFIX SECONDS' \
        '       bash HCP_SMB_Termux.sh resume RUN_DIR PHONE_USB_IP WINDOWS_USB_IP PREFIX SECONDS' >&2
    exit 2
fi
action=$1
duration=$6
[[ "$duration" =~ ^[1-9][0-9]{0,4}$ ]] && [ "$duration" -le 14400 ] || die invalid_duration

for command in python openssl smbd smbpasswd testparm; do
    if ! command -v "$command" >/dev/null 2>&1; then
        printf 'Termux dependency missing: %s. Install official python, openssl and samba packages as needed.\n' "$command" >&2
        die dependency_missing
    fi
done

home_dir=$(cd -- "$HOME" && pwd -P)
[[ "$home_dir" =~ ^/[A-Za-z0-9_./-]+$ ]] || die unsupported_termux_home
script_dir=$(cd -- "$(dirname -- "$0")" && pwd -P)
account=$(whoami)
[[ "$account" =~ ^u[0-9]+_a[0-9]+$ ]] || die expected_unprivileged_termux_account
base="$home_dir/.hcp-smb-lab"
if [ ! -e "$base" ] && [ ! -L "$base" ]; then
    mkdir -m 700 -- "$base" || die lab_directory_unavailable
fi
[ -d "$base" ] && [ -O "$base" ] && [ ! -L "$base" ] || die unsafe_lab_directory

peer_dir="$home_dir/.hcp-usb-peer-pilot-v1"
cert="$peer_dir/identity/phone-cert.pem"
key="$peer_dir/identity/phone-key.pem"
pairing="$peer_dir/peer-v2.sha256"
windows_cert="$script_dir/windows-cert.pem"
for path in "$cert" "$key" "$pairing" "$windows_cert" "$script_dir/hcp_usb_smb.py"; do
    [ -f "$path" ] && [ -s "$path" ] && [ ! -L "$path" ] || die missing_pairing_or_relay
done
approved=$(cat -- "$pairing")
[[ "$approved" =~ ^[0-9a-fA-F]{64}$ ]] || die invalid_existing_approval
approved=${approved,,}
actual=$(openssl x509 -in "$windows_cert" -outform DER | openssl dgst -sha256 -r) || die invalid_peer_certificate
[ "${actual%% *}" = "$approved" ] || die windows_certificate_not_previously_approved

if [ "$action" = start ]; then
    mode=$2
    [ "$mode" != 100gb ] || mode=full
else
    run_dir=$(cd -- "$2" && pwd -P) || die unknown_run
    relative=${run_dir#"$base"/run.}
    [ "$run_dir" = "$2" ] && [[ "$relative" =~ ^[A-Za-z0-9]{8}$ ]] &&
        [ -O "$run_dir" ] && [ ! -L "$run_dir" ] || die unsafe_run_path
    [ -f "$run_dir/mode" ] && [ ! -L "$run_dir/mode" ] || die missing_run_mode
    mode=$(cat -- "$run_dir/mode")
fi

case "$mode" in
    smoke) planned=33554432 ;;
    full) planned=100000000000 ;;
    *) die invalid_mode ;;
esac
headroom=20000000000

available_bytes() {
    python -I -B -c 'import os, sys; info = os.statvfs(sys.argv[1]); print(info.f_bavail * info.f_frsize)' "$1"
}

if [ "$action" = start ]; then
    available=$(available_bytes "$base") || die capacity_unknown
    [ "$available" -ge "$((planned + headroom))" ] || die insufficient_space_for_run
    run_dir=$(mktemp -d "$base/run.XXXXXXXX") || die lab_directory_unavailable
    mkdir -m 700 -- "$run_dir/share" "$run_dir/private" "$run_dir/state" "$run_dir/cache" \
        "$run_dir/locks" "$run_dir/pid" "$run_dir/logs"
    printf '%s\n' "$mode" > "$run_dir/mode"
    printf '%s\n' "$approved" > "$run_dir/smb-peer.sha256"
    python -I -B -c 'import sys, uuid; from pathlib import Path; Path(sys.argv[1]).write_bytes((str(uuid.uuid4()) + "\n").encode("ascii"))' \
        "$run_dir/share/.hcp-smb-volume-v1"
    : > "$run_dir/run.lock"
fi

for path in share private state cache locks pid logs; do
    [ -d "$run_dir/$path" ] && [ -O "$run_dir/$path" ] && [ ! -L "$run_dir/$path" ] || die unsafe_run_directory
done
for path in run.lock smb-peer.sha256; do
    [ -f "$run_dir/$path" ] && [ -O "$run_dir/$path" ] && [ ! -L "$run_dir/$path" ] || die unsafe_run_file
done
[ "$(cat -- "$run_dir/smb-peer.sha256")" = "$approved" ] || die run_approval_changed
exec 9<>"$run_dir/run.lock"
python -I -B -c 'import fcntl; fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)' 2>/dev/null || die run_lock_unavailable

share="$run_dir/share"
run_id=$(python -I -B - "$share" "$planned" <<'PY'
import stat
import sys
import uuid
from pathlib import Path

share = Path(sys.argv[1])
planned = int(sys.argv[2])
marker = share / ".hcp-smb-volume-v1"
payload = share / "hcp-capacity-payload.bin"
try:
    members = set(share.iterdir())
    if members not in ({marker}, {marker, payload}):
        raise ValueError("unexpected directory contents")
    marker_stat = marker.lstat()
    if not stat.S_ISREG(marker_stat.st_mode) or marker_stat.st_nlink != 1 or marker_stat.st_size != 37:
        raise ValueError("invalid marker object")
    with marker.open("rb") as stream:
        raw = stream.read(38)
    marker_id = uuid.UUID(raw.decode("ascii").strip())
    if marker_id.version != 4 or raw != (str(marker_id) + "\n").encode("ascii"):
        raise ValueError("invalid marker")
    if payload in members:
        payload_stat = payload.lstat()
        if not stat.S_ISREG(payload_stat.st_mode) or payload_stat.st_nlink != 1 or payload_stat.st_size > planned:
            raise ValueError("invalid payload object")
except (OSError, ValueError):
    sys.exit(1)
print(marker_id)
PY
) || die unsafe_share_contents

available=$(available_bytes "$share") || die capacity_unknown
[ "$available" -ge "$headroom" ] || die minimum_headroom_unavailable

conf="$run_dir/smb.conf"
if [ "$action" = start ]; then
    (set -C; cat > "$conf" <<EOF
[global]
    server role = standalone server
    security = user
    workgroup = WORKGROUP
    netbios name = HCP-PHONE
    interfaces = 127.0.0.1
    bind interfaces only = yes
    smb ports = 47446
    disable netbios = yes
    multicast dns register = no
    hosts allow = 127.0.0.1
    hosts deny = ALL
    server min protocol = SMB3_11
    server max protocol = SMB3_11
    server signing = mandatory
    server smb encrypt = required
    server multi channel support = no
    map to guest = never
    null passwords = no
    passdb backend = tdbsam:$run_dir/private/passdb.tdb
    private dir = $run_dir/private
    state directory = $run_dir/state
    cache directory = $run_dir/cache
    lock directory = $run_dir/locks
    pid directory = $run_dir/pid
    log file = $run_dir/logs/smbd.log
    log level = 0
    max log size = 128
    load printers = no
    disable spoolss = yes
    printing = bsd
    printcap name = /dev/null
    usershare max shares = 0
    allow insecure wide links = no
    host msdfs = no

[hcp-lab]
    path = $share
    read only = no
    guest ok = no
    valid users = $account
    follow symlinks = no
    wide links = no
    strict sync = yes
    max connections = 1
    create mask = 0600
    directory mask = 0700
EOF
    )
    openssl dgst -sha256 -r "$conf" | cut -d ' ' -f 1 > "$run_dir/config.sha256"
else
    [ -f "$conf" ] && [ -O "$conf" ] && [ ! -L "$conf" ] &&
        [ -f "$run_dir/config.sha256" ] && [ ! -L "$run_dir/config.sha256" ] &&
        [ -f "$run_dir/private/passdb.tdb" ] && [ ! -L "$run_dir/private/passdb.tdb" ] || die incomplete_run
    digest=$(openssl dgst -sha256 -r "$conf") || die invalid_run_config
    [ "${digest%% *}" = "$(cat -- "$run_dir/config.sha256")" ] || die run_config_changed
fi
if ! testparm -s "$conf" > "$run_dir/logs/testparm.out" 2> "$run_dir/logs/testparm.err"; then
    die invalid_samba_config
fi
if grep -Eiq 'unknown parameter|ignoring unknown' "$run_dir/logs/testparm.err"; then
    die unsupported_samba_config
fi
if [ "$action" = start ]; then
    printf '%s\n' 'Choose a brand-new temporary SMB password (at least 18 printable ASCII characters).' >&2
    unset smb_password smb_confirm
    IFS= read -r -s -p 'Temporary SMB password: ' smb_password </dev/tty || die password_input_failed
    printf '\n' >&2
    IFS= read -r -s -p 'Repeat password: ' smb_confirm </dev/tty || die password_input_failed
    printf '\n' >&2
    if [ "$smb_password" != "$smb_confirm" ] || [ "${#smb_password}" -lt 18 ] ||
        [ "${#smb_password}" -gt 64 ] || ! LC_ALL=C grep -qE '^[ -~]+$' <<<"$smb_password"; then
        unset smb_password smb_confirm
        die invalid_password
    fi
    if ! printf '%s\n%s\n' "$smb_password" "$smb_confirm" |
        smbpasswd -L -s -c "$conf" -a "$account" > "$run_dir/logs/passwd.out" 2> "$run_dir/logs/passwd.err"; then
        unset smb_password smb_confirm
        die smb_account_creation_failed
    fi
    unset smb_password smb_confirm
fi

if ! python -I -B -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 47446)); s.close()' 2>/dev/null; then
    die samba_port_unavailable
fi

samba_log=$(mktemp "$run_dir/logs/samba.XXXXXXXX")
relay_log=$(mktemp "$run_dir/logs/relay.XXXXXXXX")
children=()
stop_children() {
    local pid
    for pid in "${children[@]}"; do
        kill -TERM "$pid" 2>/dev/null || true
    done
    for pid in "${children[@]}"; do
        wait "$pid" 2>/dev/null || true
    done
}
trap stop_children EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

python -I -B - "$planned" "$(command -v smbd)" "$conf" 9>&- > "$samba_log" 2>&1 <<'PY' &
import os
import resource
import sys

maximum = int(sys.argv[1])
resource.setrlimit(resource.RLIMIT_FSIZE, (maximum, maximum))
# smbd can signal its entire process group on shutdown. Keep the launcher out of it.
os.setsid()
# The interpreter consumed the launcher's here-document. Use a stable stdin for smbd.
with open(os.devnull, "rb") as source:
    os.dup2(source.fileno(), 0)
os.execv(sys.argv[2], [sys.argv[2], "--foreground", "--no-process-group", "--debug-stdout",
                        "--configfile=" + sys.argv[3]])
PY
samba_pid=$!
children+=("$samba_pid")
samba_ready=false
for _ in {1..30}; do
    kill -0 "$samba_pid" 2>/dev/null || die samba_start_failed
    if python -I -B -c 'import socket; socket.create_connection(("127.0.0.1", 47446), 0.25).close()' 2>/dev/null; then
        samba_ready=true
        break
    fi
    sleep 0.2
done
[ "$samba_ready" = true ] || die samba_start_timeout
kill -0 "$samba_pid" 2>/dev/null || die samba_start_failed

python -I -B "$script_dir/hcp_usb_smb.py" serve \
    --bind "$3" --peer "$4" --prefix-length "$5" --seconds "$duration" \
    --cert "$cert" --key "$key" --peer-cert "$windows_cert" --approval "$run_dir/smb-peer.sha256" \
    9>&- > "$relay_log" 2>&1 &
relay_pid=$!
children+=("$relay_pid")
relay_ready=false
for _ in {1..50}; do
    kill -0 "$relay_pid" 2>/dev/null || die relay_start_failed
    if grep -Eq '"event"[[:space:]]*:[[:space:]]*"ready"' "$relay_log"; then
        relay_ready=true
        break
    fi
    sleep 0.2
done
[ "$relay_ready" = true ] || die relay_start_timeout

available=$(available_bytes "$share") || die capacity_unknown
python -I -B - "$run_dir" "$run_id" "$share" "$account" "$mode" "$planned" "$available" "$headroom" <<'PY'
import json
import sys

run, run_id, data, user, mode, planned, available, headroom = sys.argv[1:]
print(json.dumps({
    "schema": "hcp.smb-termux.v1", "event": "ready", "run_dir": run, "run_id": run_id,
    "data_directory": data, "username": user, "share": "hcp-lab", "mode": mode,
    "planned_bytes": int(planned), "available_bytes": int(available), "minimum_free_bytes": int(headroom),
}, separators=(",", ":")), flush=True)
PY

# This is a capacity guard, not an aggregate filesystem quota.
deadline=$((SECONDS + duration))
while ((SECONDS < deadline)); do
    kill -0 "$samba_pid" 2>/dev/null || die samba_stopped
    if ! kill -0 "$relay_pid" 2>/dev/null; then
        wait "$relay_pid" || die relay_stopped
        break
    fi
    current=$(cat -- "$pairing") || die pairing_revoked
    [ "${current,,}" = "$approved" ] || die pairing_revoked
    available=$(available_bytes "$share") || die capacity_unknown
    [ "$available" -ge "$headroom" ] || die minimum_headroom_reached
    sleep 1
done
printf '%s\n' '{"schema":"hcp.smb-termux.v1","event":"stopped"}'
