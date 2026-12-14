#!/usr/bin/env bash
# Start a disposable storage session using the already verified lab pairing.
set -euo pipefail
umask 077

if [ "$#" -ne 4 ] || [ "$1" != "serve-demo" ]; then
    printf '%s\n' 'Usage: bash HCP_Block_Termux.sh serve-demo PHONE_USB_IP WINDOWS_USB_IP PREFIX' >&2
    exit 2
fi

script_dir=$(cd -- "$(dirname -- "$0")" && pwd -P)
peer_dir="$HOME/.hcp-usb-peer-pilot-v1"
cert="$peer_dir/identity/phone-cert.pem"
key="$peer_dir/identity/phone-key.pem"
approval="$peer_dir/peer-v2.sha256"
windows_cert="$script_dir/windows-cert.pem"

if [ ! -s "$cert" ] || [ ! -s "$key" ] || [ ! -s "$approval" ]; then
    printf '%s\n' 'The previously approved V2 lab pairing is required.' >&2
    exit 1
fi
if ! command -v python >/dev/null 2>&1; then
    printf '%s\n' 'Python is missing in Termux.' >&2
    exit 1
fi

expected=$(cat -- "$approval")
actual=$(openssl x509 -in "$windows_cert" -outform DER | openssl dgst -sha256 -r)
if [[ ! $expected =~ ^[0-9a-fA-F]{64}$ ]] || [ "${actual%% *}" != "${expected,,}" ]; then
    printf '%s\n' 'The Windows certificate does not match the approved lab key.' >&2
    exit 1
fi

# Keep the approved key scope and writable file inside a fresh Termux directory.
lab=$(mktemp -d "$HOME/hcp-block-lab.XXXXXX")
printf '%s\n' "${expected,,}" > "$lab/block-peer.sha256"
python -I -B "$script_dir/hcp_usb_block.py" init "$lab/demo.hcpblock" --blocks 64
exec python -I -B "$script_dir/hcp_usb_block.py" serve "$lab/demo.hcpblock" \
    --bind "$2" --peer "$3" --prefix-length "$4" --seconds 180 --allow-write \
    --cert "$cert" --key "$key" --peer-cert "$windows_cert" --approval "$lab/block-peer.sha256"
