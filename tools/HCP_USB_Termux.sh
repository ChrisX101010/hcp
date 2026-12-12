#!/usr/bin/env bash
# Prepare the phone's pilot identity or run the standalone USB peer.
set -euo pipefail
umask 077

mode=${1:-prepare}
case $mode in
    prepare) [ "$#" -le 1 ] || exit 2 ;;
    approve) [ "$#" -eq 2 ] || exit 2 ;;
    revoke) [ "$#" -eq 1 ] || exit 2 ;;
    serve) [ "$#" -eq 4 ] || { printf '%s\n' 'Usage: bash HCP_USB_Termux.sh serve PHONE_IP WINDOWS_IP PREFIX' >&2; exit 2; } ;;
    *) printf '%s\n' 'Usage: bash HCP_USB_Termux.sh [prepare | approve SHA256 | revoke | serve PHONE_IP WINDOWS_IP PREFIX]' >&2; exit 2 ;;
esac

pilot_dir="$HOME/.hcp-usb-peer-pilot-v1"
identity="$pilot_dir/identity"
approval="$pilot_dir/peer-v2.sha256"
script_dir=$(cd -- "$(dirname -- "$0")" && pwd -P)
mkdir -p -- "$pilot_dir"

if [ "$mode" = approve ]; then
    expected=${2,,}
    if [[ ! $expected =~ ^[0-9a-f]{64}$ ]]; then
        printf '%s\n' 'Expected a SHA-256 fingerprint with 64 hex characters.' >&2
        exit 2
    fi
    fingerprint=$(openssl x509 -in "$script_dir/windows-cert.pem" -outform DER | openssl dgst -sha256 -r)
    if [ "${fingerprint%% *}" != "$expected" ]; then
        printf '%s\n' 'The Windows certificate does not match the independently supplied fingerprint.' >&2
        exit 1
    fi
    if [ -e "$approval" ]; then
        if [ "$(cat -- "$approval")" != "$expected" ]; then
            printf '%s\n' 'A different key is approved. Revoke that approval before changing it.' >&2
            exit 1
        fi
    else
        (set -C; printf '%s\n' "$expected" > "$approval")
    fi
    printf '%s\n' 'PEER_APPROVAL=READY'
    exit 0
fi
if [ "$mode" = revoke ]; then
    rm -f -- "$approval"
    printf '%s\n' 'PEER_APPROVAL=REVOKED'
    exit 0
fi

if [ ! -d "$identity" ]; then
    new_identity=$(mktemp -d "$pilot_dir/identity.XXXXXX")
    trap 'rm -f -- "$new_identity/phone-key.pem" "$new_identity/phone-cert.pem"; rmdir -- "$new_identity" 2>/dev/null || true' EXIT
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -sha256 -days 7 \
        -subj /CN=phone.hcp-usb.test -addext basicConstraints=critical,CA:FALSE \
        -addext keyUsage=critical,digitalSignature -addext extendedKeyUsage=serverAuth \
        -addext subjectAltName=DNS:phone.hcp-usb.test -keyout "$new_identity/phone-key.pem" \
        -out "$new_identity/phone-cert.pem"
    mv -nT -- "$new_identity" "$identity"
fi

cert="$identity/phone-cert.pem"
key="$identity/phone-key.pem"
if [ ! -s "$key" ] || [ ! -s "$cert" ]; then
    printf '%s\n' 'Phone pairing is incomplete. Existing files were left in place.' >&2
    exit 1
fi
openssl verify -x509_strict -purpose sslserver -verify_hostname phone.hcp-usb.test \
    -trusted "$cert" "$cert" >/dev/null
cert_key=$(openssl x509 -in "$cert" -pubkey -noout)
private_key_public=$(openssl pkey -in "$key" -pubout)
if [ "$cert_key" != "$private_key_public" ]; then
    printf '%s\n' 'Phone certificate and key do not match.' >&2
    exit 1
fi

if [ "$mode" = prepare ]; then
    public_cert=$(openssl x509 -in "$cert" -outform DER | openssl base64 -A)
    printf 'PHONE_CERT=%s\n' "$public_cert"
else
    if ! command -v python >/dev/null 2>&1; then
        printf '%s\n' 'Python is missing in Termux. The pairing key and certificate are ready.' >&2
        exit 1
    fi
    exec python -I -B "$script_dir/hcp_usb_peer.py" serve \
        --bind "$2" --peer "$3" --prefix-length "$4" --seconds 180 \
        --cert "$cert" --key "$key" --peer-cert "$script_dir/windows-cert.pem" \
        --approval "$approval"
fi
