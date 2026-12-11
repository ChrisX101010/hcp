#!/usr/bin/env python3
"""Standalone, mutually authenticated HCP link probe. Python 3.10+, no packages.

The only application operation is a fixed-size random challenge and digest.
The probe uses a separate TLS identity and protocol from the HCP agent mesh.
"""

import argparse
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
import sys
import time


ALPN = "hcp-usb-probe/2"
SERVER_NAME = "phone.hcp-usb.test"
SCHEMA = "hcp.usb-peer-probe.v2"
PROBE_PORT = 47443
WINDOWS_IP_UNICAST_IF = 31
HANDSHAKE_SECONDS = 5
MAX_ATTEMPTS = 8
FIRST_REJECTION_DELAY = 0.25
MAX_REJECTION_DELAY = 2
CHALLENGE_LENGTH = 32
MAX_CERT_BYTES = 8192
MAX_LINK_BYTES = 4096
PRIVATE_NETWORKS = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
CERTIFICATE = re.compile(
    r"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*\Z"
)
USB_ID_PART = re.compile(r"[0-9A-F]{4}")
FINGERPRINT = re.compile(rb"[0-9a-fA-F]{64}(?:\r?\n)?")
DNS_LABEL = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")


class ProbeError(Exception):
    """Fixed diagnostic code safe for the JSON report."""


def output(event, **details):
    print(json.dumps({"schema": SCHEMA, "event": event, **details}, separators=(",", ":")), flush=True)


def read_bounded(path, limit):
    with path.open("rb") as stream:
        value = stream.read(limit + 1)
    if not value or len(value) > limit:
        raise ProbeError("invalid_local_file_size")
    return value


def private_address(value):
    if not isinstance(value, str):
        raise ProbeError("invalid_link_address")
    try:
        addr = ipaddress.IPv4Address(value)
    except (ValueError, TypeError):
        raise ProbeError("invalid_link_address") from None
    if not any(addr in network for network in PRIVATE_NETWORKS):
        raise ProbeError("private_ipv4_required")
    return addr


def link_peer(source, peer, prefix):
    source_ip = private_address(source)
    peer_ip = private_address(peer)
    network = ipaddress.IPv4Network((source_ip, prefix), strict=False)
    if source_ip == peer_ip or peer_ip not in network:
        raise ProbeError("peer_must_be_on_local_subnet")
    if prefix < 31 and any(ip in (network.network_address, network.broadcast_address) for ip in (source_ip, peer_ip)):
        raise ProbeError("invalid_link_address")
    return str(source_ip), str(peer_ip)


def require_peer_approval(approval, pin):
    try:
        fingerprint = read_bounded(approval, 66)
    except OSError:
        raise ProbeError("peer_approval_missing") from None
    except ProbeError:
        raise ProbeError("peer_approval_invalid") from None
    if not FINGERPRINT.fullmatch(fingerprint):
        raise ProbeError("peer_approval_invalid")
    approved = bytes.fromhex(fingerprint[:64].decode("ascii"))
    if not hmac.compare_digest(approved, pin):
        raise ProbeError("peer_approval_mismatch")


def tls_context(server, cert, key, peer_cert, approval, *, alpn=ALPN):
    pem = read_bounded(peer_cert, MAX_CERT_BYTES).decode("ascii")
    if not CERTIFICATE.fullmatch(pem):
        raise ProbeError("one_peer_certificate_required")
    der = ssl.PEM_cert_to_DER_cert(pem.strip())
    pin = hashlib.sha256(der).digest()
    require_peer_approval(approval, pin)
    mode = ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
    context = ssl.SSLContext(mode)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.options |= ssl.OP_NO_TICKET
    context.verify_mode = ssl.CERT_REQUIRED
    context.verify_flags |= ssl.VERIFY_X509_STRICT
    context.load_verify_locations(cadata=pem)
    context.load_cert_chain(str(cert), str(key))
    context.set_alpn_protocols([alpn])
    if server:
        context.num_tickets = 0
    return context, pin


def set_deadline(stream, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ProbeError("probe_deadline")
    stream.settimeout(remaining)


def authenticate(stream, pin, deadline, *, alpn=ALPN):
    set_deadline(stream, deadline)
    stream.do_handshake()
    verify_tls_peer(stream, pin, alpn=alpn)


def verify_tls_peer(stream, pin, *, alpn=ALPN):
    identity = stream.getpeercert(binary_form=True)
    if not identity or not hmac.compare_digest(hashlib.sha256(identity).digest(), pin):
        raise ProbeError("peer_pin_mismatch")
    if stream.selected_alpn_protocol() != alpn or stream.session_reused:
        raise ProbeError("unexpected_tls_session")


def receive_exact(stream, size, deadline):
    payload = bytearray()
    while len(payload) < size:
        set_deadline(stream, deadline)
        chunk = stream.recv(size - len(payload))
        if not chunk:
            raise ProbeError("incomplete_probe")
        payload.extend(chunk)
    return bytes(payload)


def digest(challenge):
    return hashlib.sha256(ALPN.encode("ascii") + b"\0" + challenge).digest()


def reply(raw, context, pin, deadline, approval):
    require_peer_approval(approval, pin)
    with context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False) as stream:
        authenticate(stream, pin, deadline)
        require_peer_approval(approval, pin)
        challenge = receive_exact(stream, CHALLENGE_LENGTH, deadline)
        require_peer_approval(approval, pin)
        set_deadline(stream, deadline)
        stream.sendall(digest(challenge))


def run_probe(raw, target, context, pin, approval, *, server_name=SERVER_NAME):
    require_peer_approval(approval, pin)
    deadline = time.monotonic() + HANDSHAKE_SECONDS
    set_deadline(raw, deadline)
    raw.connect(target)
    with context.wrap_socket(raw, server_hostname=server_name, do_handshake_on_connect=False) as stream:
        authenticate(stream, pin, deadline)
        require_peer_approval(approval, pin)
        challenge = secrets.token_bytes(CHALLENGE_LENGTH)
        set_deadline(stream, deadline)
        stream.sendall(challenge)
        response = receive_exact(stream, CHALLENGE_LENGTH, deadline)
        if not hmac.compare_digest(response, digest(challenge)):
            raise ProbeError("invalid_probe_response")
        require_peer_approval(approval, pin)


def pace_rejection(rejections, deadline):
    delay = min(FIRST_REJECTION_DELAY * 2 ** (rejections - 1), MAX_REJECTION_DELAY)
    remaining = deadline - time.monotonic()
    if remaining > 0:
        time.sleep(min(delay, remaining))


def listen(listener, allowed_ip, context, pin, seconds, approval):
    deadline = time.monotonic() + seconds
    rejections = 0
    for _ in range(MAX_ATTEMPTS):
        require_peer_approval(approval, pin)
        try:
            set_deadline(listener, deadline)
            raw, address = listener.accept()
        except (TimeoutError, ProbeError):
            break
        reason = "unexpected_link_peer"
        with raw:
            if address[0] == allowed_ip:
                try:
                    reply(raw, context, pin, min(deadline, time.monotonic() + HANDSHAKE_SECONDS), approval)
                except ssl.SSLCertVerificationError:
                    reason = "peer_certificate_rejected"
                except ssl.SSLError:
                    reason = "tls_rejected"
                except OSError:
                    reason = "transport_failed"
                except ProbeError as error:
                    if str(error).startswith("peer_approval_"):
                        raise
                    reason = "probe_policy_rejected"
                else:
                    return True, rejections
            rejections += 1
            output("peer_rejected", reason=reason, resource_grants=0)
            if rejections < MAX_ATTEMPTS:
                pace_rejection(rejections, deadline)
    return False, rejections


def run_server(args):
    source, peer = link_peer(args.bind, args.peer, args.prefix_length)
    context, pin = tls_context(True, args.cert, args.key, args.peer_cert, args.approval)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((source, PROBE_PORT))
        listener.listen(2)
        output("ready", resource_grants=0)
        success, rejections = listen(listener, peer, context, pin, args.seconds, args.approval)
    output("probe_pass" if success else "probe_incomplete", rejected_peers=rejections, resource_grants=0)
    return 0 if success else 1


def read_windows_link(path):
    if sys.platform != "win32":
        raise ProbeError("windows_client_required")
    if path == Path("-"):
        data = sys.stdin.buffer.read(MAX_LINK_BYTES + 1)
        if not data or len(data) > MAX_LINK_BYTES:
            raise ProbeError("invalid_usb_link")
    else:
        data = read_bounded(path, MAX_LINK_BYTES)
    link = json.loads(data.decode("utf-8-sig"))
    if not isinstance(link, dict) or link.get("schema") != "hcp.usb-peer-link.v1":
        raise ProbeError("verified_usb_link_required")
    index = link.get("interface_index")
    prefix = link.get("prefix_length")
    identifiers = (link.get("vid"), link.get("pid"))
    if not all(isinstance(word, str) and USB_ID_PART.fullmatch(word) for word in identifiers):
        raise ProbeError("verified_usb_link_required")
    if (
        type(index) is not int or not 1 <= index <= 0xFFFFFFFF
        or type(prefix) is not int or not 16 <= prefix <= 31
    ):
        raise ProbeError("invalid_usb_link")
    source, peer = link_peer(link.get("source_ipv4"), link.get("peer_ipv4"), prefix)
    return index, source, peer


def validate_server_name(name):
    if len(name) > 253 or not all(DNS_LABEL.fullmatch(label) for label in name.split(".")):
        raise ProbeError("invalid_server_name")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        raise ProbeError("invalid_server_name")


def run_client(args):
    index, source, peer = read_windows_link(args.link)
    validate_server_name(args.server_name)
    context, pin = tls_context(False, args.cert, args.key, args.peer_cert, args.approval)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        # Winsock takes the IPv4 interface index in network byte order.
        raw.setsockopt(socket.IPPROTO_IP, WINDOWS_IP_UNICAST_IF, struct.pack("!I", index))
        raw.bind((source, 0))
        run_probe(raw, (peer, PROBE_PORT), context, pin, args.approval, server_name=args.server_name)
    output("probe_pass", resource_grants=0)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="listen on the phone's exact USB link address")
    serve.add_argument("--bind", required=True)
    serve.add_argument("--peer", required=True)
    serve.add_argument("--prefix-length", type=int, choices=range(16, 32), required=True, metavar="16..31")
    serve.add_argument("--seconds", type=int, choices=range(1, 181), default=90, metavar="1..180")
    connect = commands.add_parser("connect", help="use a verified Windows USB network interface")
    connect.add_argument("--link", type=Path, required=True, help="local USB detector JSON file or - for stdin")
    connect.add_argument("--server-name", default=SERVER_NAME, help="expected DNS name in the enrolled certificate")
    for command in (serve, connect):
        command.add_argument("--cert", type=Path, required=True)
        command.add_argument("--key", type=Path, required=True)
        command.add_argument("--peer-cert", type=Path, required=True)
        command.add_argument("--approval", type=Path, required=True, help="local file with the independently verified SHA-256 fingerprint")
    args = parser.parse_args()
    try:
        return run_server(args) if args.command == "serve" else run_client(args)
    except ProbeError as error:
        output("probe_denied", reason=str(error), resource_grants=0)
    except ssl.SSLError:
        output("probe_denied", reason="tls_failed", resource_grants=0)
    except (OSError, ValueError):
        output("probe_denied", reason="local_setup_or_transport_failed", resource_grants=0)
    except KeyboardInterrupt:
        output("probe_cancelled", resource_grants=0)
        return 130
    return 1


if __name__ == "__main__":
    sys.exit(main())
