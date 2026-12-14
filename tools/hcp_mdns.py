"""Opt-in DNS-SD hints for the HCP USB identity probe. Never connects."""
import argparse
import importlib.util
import ipaddress
import json
from pathlib import Path
import queue
import re
import secrets
import sys
import time

spec = importlib.util.spec_from_file_location("hcp_usb_peer", Path(__file__).with_name("hcp_usb_peer.py"))
peer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(peer)

SERVICE = "_hcp-probe._tcp.local."
LABEL = re.compile(r"hcp-[0-9a-f]{16}")
TXT = {b"v": b"2", b"role": b"probe"}


def label_of(name):
    if isinstance(name, str) and name.endswith("." + SERVICE):
        label = name[: -len(SERVICE) - 1]
        if LABEL.fullmatch(label):
            return label
    return None


def accepts(info, name, expected):
    label = label_of(name)
    return bool(label and info and info.name == name and info.type == SERVICE
                and info.server == label + ".local." and info.port == peer.PROBE_PORT
                and info.properties == TXT
                and info.parsed_addresses() == [expected])


class Listener:
    def __init__(self):
        self.pending = queue.Queue(maxsize=16)

    def add_service(self, zc, kind, name):
        if kind == SERVICE and label_of(name):
            try:
                self.pending.put_nowait(name)
            except queue.Full:
                pass

    update_service = add_service

    def remove_service(self, zc, kind, name):
        pass  # No persistent candidate cache.


def publish(api, zc, source):
    label = "hcp-" + secrets.token_hex(8)
    info = api.ServiceInfo(SERVICE, label + "." + SERVICE,
                           addresses=[ipaddress.IPv4Address(source).packed],
                           port=peer.PROBE_PORT, properties=dict(TXT),
                           server=label + ".local.", host_ttl=30, other_ttl=30)
    zc.register_service(info, allow_name_change=False)
    return info


def browse(api, zc, expected, seconds=6):
    listener = Listener()
    browser = api.ServiceBrowser(zc, SERVICE, listener=listener)
    try:
        deadline = time.monotonic() + seconds
        for _ in range(16):
            try:
                name = listener.pending.get(timeout=max(0, deadline - time.monotonic()))
            except queue.Empty:
                break
            ms = min(900, int((deadline - time.monotonic()) * 1000))
            if ms < 1:
                break
            if accepts(zc.get_service_info(SERVICE, name, timeout=ms), name, expected):
                return True
        return False
    finally:
        browser.cancel()


def operate(api, source, expected):
    zc = api.Zeroconf(interfaces=[source], ip_version=api.IPVersion.V4Only)
    try:
        if expected is not None:
            return "untrusted_hint" if browse(api, zc, expected) else "no_hint"
        info = publish(api, zc, source)
        try:
            time.sleep(30)
        finally:
            zc.unregister_service(info)
        return "advertisement_ended"
    finally:
        zc.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--windows-link", type=Path)
    group.add_argument("--announce-ip")
    args = parser.parse_args()
    try:
        if args.windows_link is not None:
            _, source, expected = peer.read_windows_link(args.windows_link)
        else:
            source, expected = str(peer.private_address(args.announce_ip)), None
        import zeroconf
        event = operate(zeroconf, source, expected)
    except ImportError:
        event = "dependency_unavailable"
    except (Exception, KeyboardInterrupt):
        event = "discovery_stopped"
    print(json.dumps(dict(schema="hcp.mdns.pilot.v1", event=event,
                          authenticated=False, resource_grants=0)))
    return 0 if event in ("untrusted_hint", "advertisement_ended") else 1


if __name__ == "__main__":
    sys.exit(main())
