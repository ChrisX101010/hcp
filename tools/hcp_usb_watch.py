#!/usr/bin/env python3
"""Local Windows USB inventory for HCP. Run with Python 3.10+, no packages.

    python -I -B hcp_usb_watch.py list
    python -I -B hcp_usb_watch.py watch --seconds 90
    python -I -B hcp_usb_watch.py self-test

Output is JSON Lines. VID/PID are self-reported identifiers, not credentials.
The program reads the Windows PnP inventory. It never opens a USB endpoint.
"""

import argparse
from collections import Counter
import ctypes
import json
import re
import sys
import time


SCHEMA = "hcp.usb-inventory.v1"
USB_PRESENT = 0x00000001 | 0x00000100  # FILTER_ENUMERATOR | FILTER_PRESENT
SYSTEM32 = 0x00000800  # LOAD_LIBRARY_SEARCH_SYSTEM32
CR_SUCCESS = 0x00
CR_BUFFER_SMALL = 0x1A
MAX_BUFFER_CHARS = 65_536
MAX_EVENT_RECORDS = 128
USB_ID = re.compile(
    r"USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})"
    r"(?P<interface>&MI_[0-9A-F]{2})?\\[A-Z0-9&._+-]{1,200}",
    re.ASCII | re.IGNORECASE,
)
ROOT_HUB = re.compile(
    r"USB\\ROOT_HUB(?:20|30)?\\[A-Z0-9&._+-]{1,200}",
    re.ASCII | re.IGNORECASE,
)
KNOWN_ID = re.compile(r"[0-9A-Fa-f]{4}:[0-9A-Fa-f]{4}")


class InventoryError(Exception):
    """Carries a fixed error code that does not expose Windows data."""


def decode_inventory(value):
    """Keep instance IDs inside the process to distinguish identical devices."""
    if value == "\0":
        return {}
    end = value.find("\0\0")
    if end < 0 or value[end:].strip("\0") or (end > 0 and value.startswith("\0")):
        raise InventoryError("invalid_pnp_list")
    inventory = {}
    for instance in value[:end].split("\0") if end else ():
        if ROOT_HUB.fullmatch(instance):
            continue
        match = USB_ID.fullmatch(instance)
        if not match:
            inventory[instance] = None
        elif not match["interface"]:
            identity = f"{match[1]}:{match[2]}".upper()
            inventory[instance.upper()] = identity
    return inventory


def read_inventory(get_size, get_list):
    for _ in range(3):
        size = ctypes.c_uint32()
        if get_size(ctypes.byref(size), "USB", USB_PRESENT) != CR_SUCCESS:
            raise InventoryError("pnp_size_failed")
        if not 1 <= size.value <= MAX_BUFFER_CHARS:
            raise InventoryError("pnp_size_out_of_range")
        buffer = (ctypes.c_uint16 * size.value)()
        result = get_list("USB", buffer, size.value, USB_PRESENT)
        if result == CR_BUFFER_SMALL:
            continue
        if result != CR_SUCCESS:
            raise InventoryError("pnp_read_failed")
        return decode_inventory(bytes(buffer).decode("utf-16-le", "surrogatepass"))
    raise InventoryError("pnp_inventory_busy")


def windows_reader():
    if sys.platform != "win32":
        raise InventoryError("windows_required")
    try:
        cfgmgr = ctypes.WinDLL("cfgmgr32.dll", winmode=SYSTEM32)
        get_size = cfgmgr.CM_Get_Device_ID_List_SizeW
        get_list = cfgmgr.CM_Get_Device_ID_ListW
    except (OSError, AttributeError):
        raise InventoryError("pnp_api_unavailable") from None
    get_size.argtypes = [ctypes.POINTER(ctypes.c_uint32), ctypes.c_wchar_p, ctypes.c_uint32]
    get_size.restype = ctypes.c_uint32
    get_list.argtypes = [
        ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint16), ctypes.c_uint32, ctypes.c_uint32
    ]
    get_list.restype = ctypes.c_uint32
    return lambda: read_inventory(get_size, get_list)


def describe(identities, known):
    for identity, count in sorted(Counter(identities).items(), key=lambda item: item[0] or ""):
        vid, _, pid = (identity or "").partition(":")
        if identity is None:
            recognition = "unclassified"
        elif identity in known:
            recognition = "known_metadata_only"
        else:
            recognition = "unknown"
        yield {"vid": vid or None, "pid": pid or None, "count": count, "recognition": recognition}


def output(event, **fields):
    record = dict(schema=SCHEMA, event=event, mode="safe", connection_allowed=False, **fields)
    print(json.dumps(record, ensure_ascii=True, separators=(",", ":")), flush=True)


def changes(before, after, known):
    for event, source, other in (("detached", before, after), ("attached", after, before)):
        identities = (source[key] for key in source.keys() - other.keys())
        for device in describe(identities, known):
            yield event, device


def watch(reader, seconds, known):
    before = reader()
    deadline = time.monotonic() + seconds
    output("watch_started", seconds=seconds, baseline_count=len(before))
    reported = attached = 0
    while time.monotonic() < deadline:
        time.sleep(min(0.5, max(0, deadline - time.monotonic())))
        after = reader()
        for event, device in changes(before, after, known):
            if reported >= MAX_EVENT_RECORDS:
                raise InventoryError("watch_event_limit")
            output(event, **device)
            reported += 1
            if event == "attached":
                attached += device["count"]
        before = after
    result = "new_usb_devices_observed" if attached else "no_new_usb_device_observed"
    output("watch_complete", result=result, attached_count=attached)


def self_test():
    import io
    import unittest
    from contextlib import redirect_stdout

    class UsbTests(unittest.TestCase):
        def test_interface_children_and_root_hubs_are_not_devices(self):
            value = (
                "USB\\ROOT_HUB30\\PORT\0usb\\vid_1234&pid_00ab\\a\0"
                "USB\\VID_1234&PID_00AB&MI_00\\B\0\0"
            )
            self.assertEqual(decode_inventory(value), {r"USB\VID_1234&PID_00AB\A": "1234:00AB"})

        def test_identical_models_are_tracked_as_separate_devices(self):
            before = decode_inventory("USB\\VID_1234&PID_00AB\\A\0\0")
            after = decode_inventory("USB\\VID_1234&PID_00AB\\B\0\0")
            events = list(changes(before, after, set()))
            self.assertEqual([event for event, _ in events], ["detached", "attached"])
            self.assertEqual([device["count"] for _, device in events], [1, 1])

        def test_device_text_is_never_emitted(self):
            value = "USB\\VID_1234&PID_00AB\\SERIAL123\0USB\\UNUSUAL\\text\n\x1b[31m\0\0"
            stream = io.StringIO()
            with redirect_stdout(stream):
                output("inventory", devices=list(describe(decode_inventory(value).values(), set())))
            serialized = stream.getvalue()
            self.assertNotIn("SERIAL123", serialized)
            self.assertNotIn("text", serialized)
            self.assertNotIn("\\u001b", serialized)
            devices = json.loads(serialized)["devices"]
            self.assertEqual({item["recognition"] for item in devices}, {"unclassified", "unknown"})

        def test_even_known_or_spoofed_vid_pid_cannot_grant_access(self):
            device, = describe(["1234:00AB"], {"1234:00AB"})
            self.assertEqual(device["recognition"], "known_metadata_only")
            stream = io.StringIO()
            with redirect_stdout(stream):
                output("attached", **device)
            self.assertIs(json.loads(stream.getvalue())["connection_allowed"], False)

        def test_empty_and_malformed_lists(self):
            for value in ("\0", "\0\0"):
                self.assertEqual(decode_inventory(value), {})
            for malformed in ("", "unterminated\0", "no\0\0trailing-data", "\0leading-hole\0\0"):
                with self.assertRaisesRegex(InventoryError, "invalid_pnp_list"):
                    decode_inventory(malformed)

        def test_buffer_growth_and_fixed_windows_query(self):
            attempts = []

            def size(pointer, enumerator, flags):
                self.assertEqual((enumerator, flags), ("USB", 0x101))
                ctypes.cast(pointer, ctypes.POINTER(ctypes.c_uint32))[0] = 100
                return CR_SUCCESS

            def query(enumerator, buffer, length, flags):
                self.assertEqual((enumerator, length, flags), ("USB", 100, 0x101))
                attempts.append(1)
                return CR_BUFFER_SMALL if len(attempts) == 1 else CR_SUCCESS

            self.assertEqual(read_inventory(size, query), {})
            self.assertEqual(len(attempts), 2)
            with self.assertRaisesRegex(InventoryError, "pnp_inventory_busy"):
                read_inventory(size, lambda *_: CR_BUFFER_SMALL)
            with self.assertRaisesRegex(InventoryError, "pnp_read_failed"):
                read_inventory(size, lambda *_: 1)

        def test_oversized_os_inventory_is_rejected_before_read(self):
            def size(pointer, *_):
                ctypes.cast(pointer, ctypes.POINTER(ctypes.c_uint32))[0] = MAX_BUFFER_CHARS + 1
                return CR_SUCCESS

            with self.assertRaisesRegex(InventoryError, "pnp_size_out_of_range"):
                read_inventory(size, lambda *_: self.fail("unexpected inventory read"))

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(UsbTests)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    list_command = commands.add_parser("list", help="print the current Windows USB inventory")
    watch_command = commands.add_parser("watch", help="report changes from a starting snapshot")
    watch_command.add_argument("--seconds", type=int, choices=range(1, 181), default=90, metavar="1..180")
    for command in (list_command, watch_command):
        command.add_argument(
            "--known", action="append", default=[], metavar="VID:PID",
            help="label a known USB ID in the report without granting access",
        )
    commands.add_parser("self-test", help="run tests without USB hardware access")
    args = parser.parse_args()
    if args.command == "self-test":
        return self_test()
    if len(args.known) > 32 or any(not KNOWN_ID.fullmatch(item) for item in args.known):
        output("error", reason="invalid_known_ids")
        return 2
    known = {item.upper() for item in args.known}
    try:
        reader = windows_reader()
        if args.command == "list":
            output("inventory", devices=list(describe(reader().values(), known)))
        else:
            watch(reader, args.seconds, known)
    except InventoryError as error:
        output("error", reason=str(error))
        return 1
    except KeyboardInterrupt:
        output("watch_cancelled")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
