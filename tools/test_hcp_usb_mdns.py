import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
import hcp_mdns as m

IP = "10.1.2.3"
LABEL = "hcp-0123456789abcdef"
NAME = LABEL + "." + m.SERVICE


def record():
    return SimpleNamespace(name=NAME, type=m.SERVICE, server=LABEL+".local.",
                           port=47443, properties=dict(m.TXT), parsed_addresses=lambda: [IP])


class Discovery(unittest.TestCase):
    def test_matching_hint(self):
        self.assertTrue(m.accepts(record(), NAME, IP))

    def test_reject_unexpected_fields(self):
        for key, value in (("port", 445), ("server", "other.local."), ("type", "_smb._tcp.local."),
                           ("name", "other"), ("properties", {**m.TXT, b"pin": b"x"}),
                           ("properties", {}), ("parsed_addresses", lambda: [IP, IP]),
                           ("parsed_addresses", lambda: ["127.0.0.1"])):
            info = record()
            setattr(info, key, value)
            self.assertFalse(m.accepts(info, NAME, IP))

    def test_wrong_link(self):
        self.assertFalse(m.accepts(record(), NAME, "10.1.2.4"))

    def test_listener_bound(self):
        listener = m.Listener()
        for name in ("", "x"*1000, "x\n."+m.SERVICE):
            listener.add_service(None, m.SERVICE, name)
        self.assertTrue(listener.pending.empty())
        for _ in range(1000):
            listener.update_service(None, m.SERVICE, NAME)
        self.assertEqual(listener.pending.qsize(), 16)

    def test_cancellation_on_failure(self):
        api, zc, browser = Mock(), Mock(), Mock()
        def start(client, kind, listener):
            listener.add_service(client, kind, NAME)
            return browser
        api.ServiceBrowser.side_effect = start
        api.Zeroconf.return_value = zc
        zc.get_service_info.side_effect = OSError()
        with self.assertRaises(OSError):
            m.operate(api, "10.1.2.2", IP)
        browser.cancel.assert_called_once()
        zc.close.assert_called_once()

    def test_withdraw_on_stop(self):
        api = Mock()
        with patch.object(m.time, "sleep", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            m.operate(api, IP, None)
        zc = api.Zeroconf.return_value
        zc.unregister_service.assert_called_once_with(api.ServiceInfo.return_value)
        zc.close.assert_called_once()
