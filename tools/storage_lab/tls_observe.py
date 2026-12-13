"""Check the actual USB policy over loopback. Never log TLS records."""
import json
from pathlib import Path
import ssl
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import test_hcp_usb_peer as peer


if __name__ == "__main__":
    peer.UsbPeerTests.setUpClass()
    try:
        case = peer.UsbPeerTests()
        case.test_matching_peers_complete_the_proof()
        case.test_classical_only_peer_is_denied_in_both_roles()
        print(json.dumps(dict(scope="local TLS probe, no physical USB", openssl=ssl.OPENSSL_VERSION,
                              required_group=peer.probe.HYBRID_GROUP, hybrid="PASS",
                              classical_client="DENIED", classical_server="DENIED")))
    finally:
        peer.UsbPeerTests.doClassCleanups()
