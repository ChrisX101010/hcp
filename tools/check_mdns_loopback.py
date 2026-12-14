"""Short optional integration test. No HCP transport or storage is opened."""
from contextlib import closing
from pathlib import Path
import sys

import zeroconf as api

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hcp_mdns as discovery


def local():
    return api.Zeroconf(interfaces=["127.0.0.1"], ip_version=api.IPVersion.V4Only)


if __name__ == "__main__":
    with closing(local()) as server, closing(local()) as client:
        info = discovery.publish(api, server, "127.0.0.1")
        try:
            if not discovery.browse(api, client, "127.0.0.1"):
                raise SystemExit("No matching loopback hint")
            if discovery.browse(api, client, "127.0.0.2", seconds=2):
                raise SystemExit("Unexpected address accepted")
        finally:
            server.unregister_service(info)
    print("MDNS_LOOPBACK=PASS RESOURCE_GRANTS=0")
