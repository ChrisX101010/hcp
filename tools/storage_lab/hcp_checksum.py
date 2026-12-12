"""Offline design experiment. Python 3.9+. No AWS calls or HCP runtime.
Only models single PUT checksum and GET. No SigV4, TLS or multipart API.
"""
import base64, hashlib, http.client, http.server, json, subprocess, threading

def digest(data):
    return hashlib.sha256(data).digest()

def encode(raw):
    return base64.b64encode(raw).decode("ascii")

header = "x-amz-checksum-sha256"
size = 32 * 1024**2

class Mock(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def respond(self, status, body=b"", checksum=None):
        self.send_response(status)
        if checksum:
            self.send_header(header, checksum)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):
        n = int(self.headers.get("Content-Length", "-1"))
        if not 0 <= n <= size or self.path != "/lab/sample":
            return self.respond(400)
        data = self.rfile.read(n)
        actual = encode(digest(data))
        if len(data) != n or actual != self.headers.get(header):
            return self.respond(400, b"<Error><Code>BadDigest</Code></Error>")
        self.server.saved = data
        self.respond(200, checksum=actual)

    def do_GET(self):
        if self.path != "/lab/sample" or not hasattr(self.server, "saved"):
            return self.respond(404)
        self.respond(200, self.server.saved)

def test(server):
    def request(method, data=None, headers=None):
        conn = http.client.HTTPConnection(*server.server_address, timeout=15)
        try:
            conn.request(method, "/lab/sample", data, headers or {})
            r = conn.getresponse()
            return r.status, r.getheader(header), r.read()
        finally:
            conn.close()

    results = {}
    def check(name, result):
        if not result:
            raise RuntimeError(name)
        results[name] = "PASS"

    source = hashlib.shake_256(b"hcp-offline-checksum-v1").digest(size)
    # Independent source digest via OpenSSL CLI. Keep this reference outside the store.
    trusted = subprocess.run(["openssl","dgst","-sha256","-binary"],
                             input=source, capture_output=True, check=True).stdout
    expected = encode(trusted)
    def matches():
        status, _, data = request("GET")
        return status == 200 and len(data) == size and digest(data) == trusted

    check("valid_put", request("PUT", source, {header:expected}) == (200,expected,b""))
    check("readback", matches())
    changed = bytearray(source)
    changed[size//2] ^= 1
    for label, body in [("one_bit_flip", changed), ("truncated", source[:-1])]:
        status, _, error = request("PUT", body, {header:expected})
        check(label, status == 400 and b"BadDigest" in error and matches())
    # A replacement body with a matching new checksum passes the mock.
    # The trusted original manifest still detects substitution.
    check("replacement_detected_by_manifest",
          request("PUT", changed, {header:encode(digest(changed))})[0] == 200 and not matches())
    parts = [digest(source[i:i+8388608]) for i in range(0,size,8388608)]
    composite = digest(b"".join(parts))
    check("four_part_digest_differs", composite != trusted)
    print(json.dumps(dict(scope="local synthetic HTTP mock only", bytes=size,
                          sha256=trusted.hex(), composite_example=encode(composite)+"-4",
                          results=results), indent=2))

if __name__ == "__main__":
    with http.server.HTTPServer(("127.0.0.1",0),Mock) as server:
        threading.Thread(target=server.serve_forever,daemon=True).start()
        try:
            test(server)
        finally:
            server.shutdown()
