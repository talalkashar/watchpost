#!/usr/bin/env python3
"""TLS endpoint for scripts/shipper.py, in front of a Watchpost that listens on localhost.

Standard library only. It accepts HTTPS with the given certificate and passes one request on to
Watchpost: POST /api/ingest/upload. Everything else, the sign-in page included, is answered 403, so
the console stays reachable from this machine only. Watchpost itself checks the API token.

    python scripts/tls_gateway.py --cert server.pem --key server.key

Start Watchpost with SIEM_TRUST_PROXY=1 so that its rate limits see each shipper's own address.
Request bodies and tokens are never logged.
"""

import argparse
import http.client
import http.server
import re
import ssl
import sys
import threading
import time

INGEST_PATH = "/api/ingest/upload"
MAX_BODY = 6 * 1024 * 1024      # a little above SIEM_MAX_UPLOAD_BYTES, so Watchpost answers oversize uploads
MAX_CONNECTIONS = 64
CLIENT_TIMEOUT = 30             # seconds, also for the TLS handshake


def log(message):
    print(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} tls-gateway: {message}", file=sys.stderr, flush=True)


class Handler(http.server.BaseHTTPRequestHandler):
    def setup(self):
        # The handshake runs here, in the connection's own thread, so a silent client blocks nobody else.
        self.request.settimeout(CLIENT_TIMEOUT)
        self.request = self.server.context.wrap_socket(self.request, server_side=True)
        super().setup()

    def finish(self):
        try:
            super().finish()
        finally:
            self.request.close()

    def answer(self, status, body=b"", content_type="application/json"):
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def refuse(self):
        self.answer(403, b'{"error": "only log ingestion is available here"}')

    do_GET = do_PUT = do_DELETE = refuse

    def do_POST(self):
        if self.path.split("?", 1)[0] != INGEST_PATH:
            return self.refuse()
        lengths = self.headers.get_all("Content-Length") or []
        if "Transfer-Encoding" in self.headers or len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,10}", lengths[0]):
            return self.answer(400, b'{"error": "one Content-Length is required"}')
        length = int(lengths[0])
        if length > MAX_BODY:
            return self.answer(413, b'{"error": "request body is too large"}')
        body = self.rfile.read(length)
        if len(body) != length:
            self.close_connection = True
            return None
        # Only these headers go on. X-Forwarded-For is always ours, never the client's.
        headers = {name: self.headers[name] for name in ("Authorization", "Content-Type") if self.headers[name]}
        headers["X-Forwarded-For"] = self.client_address[0]
        upstream = http.client.HTTPConnection("127.0.0.1", self.server.watchpost_port, timeout=60)
        try:
            upstream.request("POST", self.path, body, headers)
            response = upstream.getresponse()
            status, data = response.status, response.read()
            content_type = response.getheader("Content-Type", "application/json")
        except (OSError, http.client.HTTPException):
            log("Watchpost did not answer; the shipper will retry")
            return self.answer(502, b'{"error": "Watchpost is not reachable"}')
        finally:
            upstream.close()
        return self.answer(status, data, content_type)

    def log_message(self, format, *args):
        path = getattr(self, "path", "").split("?", 1)[0][:100]
        log(f"{self.client_address[0]} {self.command!r} {path!r} {args[1] if len(args) > 1 else ''}")


class Gateway(http.server.ThreadingHTTPServer):
    allow_reuse_address = sys.platform != "win32"   # on Windows it would let a second copy take the same port

    def __init__(self, address, context, watchpost_port):
        self.context, self.watchpost_port = context, watchpost_port
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(address, Handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        reason = getattr(exc, "reason", None) or type(exc).__name__
        log(f"{client_address[0]}: connection failed ({reason})")


def main(argv=None):
    parser = argparse.ArgumentParser(description="TLS endpoint that passes shipper uploads to Watchpost.")
    parser.add_argument("--cert", required=True, help="PEM server certificate")
    parser.add_argument("--key", required=True, help="PEM private key of the certificate, without a passphrase")
    parser.add_argument("--bind", default="0.0.0.0", help="address to listen on (default: %(default)s)")
    parser.add_argument("--port", type=int, default=8443, help="TLS port (default: %(default)s)")
    parser.add_argument("--watchpost-port", type=int, default=8080, help="local Watchpost port (default: %(default)s)")
    args = parser.parse_args(argv)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_cert_chain(args.cert, args.key)
        gateway = Gateway((args.bind, args.port), context, args.watchpost_port)
    except OSError as exc:   # ssl.SSLError is an OSError
        log(f"cannot start: {exc}")
        return 2
    log(f"shippers can connect over TLS on {args.bind}:{args.port}")
    try:
        gateway.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        gateway.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
