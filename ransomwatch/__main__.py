"""Run a loopback-only web dashboard. Python 3.11+; standard library only."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json
import secrets
from threading import Thread, Event
from urllib.parse import urlsplit
from .sensor import DirectorySensor
from .service import Service

WEB = Path(__file__).resolve().parent.parent / "web"
ASSETS = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"), "/style.css": ("style.css", "text/css; charset=utf-8")}

def make_server(service, port=8765):
    token = secrets.token_urlsafe(32)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass
        def send(self, status, body, content_type="application/json", filename=None):
            if not isinstance(body, bytes):
                body = json.dumps(body, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; object-src 'none'; base-uri 'none'")
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(body)
        def valid_host(self):
            return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"
        def do_GET(self):
            if not self.valid_host():
                return self.send(403, {"error":"invalid host"})
            path = urlsplit(self.path).path
            if path in ASSETS:
                name, kind = ASSETS[path]
                return self.send(200, (WEB / name).read_bytes(), kind)
            if path == "/api/session":
                return self.send(200, {"token": token})
            if path == "/api/status":
                return self.send(200, service.status())
            if path == "/api/report":
                return self.send(200, service.report(), filename="ransomwatch-report.json")
            return self.send(404, {"error":"not found"})
        def do_POST(self):
            origin = f"http://127.0.0.1:{self.server.server_port}"
            provided = self.headers.get("X-Session-Token", "")
            if not self.valid_host() or self.headers.get("Origin") != origin or not secrets.compare_digest(provided, token):
                return self.send(403, {"error":"unauthorized local request"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 4096:
                    raise ValueError("invalid request size")
                if self.headers.get_content_type() != "application/json":
                    raise ValueError("JSON required")
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict):
                    raise ValueError("object required")
                if self.path == "/api/lab":
                    service.start(body.get("scenario"))
                elif self.path == "/api/policy":
                    service.set_auto(body.get("auto"))
                else:
                    return self.send(404, {"error":"not found"})
                return self.send(200, service.status())
            except (ValueError, TypeError):
                return self.send(400, {"error":"invalid request or active scenario"})
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--watch", type=Path, help="Opt in to read-only directory metadata observation")
    parser.add_argument("--port", type=int, default=8765)
    options = parser.parse_args()
    sensor = DirectorySensor(options.watch) if options.watch else None
    service = Service(sensor)
    server = make_server(service, options.port)
    done = Event()
    def worker():
        while not done.wait(1):
            service.tick()
    thread = Thread(target=worker, daemon=True)
    thread.start()
    print(f"RansomWatch Shield V8: http://127.0.0.1:{server.server_port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        done.set()
        server.server_close()
        thread.join(timeout=3)

if __name__ == "__main__":
    main()
