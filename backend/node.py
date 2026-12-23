"""One loopback-only object service, with its own directory and lifecycle."""
import argparse
import hmac
import os
import re
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Node(BaseHTTPRequestHandler):
    def handle_request(self):
        if not hmac.compare_digest(self.headers.get("X-Node-Token", ""), self.server.token):
            return self.send_error(403)
        if self.path == "/health" and self.command == "GET":
            return self.reply(b"ok")
        if not re.fullmatch(r"/[0-9a-f]{32}", self.path):
            return self.send_error(404)
        path = self.server.root / self.path[1:]
        if self.command == "GET":
            try:
                return self.reply(path.read_bytes())
            except FileNotFoundError:
                return self.send_error(404)
        if self.command == "DELETE":
            path.unlink(missing_ok=True)
            return self.reply(b"")
        size = int(self.headers.get("Content-Length", 0))
        if not 16 <= size <= 8 * 1024**2 + 16:
            return self.send_error(413)
        data = self.rfile.read(size)
        if len(data) != size:
            return self.send_error(400)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            f.write(data)
        os.replace(f.name, path)
        self.reply(b"")

    def reply(self, data):
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_PUT = do_DELETE = handle_request

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("port", type=int)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    args.root.mkdir(parents=True, exist_ok=True)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Node)
    server.root = args.root
    server.token = os.environ["NODE_TOKEN"]
    server.serve_forever()
