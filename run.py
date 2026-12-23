"""Launch the laptop demo. Type A, B or C in this terminal to stop/start a node."""
import argparse
import os
from pathlib import Path
import secrets
import socket
import time
import webbrowser
from http.server import ThreadingHTTPServer
from backend.node import Node
import sys
import threading

ROOT = Path(__file__).resolve().parent
os.chdir(ROOT)
DATA = Path(os.environ.get("SENTINEL_DATA", ROOT / "data")).resolve()
DATA.mkdir(parents=True, exist_ok=True)
os.environ["SENTINEL_DATA"] = str(DATA)


def main():
    global DATA
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", type=Path, default=DATA)
    parser.add_argument("--init-compose", action="store_true")
    parser.add_argument("--open", action="store_true", help="open the workspace in your browser")
    args = parser.parse_args()
    DATA = args.data_dir.resolve()
    DATA.mkdir(parents=True, exist_ok=True)
    os.environ["SENTINEL_DATA"] = str(DATA)
    if args.init_compose:
        path = ROOT / ".env"
        if not path.exists():
            with path.open("x") as f:
                f.write("MINIO_ROOT_USER=sentinel\nMINIO_ROOT_PASSWORD=" + secrets.token_hex(32) + "\n")
        print("Compose configuration ready. Run docker compose up --build.")
        return
    node_ports = (4211, 4212, 4213)
    for port in (4200, *node_ports):
        try:
            with socket.socket() as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind(("127.0.0.1",port))
        except OSError:
            sys.exit(f"Port {port} is already in use. Close the existing lab or the service on this port.")
    os.environ["NODE_TOKEN"] = secrets.token_urlsafe(32)
    os.environ["NODE_URLS"] = ",".join(f"http://127.0.0.1:{port}" for port in node_ports)
    import uvicorn
    from backend.main import app
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=4200, access_log=False))
    nodes = dict.fromkeys("ABC")

    def start(name):
        folder = DATA / ("node-" + name)
        folder.mkdir(exist_ok=True)
        service = ThreadingHTTPServer(("127.0.0.1", node_ports["ABC".index(name)]), Node)
        service.root = folder
        service.token = os.environ["NODE_TOKEN"]
        threading.Thread(target=service.serve_forever, daemon=True).start()
        nodes[name] = service

    def stop(name):
        service = nodes[name]
        if service is not None:
            service.shutdown()
            service.server_close()
            nodes[name] = None

    def controls():
        for line in sys.stdin:
            name = line.strip().upper()
            if name == "QUIT":
                server.should_exit = True
                return
            if name in nodes:
                if nodes[name] is not None:
                    stop(name)
                    print("Stopped node", name, flush=True)
                else:
                    start(name)
                    print("Started node", name, flush=True)
    try:
        for name in "ABC":
            start(name)
        print("Open http://127.0.0.1:4200 • Type A, B or C + Enter here to toggle a storage service.", flush=True)
        threading.Thread(target=controls, daemon=True).start()
        def open_browser():
            for _ in range(120):
                try:
                    with socket.create_connection(("127.0.0.1",4200),timeout=.5):
                        webbrowser.open("http://127.0.0.1:4200")
                        return
                except OSError:
                    time.sleep(.25)
        if args.open:
            threading.Thread(target=open_browser, daemon=True).start()
        server.run()
    finally:
        for name in nodes:
            stop(name)

if __name__ == "__main__":
    main()
