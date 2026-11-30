"""Start the loopback-only dashboard API server."""
from http.server import ThreadingHTTPServer

from .config import HOST, PORT
from .routes import Handler
from .state import STATE


def main() -> None:
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    httpd.daemon_threads = True
    print(f"Dashboard API listening on http://{HOST}:{PORT}")
    print("This local demo binds to loopback and keeps shares/nonces inside node objects.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        STATE.stop_cluster()
        httpd.server_close()
