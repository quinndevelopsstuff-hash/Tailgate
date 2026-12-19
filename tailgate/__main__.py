"""Run with: python -m tailgate"""

import logging

from .app import create_app
from .config import BIND_HOST, load_config


class _DropWebSocketCloseNoise(logging.Filter):
    """Werkzeug logs leftover WebSocket frames as 'Bad HTTP/0.9 request' when
    a socket closes. Harmless; keep it out of the journal."""

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        return "Bad HTTP/0.9 request type" not in msg and "Bad request syntax" not in msg


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    cfg = load_config()
    wz = logging.getLogger("werkzeug")
    wz.addFilter(_DropWebSocketCloseNoise())
    if not cfg.log_requests:
        wz.setLevel(logging.ERROR)
    app, socketio = create_app(cfg)
    logging.getLogger("tailgate").info("Tailgate listening on http://%s:%d (data: %s)", BIND_HOST, cfg.port, cfg.data_dir)
    # Werkzeug's threaded server + simple-websocket: fine for a handful of
    # friends on localhost behind tailscale serve, and adds no dependencies.
    socketio.run(
        app,
        host=BIND_HOST,
        port=cfg.port,
        allow_unsafe_werkzeug=True,
        log_output=cfg.log_requests,
        use_reloader=False,
    )


if __name__ == "__main__":
    main()
