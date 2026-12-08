"""A loopback HTTP recipient with an explicit deterministic application clock."""

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

from noticer_core.notification_contract import NOTICE, OPEN_SLOT, Fault
from noticer_core.notification_store import record

RESPONSES = {
    200: b'{"status":"duplicate"}',
    201: b'{"status":"accepted"}',
    202: b'{"status":"not-confirmed"}',
    503: b'{"status":"unavailable"}',
}


@dataclass
class Receiver:
    port: int
    slot: int = OPEN_SLOT
    observed: list[tuple[int, int]] = field(default_factory=list)


@contextmanager
def receiver(path: Path, faults: Mapping[int, Fault]) -> Iterator[Receiver]:
    """Use synthetic responses; do not expose a public listening socket."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if (
                self.path != "/notification"
                or self.headers.get("Content-Type") != "application/json"
                or self.headers.get_all("Content-Length") != [str(len(NOTICE))]
                or "Transfer-Encoding" in self.headers
            ):
                self.send_error(400)
                return
            self.connection.settimeout(2)
            if self.rfile.read(len(NOTICE)) != NOTICE:
                self.send_error(400)
                return
            effect = faults.get(state.slot)
            if effect == "unavailable":
                status = 503
            else:
                fresh = record(path, state.slot)
                status = 202 if effect == "no-confirmation" else (201 if fresh else 200)
            state.observed.append((state.slot, status))
            payload = RESPONSES[status]
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: object) -> None:
            return

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        state = Receiver(server.server_port)
        task = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        task.start()
        try:
            yield state
        finally:
            server.shutdown()
            task.join(timeout=3)
