import socket
import threading

import pytest


@pytest.fixture
def serve():
    """Start throwaway TCP servers on loopback; the handler receives each connection."""
    listeners = []

    def start(handler):
        listener = socket.create_server(("127.0.0.1", 0))  # port 0 = any free port
        listeners.append(listener)

        def loop():
            while True:
                try:
                    connection, _ = listener.accept()
                except OSError:
                    return  # listener closed: the test is over
                with connection:
                    try:
                        handler(connection)
                    except OSError:
                        pass  # the client hung up first

        threading.Thread(target=loop, daemon=True).start()
        return listener.getsockname()[1]

    yield start

    for listener in listeners:
        # shutdown wakes up the thread blocked in accept(); close alone does not
        listener.shutdown(socket.SHUT_RDWR)
        listener.close()


@pytest.fixture
def closed_port():
    """A port nobody listens on: bound (so nobody else takes it) but not listening."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        yield s.getsockname()[1]
