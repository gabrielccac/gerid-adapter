"""Keep-alive da API do portal contra um servidor TLS local (sem rede externa)."""

import socket
import threading

import pytest
from tlslite import HandshakeSettings, TLSConnection

from gerid_adapter import http
from gerid_adapter.http import IncompleteResponse, StaleConnection, TlsHttp, to_tlslite_chain
from tests.test_http import _self_signed


@pytest.fixture(scope="module")
def identity():
    return _self_signed("localhost")


@pytest.fixture
def verified(monkeypatch):
    """Conta as verificações do certificado do servidor (uma por conexão nova)."""
    seen = []
    monkeypatch.setattr(http, "verify_server", lambda connection, host: seen.append(host) or "CERT")
    return seen


def ok(body=b"ok", extra=b""):
    return b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n" + extra + b"\r\n" + body


def _read_request(conn):
    """Um pedido inteiro (cabeçalho + corpo por Content-Length), ou None se o cliente fechou."""
    data = bytearray()
    while b"\r\n\r\n" not in data:
        try:
            piece = conn.read()
        except Exception:
            return None
        if not piece:
            return None
        data += piece
    head, _, body = bytes(data).partition(b"\r\n\r\n")
    length = 0
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            length = int(value)
    while len(body) < length:
        body += conn.read()
    return head + b"\r\n\r\n" + body


class Server:
    """Servidor TLS local; `plans[i]` diz o que fazer na i-ésima conexão.

    Passos: ("respond", bytes) lê um pedido e responde; "echo" responde cada pedido com o
    próprio caminho até o cliente fechar; "drop" lê um pedido e fecha sem responder;
    "close" fecha na hora. Sem mais passos, espera o cliente fechar.
    """

    def __init__(self, identity, plans):
        cert, key = identity
        self.chain, self.key = to_tlslite_chain([cert]), key
        if socket.has_dualstack_ipv6():
            self.listener = socket.create_server(("::", 0), family=socket.AF_INET6, dualstack_ipv6=True)
        else:
            self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.plans = list(plans)
        self.requests = []  # (índice da conexão, bytes do pedido)
        self.closed_by_client = threading.Event()
        self.lock = threading.Lock()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        index = 0
        while True:
            try:
                sock, _ = self.listener.accept()
            except OSError:
                return
            plan = self.plans[index] if index < len(self.plans) else ["echo"]
            threading.Thread(target=self._handle, args=(index, sock, list(plan)), daemon=True).start()
            index += 1

    def _handle(self, index, sock, plan):
        sock.settimeout(10)
        conn = TLSConnection(sock)
        settings = HandshakeSettings()
        settings.minVersion = settings.maxVersion = (3, 3)
        settings.keyExchangeNames = ["rsa"]
        try:
            conn.handshakeServer(certChain=self.chain, privateKey=self.key, settings=settings)
            for step in plan:
                if step == "close":
                    sock.close()
                    return
                request = _read_request(conn)
                if request is None:
                    self.closed_by_client.set()
                    return
                with self.lock:
                    self.requests.append((index, request))
                if step == "drop":
                    sock.close()
                    return
                if step == "echo":
                    while request is not None:
                        path = request.split(b" ", 2)[1]
                        conn.write(ok(path))
                        request = _read_request(conn)
                        if request is not None:
                            with self.lock:
                                self.requests.append((index, request))
                    self.closed_by_client.set()
                    return
                conn.write(step[1])
            if _read_request(conn) is None:
                self.closed_by_client.set()
        except Exception:
            pass
        finally:
            sock.close()

    def url(self, path="/x"):
        return f"https://localhost:{self.port}{path}"

    def stop(self):
        self.listener.close()

    def connections(self):
        return [index for index, _ in self.requests]


@pytest.fixture
def serve(identity):
    servers = []

    def start(*plans):
        servers.append(Server(identity, plans))
        return servers[-1]

    yield start
    for server in servers:
        server.stop()


def test_connection_is_reused_between_requests(serve, verified):
    server = serve([("respond", ok(b"um")), ("respond", ok(b"dois")), ("respond", ok(b"tres"))])
    client = TlsHttp(keep_alive=True)
    try:
        assert [client.get(server.url(f"/{i}")).body for i in range(3)] == [b"um", b"dois", b"tres"]
    finally:
        client.close()
    assert server.connections() == [0, 0, 0] and client.connections_opened == 1 and len(verified) == 1
    assert all(b"Connection: keep-alive" in request for _, request in server.requests)
    assert server.closed_by_client.wait(5)  # close() fecha a ociosa


def test_server_closing_idle_connection_reopens_transparently(serve, verified):
    server = serve([("respond", ok(b"um")), "close"], [("respond", ok(b"dois"))])
    client = TlsHttp(keep_alive=True)
    try:
        assert client.get(server.url("/1")).body == b"um"
        assert client.get(server.url("/2")).body == b"dois"
    finally:
        client.close()
    assert client.connections_opened == 2 and len(verified) == 2  # conexão nova: certificado verificado de novo


def test_get_is_repeated_once_when_reused_connection_dies_before_any_byte(serve, verified):
    server = serve([("respond", ok(b"um")), "drop"], [("respond", ok(b"dois"))])
    client = TlsHttp(keep_alive=True)
    try:
        assert client.get(server.url("/1")).body == b"um"
        assert client.get(server.url("/2")).body == b"dois"
    finally:
        client.close()
    # O GET /2 chegou na ociosa (que caiu sem responder) e foi repetido numa conexão nova verificada.
    assert server.connections() == [0, 0, 1] and client.connections_opened == 2 and len(verified) == 2


def test_post_is_never_repeated_after_reused_connection_dies(serve, verified):
    server = serve([("respond", ok(b"um")), "drop"], [("respond", ok(b"nao deveria"))])
    client = TlsHttp(keep_alive=True)
    try:
        assert client.get(server.url("/1")).body == b"um"
        with pytest.raises(StaleConnection, match="não foi repetido"):
            client.post_json(server.url("/criar"), {"a": 1})
    finally:
        client.close()
    posts = [index for index, request in server.requests if request.startswith(b"POST")]
    assert posts == [0] and client.connections_opened == 1 and len(verified) == 1


def test_get_is_not_repeated_after_part_of_the_response_arrived(serve, verified):
    partial = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nmetade"
    server = serve([("respond", ok(b"um")), ("respond", partial), "close"], [("respond", ok(b"nao"))])
    client = TlsHttp(keep_alive=True)
    try:
        client.get(server.url("/1"))
        with pytest.raises(IncompleteResponse, match="6 de 100"):
            client.get(server.url("/2"))
    finally:
        client.close()
    assert server.connections() == [0, 0] and client.connections_opened == 1


@pytest.mark.parametrize("response", [
    ok(b"um", b"Connection: close\r\n"),
    b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\num",
    ok(b"um") + b"HTTP/1.1 200 OK\r\n",  # bytes além da resposta: não reaproveita
])
def test_connection_not_reused_when_response_does_not_allow_it(serve, verified, response):
    server = serve([("respond", response)], [("respond", ok(b"dois"))])
    client = TlsHttp(keep_alive=True)
    try:
        assert client.get(server.url("/1")).body == b"um"
        assert client.get(server.url("/2")).body == b"dois"
    finally:
        client.close()
    assert server.connections() == [0, 1] and client.connections_opened == 2


def test_close_delimited_response_is_not_reused(serve, verified):
    server = serve([("respond", b"HTTP/1.1 200 OK\r\n\r\num"), "close"], [("respond", ok(b"dois"))])
    client = TlsHttp(keep_alive=True)
    try:
        assert client.get(server.url("/1")).body == b"um"
        assert client.get(server.url("/2")).body == b"dois"
    finally:
        client.close()
    assert client.connections_opened == 2


def test_idle_connection_past_the_limit_is_discarded(serve, verified, monkeypatch):
    server = serve([("respond", ok(b"um"))], [("respond", ok(b"dois"))])
    client = TlsHttp(keep_alive=True)
    try:
        client.get(server.url("/1"))
        monkeypatch.setattr(http, "KEEPALIVE_IDLE", -1)
        assert client.get(server.url("/2")).body == b"dois"
    finally:
        client.close()
    assert server.connections() == [0, 1]


def test_threads_never_share_a_connection(serve, verified):
    server = serve(*(["echo"] for _ in range(16)))
    client = TlsHttp(keep_alive=True)
    results, errors = [], []

    def worker(n):
        for i in range(5):
            path = f"/t{n}-{i}"
            try:
                results.append((path, client.get(server.url(path)).body))
            except Exception as error:  # noqa: BLE001 - o teste quer ver qualquer falha
                errors.append(error)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    client.close()
    assert errors == [] and len(results) == 20
    assert all(path.encode() == body for path, body in results)
    assert client.connections_opened <= 16 and len(verified) == client.connections_opened


def test_without_keep_alive_each_request_uses_a_new_connection(serve, verified):
    server = serve([("respond", ok(b"um"))], [("respond", ok(b"dois"))])
    client = TlsHttp()
    assert client.get(server.url("/1")).body == b"um"
    assert client.get(server.url("/2")).body == b"dois"
    assert server.connections() == [0, 1] and len(verified) == 2
    assert all(b"Connection: close" in request for _, request in server.requests)
