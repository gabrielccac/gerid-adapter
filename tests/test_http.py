"""Transporte HTTP: corpo truncado nunca passa como sucesso."""

import datetime
import socket
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from cryptography.x509.verification import Store
from tlslite import HandshakeSettings, TLSConnection
from tlslite.errors import TLSAbruptCloseError
from tlslite.utils.keyfactory import parsePEMKey

from gerid_adapter import http
from gerid_adapter.http import (
    IncompleteResponse,
    MalformedResponse,
    ResponseTooLarge,
    TlsHttp,
    dechunk,
    parse_response,
    read_response,
    to_tlslite_chain,
)

URL = "https://exemplo/x"


# --- parse_response / dechunk -------------------------------------------------


def test_content_length_complete():
    response = parse_response(URL, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde")
    assert response.status == 200 and response.body == b"abcde"


def test_content_length_short_body_fails():
    with pytest.raises(IncompleteResponse, match="3 de 10 bytes"):
        parse_response(URL, b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")


def test_content_length_ignores_extra_bytes():
    response = parse_response(URL, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nabXX")
    assert response.body == b"ab"


def test_conflicting_content_length_fails():
    with pytest.raises(MalformedResponse, match="Content-Length"):
        parse_response(URL, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc")


def test_chunked_complete():
    data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
    assert parse_response(URL, data).body == b"abcde"


def test_chunked_with_trailers():
    data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Fim: 1\r\n\r\n"
    assert parse_response(URL, data).body == b"abc"


def test_chunked_without_final_chunk_fails():
    data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n"
    with pytest.raises(IncompleteResponse, match="chunk final"):
        parse_response(URL, data)


def test_dechunk_cut_chunk_fails():
    with pytest.raises(IncompleteResponse):
        dechunk(b"a\r\nabc")


def test_dechunk_bad_size_fails():
    with pytest.raises(MalformedResponse, match="chunk"):
        dechunk(b"zz\r\nabc\r\n0\r\n\r\n")


def test_dechunk_large_body():
    piece = b"x" * 4096
    body = (b"1000\r\n" + piece + b"\r\n") * 1000 + b"0\r\n\r\n"
    assert dechunk(body) == piece * 1000


def test_close_delimited_keeps_whatever_arrived():
    response = parse_response(URL, b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nabc")
    assert response.body == b"abc"


@pytest.mark.parametrize("status", [204, 304])
def test_no_body_statuses(status):
    data = f"HTTP/1.1 {status} X\r\nContent-Length: 50\r\n\r\n".encode()
    response = parse_response(URL, data)
    assert response.status == status and response.body == b""


def test_head_has_no_body():
    response = parse_response(URL, b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n", "HEAD")
    assert response.body == b""


@pytest.mark.parametrize("data", [b"lixo\r\n\r\n", b"HTTP/1.1\r\n\r\n", b"HTTP/1.1 abc OK\r\n\r\n"])
def test_invalid_status_line(data):
    with pytest.raises(MalformedResponse, match="linha de status"):
        parse_response(URL, data)


def test_empty_response():
    with pytest.raises(IncompleteResponse, match="sem enviar resposta"):
        parse_response(URL, b"")


def test_header_without_blank_line():
    with pytest.raises(IncompleteResponse, match="Cabeçalho HTTP incompleto"):
        parse_response(URL, b"HTTP/1.1 200 OK\r\nContent-Le")


# --- read_response com conexão falsa -----------------------------------------


class FakeConnection:
    def __init__(self, pieces, end=b""):
        self.pieces = list(pieces)
        self.end = end  # b"" = close_notify; exceção = erro de leitura
        self.reads = 0

    def read(self):
        self.reads += 1
        if self.pieces:
            return bytearray(self.pieces.pop(0))
        if isinstance(self.end, BaseException):
            raise self.end
        return self.end


def test_read_stops_when_content_length_satisfied():
    conn = FakeConnection([b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab", b"cd"], end=AssertionError("leu demais"))
    assert read_response(conn).endswith(b"abcd")
    assert conn.reads == 2


def test_read_stops_after_final_chunk():
    pieces = [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nab", b"c\r\n0\r", b"\n\r\n"]
    conn = FakeConnection(pieces, end=AssertionError("leu demais"))
    data = read_response(conn)
    assert parse_response(URL, data).body == b"abc"


def test_read_stops_after_header_for_head_and_204():
    conn = FakeConnection([b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n"], end=AssertionError("leu demais"))
    assert parse_response(URL, read_response(conn, "HEAD"), "HEAD").body == b""
    conn = FakeConnection([b"HTTP/1.1 204 No Content\r\n\r\n"], end=AssertionError("leu demais"))
    assert parse_response(URL, read_response(conn)).status == 204


def test_abrupt_close_mid_body_is_reported():
    conn = FakeConnection([b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"], end=TLSAbruptCloseError())
    with pytest.raises(IncompleteResponse, match="3 de 10"):
        parse_response(URL, read_response(conn))


def test_abrupt_close_ends_close_delimited_body():
    conn = FakeConnection([b"HTTP/1.1 200 OK\r\n\r\nabc"], end=TLSAbruptCloseError())
    assert parse_response(URL, read_response(conn)).body == b"abc"


def test_timeout_in_close_delimited_body_is_not_swallowed():
    conn = FakeConnection([b"HTTP/1.1 200 OK\r\n\r\nabc"], end=socket.timeout("timed out"))
    with pytest.raises(IncompleteResponse, match="3 bytes"):
        read_response(conn)


@pytest.mark.parametrize("end", [TLSAbruptCloseError(), socket.timeout("timed out"), ConnectionResetError()])
def test_error_before_any_header_is_not_swallowed(end):
    with pytest.raises(IncompleteResponse, match="antes da resposta") as info:
        read_response(FakeConnection([], end=end))
    assert info.value.__cause__ is end


def test_error_in_the_middle_of_header():
    with pytest.raises(IncompleteResponse, match="meio do cabeçalho"):
        read_response(FakeConnection([b"HTTP/1.1 200 OK\r\nCont"], end=socket.timeout()))


def test_invalid_status_line_while_reading():
    with pytest.raises(MalformedResponse, match="linha de status"):
        read_response(FakeConnection([b"SSH-2.0-OpenSSH\r\n\r\n"]))


def test_declared_length_above_limit():
    conn = FakeConnection([b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"])
    with pytest.raises(ResponseTooLarge, match="100 bytes"):
        read_response(conn, max_body=10)


def test_streamed_body_above_limit():
    conn = FakeConnection([b"HTTP/1.1 200 OK\r\n\r\n", b"x" * 6, b"x" * 6], end=AssertionError("leu demais"))
    with pytest.raises(ResponseTooLarge):
        read_response(conn, max_body=10)


def test_chunked_body_above_limit():
    pieces = [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", b"8\r\nxxxxxxxx\r\n", b"8\r\nxxxxxxxx\r\n"]
    with pytest.raises(ResponseTooLarge):
        read_response(FakeConnection(pieces), max_body=10)


def test_many_small_pieces():
    body = b"y" * 200_000
    head = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode()
    pieces = [head] + [body[i : i + 100] for i in range(0, len(body), 100)]
    assert parse_response(URL, read_response(FakeConnection(pieces))).body == body


# --- TlsHttp contra um servidor TLS local --------------------------------------


def _self_signed(name):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    pem = key.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption()).decode()
    return cert, parsePEMKey(pem, private=True)


@pytest.fixture(scope="module")
def server_identity():
    return _self_signed("localhost")


def _serve(identity, payload, close_notify=True, req_cert=False, info=None):
    """Servidor TLS de uma conexão que responde `payload` cru; devolve (porta, thread, pedidos).

    `info` (dict), se passado, recebe o SNI e a cadeia do cliente vistos pelo servidor.
    """
    cert, key = identity
    if socket.has_dualstack_ipv6():  # "localhost" pode resolver para ::1 antes de 127.0.0.1
        listener = socket.create_server(("::", 0), family=socket.AF_INET6, dualstack_ipv6=True)
    else:
        listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    seen = []

    def run():
        sock, _ = listener.accept()
        listener.close()
        conn = TLSConnection(sock)
        settings = HandshakeSettings()
        settings.minVersion = settings.maxVersion = (3, 3)
        settings.keyExchangeNames = ["rsa"]
        try:
            conn.handshakeServer(certChain=to_tlslite_chain([cert]), privateKey=key, settings=settings,
                                 reqCert=req_cert)
            if info is not None:
                info["sni"] = conn.session.serverName
                info["client_chain"] = conn.session.clientCertChain
            request = bytearray()
            while b"\r\n\r\n" not in request:
                request += conn.read()
            seen.append(bytes(request))
            conn.write(payload)
            if close_notify:
                conn.close()
            else:
                sock.close()  # fecha sem close_notify
        except Exception:
            sock.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return port, thread, seen


@pytest.fixture
def no_verify(monkeypatch):
    monkeypatch.setattr(http, "verify_server", lambda connection, host: None)


@pytest.mark.parametrize("close_notify", [True, False])
def test_tls_full_body(server_identity, no_verify, close_notify):
    body = b"z" * 40_000  # vários registros TLS de 16 KB
    payload = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
    port, thread, seen = _serve(server_identity, payload, close_notify)
    response = TlsHttp().get(f"https://localhost:{port}/x")
    thread.join(timeout=10)
    assert response.status == 200 and response.body == body
    assert seen[0].startswith(b"GET /x HTTP/1.1")


@pytest.mark.parametrize("close_notify", [True, False])
def test_tls_truncated_body(server_identity, no_verify, close_notify):
    payload = b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n" + b"z" * 400
    port, thread, _ = _serve(server_identity, payload, close_notify)
    with pytest.raises(IncompleteResponse, match="400 de 1000"):
        TlsHttp().get(f"https://localhost:{port}/x")
    thread.join(timeout=10)


def test_tls_truncated_chunked(server_identity, no_verify):
    payload = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n"
    port, thread, _ = _serve(server_identity, payload, close_notify=False)
    with pytest.raises(IncompleteResponse, match="chunk final"):
        TlsHttp().get(f"https://localhost:{port}/x")
    thread.join(timeout=10)


def test_tls_chunked_and_close_delimited(server_identity, no_verify):
    payload = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\n\r\n"
    port, thread, _ = _serve(server_identity, payload)
    assert TlsHttp().get(f"https://localhost:{port}/x").body == b"abcde"
    thread.join(timeout=10)

    port, thread, _ = _serve(server_identity, b"HTTP/1.1 200 OK\r\n\r\nate fechar", close_notify=False)
    assert TlsHttp().get(f"https://localhost:{port}/x").body == b"ate fechar"
    thread.join(timeout=10)


def test_tls_server_closes_without_answer(server_identity, no_verify):
    port, thread, _ = _serve(server_identity, b"", close_notify=False)
    with pytest.raises(IncompleteResponse, match="antes da resposta|sem enviar resposta"):
        TlsHttp().get(f"https://localhost:{port}/x")
    thread.join(timeout=10)


# --- verify_server ------------------------------------------------------------


def _ca_and_leaf(host, not_before):
    now = datetime.datetime.now(datetime.UTC)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AC de teste")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    return ca, leaf


class _Cert:
    def __init__(self, cert):
        self.bytes = bytearray(cert.public_bytes(Encoding.DER))


class _Conn:
    def __init__(self, certs):
        chain = type("Chain", (), {"x509List": [_Cert(c) for c in certs]})()
        self.session = type("Session", (), {"serverCertChain": chain})()


def test_verify_server_uses_utc_now(monkeypatch):
    # Certificado emitido há um minuto: com hora local tratada como UTC (fusos a oeste
    # de Greenwich, como o Brasil), a validação acharia que ele ainda não vale.
    ca, leaf = _ca_and_leaf("gerid.teste", datetime.datetime.now(datetime.UTC) - datetime.timedelta(minutes=1))
    monkeypatch.setattr(http, "_roots", lambda: Store([ca]))
    assert http.verify_server(_Conn([leaf]), "gerid.teste") == leaf


def test_verify_server_rejects_other_host(monkeypatch):
    ca, leaf = _ca_and_leaf("gerid.teste", datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=1))
    monkeypatch.setattr(http, "_roots", lambda: Store([ca]))
    with pytest.raises(Exception):
        http.verify_server(_Conn([leaf]), "outro.teste")


# --- túnel, certificado de cliente e cabeçalhos do CAS --------------------------


@pytest.fixture
def record_verify(monkeypatch):
    seen = []
    monkeypatch.setattr(http, "verify_server", lambda connection, host: seen.append(host) or "CERT")
    return seen


def test_tcp_target_defaults_and_tunnel(monkeypatch):
    monkeypatch.delenv("GERID_TUNNEL", raising=False)
    monkeypatch.delenv("GERID_TUNNEL_443", raising=False)
    assert http.tcp_target(http.GERID_HOST, 8443) == (http.GERID_HOST, 8443)
    monkeypatch.setenv("GERID_TUNNEL", "127.0.0.1:8444")
    assert http.tcp_target(http.GERID_HOST, 8443) == ("127.0.0.1", 8444)
    assert http.tcp_target(http.GERID_HOST, 443) == (http.GERID_HOST, 443)
    monkeypatch.setenv("GERID_TUNNEL", "127.0.0.1")
    assert http.tcp_target(http.GERID_HOST, 8443) == ("127.0.0.1", 8443)
    monkeypatch.setenv("GERID_TUNNEL_443", "127.0.0.1:8445")
    assert http.tcp_target(http.GERID_HOST, 443) == ("127.0.0.1", 8445)
    # O túnel é só do GERID: a API do portal (outro host) nunca é desviada.
    assert http.tcp_target("atendimento.inss.gov.br", 443) == ("atendimento.inss.gov.br", 443)


def test_tunnel_diverts_only_tcp_and_sends_client_cert_on_8443(server_identity, record_verify, monkeypatch):
    """GERID_TUNNEL: TCP no túnel local; SNI, Host e verificação com o nome real; mTLS na 8443."""
    client_cert, client_key = _self_signed("titular")
    info = {}
    payload = b"HTTP/1.1 302 Found\r\nLocation: /x\r\nSet-Cookie: TGC=abc; Path=/\r\nContent-Length: 0\r\n\r\n"
    port, thread, seen = _serve(server_identity, payload, req_cert=True, info=info)
    monkeypatch.setenv("GERID_TUNNEL", f"127.0.0.1:{port}")
    transport = http.CasHttp(client_chain=to_tlslite_chain([client_cert]), client_key=client_key)
    response = transport.get(f"https://{http.GERID_HOST}:8443/cas/login")
    thread.join(timeout=10)
    assert response.status == 302 and response.cookies() == {"TGC": "abc"}
    assert response.status_line == "HTTP/1.1 302 Found"
    assert info["sni"] == http.GERID_HOST
    assert record_verify == [http.GERID_HOST]
    assert seen[0].split(b"\r\n")[1] == f"Host: {http.GERID_HOST}:8443".encode()
    assert info["client_chain"] is not None and info["client_chain"].getNumCerts() == 1
    shake = response.handshake
    assert shake.tcp_target == ("127.0.0.1", port) and shake.server_cert == "CERT"
    assert shake.version and shake.cipher and shake.elapsed >= 0


def test_tunnel_443_never_sends_client_cert(server_identity, record_verify, monkeypatch):
    client_cert, client_key = _self_signed("titular")
    info = {}
    port, thread, seen = _serve(server_identity, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                                req_cert=True, info=info)
    monkeypatch.setenv("GERID_TUNNEL_443", f"127.0.0.1:{port}")
    transport = http.CasHttp(client_chain=to_tlslite_chain([client_cert]), client_key=client_key)
    assert transport.get(f"https://{http.GERID_HOST}/cas/oauth2.0/authorize?a=1").body == b"ok"
    thread.join(timeout=10)
    assert info["sni"] == http.GERID_HOST and not info["client_chain"]
    assert seen[0].split(b"\r\n")[:2] == [b"GET /cas/oauth2.0/authorize?a=1 HTTP/1.1",
                                            f"Host: {http.GERID_HOST}".encode()]


class _Recorder(http.CasHttp):
    """Só monta o pedido: mostra os bytes exatos que iriam ao servidor."""

    def head(self, method, url, form=None, cookies=None, referer=None):
        from urllib.parse import urlencode, urlsplit

        parts = urlsplit(url)
        port = parts.port or 443
        host = parts.hostname if port == 443 else f"{parts.hostname}:{port}"
        target = parts.path + (f"?{parts.query}" if parts.query else "")
        body = urlencode(form).encode() if form is not None else b""
        content_type = "application/x-www-form-urlencoded" if form is not None else None
        return self._head(method, target, host, content_type, body, referer, cookies, None)


def test_cas_get_headers_match_the_historic_login_flow():
    lines = _Recorder().head("GET", f"https://{http.GERID_HOST}:8443/cas/logout", cookies={"TGC": "t", "X": "1"})
    assert lines == [
        "GET /cas/logout HTTP/1.1", f"Host: {http.GERID_HOST}:8443", "User-Agent: gerid-adapter-poc",
        "Accept: text/html,*/*", "Cookie: TGC=t; X=1", "Connection: close",
    ]
    assert _Recorder().head("GET", f"https://{http.GERID_HOST}/a?b=1")[:2] == [
        "GET /a?b=1 HTTP/1.1", f"Host: {http.GERID_HOST}"]


def test_cas_post_headers_match_the_historic_totp_post():
    lines = _Recorder().head("POST", f"https://{http.GERID_HOST}/cas/login", form={"token": "1", "e": "s"},
                             cookies={"TGC": "t"}, referer="https://ref/")
    assert lines == [
        "POST /cas/login HTTP/1.1", f"Host: {http.GERID_HOST}", "User-Agent: gerid-adapter-poc",
        "Accept: text/html,*/*", "Content-Type: application/x-www-form-urlencoded", "Content-Length: 11",
        f"Origin: https://{http.GERID_HOST}", "Connection: close", "Referer: https://ref/", "Cookie: TGC=t",
    ]


def test_api_transport_headers_unchanged():
    lines = TlsHttp()._head("GET", "/x", "h", None, b"", "https://r/", {"a": "1"}, {"Authorization": "B"})
    assert lines == ["GET /x HTTP/1.1", "Host: h", "User-Agent: gerid-adapter",
                     "Accept: text/html,application/json,*/*", "Connection: close",
                     "Referer: https://r/", "Cookie: a=1", "Authorization: B"]
