"""HTTP/1.1 mínimo sobre tlslite-ng para o GERID, com ou sem certificado de cliente.

O GERID só negocia TLS 1.2 com troca de chave RSA, que o módulo ssl do Python recusa
por padrão; por isso o tlslite também é usado nas conexões sem certificado.

Único cliente HTTP do adaptador: API do portal (`TlsHttp`) e CAS do GERID
(`CasHttp`, com os cabeçalhos que o fluxo de login sempre enviou). Túnel:
``GERID_TUNNEL`` (8443) e ``GERID_TUNNEL_443`` desviam só o TCP das conexões ao
GERID; SNI, Host e verificação do certificado continuam com o nome real.
"""

import json
import os
import select
import socket
import threading
import time
import warnings
from dataclasses import dataclass, field
from functools import lru_cache
from urllib.parse import urlencode, urljoin, urlsplit

import certifi
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.verification import PolicyBuilder, Store
from tlslite import HandshakeSettings, TLSConnection, X509, X509CertChain
from tlslite.errors import TLSAbruptCloseError, TLSError

USER_AGENT = "gerid-adapter"
MAX_BODY = 50_000_000  # relatórios consolidados passam de 2 MB em Base64
GERID_HOST = "geridinss.dataprev.gov.br"
MTLS_PORT = 8443  # única porta em que o certificado de cliente é apresentado
KEEPALIVE_IDLE = 30  # segundos que uma conexão ociosa pode esperar no pool antes de ser descartada
KEEPALIVE_POOL = 4  # conexões ociosas guardadas por destino


@dataclass(frozen=True)
class Handshake:
    """O que a CLI mostra do handshake: nada aqui é segredo."""

    version: str
    cipher: str
    implementation: str
    elapsed: float  # segundos
    server_cert: object  # cryptography.x509.Certificate do servidor, já verificado
    tcp_target: tuple  # (host, porta) do TCP: difere do nome real quando há túnel


@dataclass
class Response:
    url: str
    status: int
    headers: list = field(default_factory=list)  # [(nome, valor)]
    body: bytes = b""
    status_line: str = ""
    handshake: Handshake | None = None

    def header(self, name):
        return next((v for k, v in self.headers if k.lower() == name.lower()), None)

    def cookies(self):
        result = {}
        for name, value in self.headers:
            if name.lower() == "set-cookie" and "=" in value:
                key, _, rest = value.partition("=")
                result[key.strip()] = rest.split(";", 1)[0]
        return result

    @property
    def location(self):
        value = self.header("Location")
        return urljoin(self.url, value) if value else None

    @property
    def is_html(self):
        return b"<html" in self.body[:4000].lower()


def tls_settings():
    s = HandshakeSettings()
    s.minVersion = s.maxVersion = (3, 3)  # pyright: ignore[reportAttributeAccessIssue] (stub do tlslite)
    s.rsaSchemes = ["pkcs1"]  # assinatura que o token faz com CKM_RSA_PKCS
    s.rsaSigHashes = ["sha256", "sha384", "sha512"]
    return s


def tlslite_cert(cert):
    parsed = X509()
    parsed.parseBinary(cert.public_bytes(Encoding.DER))  # parseBinary não devolve o objeto
    return parsed


def to_tlslite_chain(certs):
    return X509CertChain([tlslite_cert(cert) for cert in certs])


@lru_cache(maxsize=1)
def _roots():
    with warnings.catch_warnings():  # o bundle do certifi tem raízes antigas com serial negativo
        warnings.simplefilter("ignore")
        return Store(x509.load_pem_x509_certificates(open(certifi.where(), "rb").read()))


def tcp_target(host, port):
    """(host, porta) do TCP: o próprio destino ou o túnel SSH, só para o GERID.

    GERID_TUNNEL desvia a 8443 (mTLS); GERID_TUNNEL_443 desvia a 443. Quando o
    login passa pelo túnel, o authorize precisa sair pelo MESMO egresso, senão
    o CAS rejeita o TGC (foi mintado por outro IP). Ex.: "127.0.0.1:8444".
    """
    if host != GERID_HOST:
        return host, port
    override = os.environ.get("GERID_TUNNEL_443" if port == 443 else "GERID_TUNNEL", "")
    if override.strip():
        tunnel_host, _, tunnel_port = override.partition(":")
        return tunnel_host.strip() or "127.0.0.1", int(tunnel_port.strip() or port)
    return host, port


def verify_server(connection, host):
    """Valida cadeia e nome do servidor antes de enviar qualquer dado."""
    chain = [x509.load_der_x509_certificate(bytes(c.bytes)) for c in connection.session.serverCertChain.x509List]
    # Sem .time(...), o verificador usa o instante atual em UTC.
    PolicyBuilder().store(_roots()).build_server_verifier(x509.DNSName(host)).verify(chain[0], chain[1:])
    return chain[0]


class MalformedResponse(RuntimeError):
    """O servidor respondeu algo que não é uma resposta HTTP/1.1 válida."""


class IncompleteResponse(MalformedResponse):
    """A conexão terminou antes de a resposta chegar inteira."""


class ResponseTooLarge(RuntimeError):
    """A resposta passou de MAX_BODY bytes."""


_HEAD_END = b"\r\n\r\n"


def _parse_head(head):
    """Linha de status e cabeçalhos; erro claro se não for HTTP."""
    lines = head.decode("iso-8859-1").split("\r\n")
    parts = lines[0].split(None, 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/") or not (parts[1].isdigit() and len(parts[1]) == 3):
        raise MalformedResponse(f"Resposta sem linha de status HTTP válida: {lines[0][:80]!r}")
    headers = []
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers.append((name.strip(), value.strip()))
    return int(parts[1]), headers


def _framing(status, headers, method):
    """Como o corpo é delimitado: ("none", 0), ("chunked", None), ("length", n) ou ("close", None)."""
    if (method or "").upper() == "HEAD" or 100 <= status < 200 or status in (204, 304):
        return "none", 0
    if any(k.lower() == "transfer-encoding" and "chunked" in v.lower() for k, v in headers):
        return "chunked", None
    lengths = {part.strip() for k, v in headers if k.lower() == "content-length" for part in v.split(",")}
    if lengths:
        if len(lengths) != 1 or not next(iter(lengths)).isdigit():
            raise MalformedResponse(f"Content-Length inválido na resposta: {sorted(lengths)}")
        return "length", int(lengths.pop())
    return "close", None


def _scan_chunks(data, pos=0, chunks=None):
    """Percorre o corpo chunked a partir de `pos`.

    Devolve (fim, pos): `fim` é o índice logo após o chunk final e os trailers,
    ou None se ainda falta dado; `pos` é onde retomar. Se `chunks` for uma lista,
    recebe os pedaços de dados.
    """
    while True:
        line_end = data.find(b"\r\n", pos)
        if line_end < 0:
            return None, pos
        size_text = bytes(data[pos:line_end]).split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            raise MalformedResponse(f"Tamanho de chunk inválido: {size_text[:20]!r}") from None
        if size < 0:
            raise MalformedResponse(f"Tamanho de chunk inválido: {size_text[:20]!r}")
        start = line_end + 2
        if size == 0:
            if data[start : start + 2] == b"\r\n":
                return start + 2, pos
            trailers_end = data.find(_HEAD_END, start)
            return (None, pos) if trailers_end < 0 else (trailers_end + 4, pos)
        if len(data) < start + size + 2:
            return None, pos
        if data[start + size : start + size + 2] != b"\r\n":
            raise MalformedResponse("Chunk sem CRLF no fim: corpo chunked corrompido.")
        if chunks is not None:
            chunks.append(data[start : start + size])
        pos = start + size + 2


def dechunk(body):
    """Corpo chunked decodificado; IncompleteResponse se faltar o chunk final."""
    chunks = []
    end, _ = _scan_chunks(body, 0, chunks)
    if end is None:
        received = sum(len(c) for c in chunks)
        raise IncompleteResponse(
            f"Resposta chunked incompleta: chegaram {received} bytes de dados sem o chunk final de tamanho zero."
        )
    return b"".join(bytes(c) for c in chunks)


def parse_response(url, data, method=None):
    """Monta a Response a partir dos bytes recebidos, conferindo se o corpo veio inteiro."""
    data = bytes(data)
    if _HEAD_END not in data:
        if not data:
            raise IncompleteResponse("O servidor fechou a conexão sem enviar resposta.")
        _parse_head(data.split(b"\r\n", 1)[0])  # linha de status inválida tem precedência
        raise IncompleteResponse(f"Cabeçalho HTTP incompleto: chegaram {len(data)} bytes sem a linha em branco final.")
    head, _, body = data.partition(_HEAD_END)
    status, headers = _parse_head(head)
    kind, length = _framing(status, headers, method)
    if kind == "none":
        body = b""
    elif kind == "chunked":
        body = dechunk(body)
    elif kind == "length":
        if len(body) < length:
            raise IncompleteResponse(f"Resposta incompleta: chegaram {len(body)} de {length} bytes do corpo.")
        body = body[:length]
    status_line = head.split(b"\r\n", 1)[0].decode("iso-8859-1")
    return Response(url, status, headers, body, status_line)


def _is_close(error):
    """Fechamento da conexão sem close_notify: comum em servidores HTTP e tratado como fim de stream."""
    return isinstance(error, (TLSAbruptCloseError, ConnectionResetError, ConnectionAbortedError))


def read_response(connection, method=None, max_body=None):
    """Lê uma resposta HTTP/1.1 inteira; para assim que o corpo estiver completo.

    Sem Content-Length nem chunked, lê até o servidor fechar. Erros de leitura
    viram IncompleteResponse quando a resposta não chegou inteira.
    """
    limit = MAX_BODY if max_body is None else max_body
    data = bytearray()
    head_len = None  # tamanho do cabeçalho com a linha em branco, quando completo
    kind = length = None
    chunk_pos = 0
    while True:
        if head_len is not None:
            if kind == "none":
                break
            if kind == "length" and len(data) - head_len >= length:
                break
            if kind == "chunked":
                end, chunk_pos = _scan_chunks(data, chunk_pos)
                if end is not None:
                    break
        try:
            piece = connection.read()
        except Exception as error:
            if head_len is None:
                if data:
                    raise IncompleteResponse(
                        f"Conexão interrompida no meio do cabeçalho HTTP ({type(error).__name__})."
                    ) from error
                raise IncompleteResponse(f"Conexão interrompida antes da resposta ({type(error).__name__}).") from error
            if kind == "close" and _is_close(error):
                break
            if kind == "close":
                raise IncompleteResponse(
                    f"Leitura interrompida após {len(data) - head_len} bytes do corpo ({type(error).__name__})."
                ) from error
            break  # parse_response diz quanto faltou
        if not piece:
            break
        data += piece
        if head_len is None:
            index = data.find(_HEAD_END, max(0, len(data) - len(piece) - 3))
            if index >= 0:
                head_len = index + 4
                status, headers = _parse_head(bytes(data[:index]))
                kind, length = _framing(status, headers, method)
                chunk_pos = head_len
                if kind == "length" and length > limit:
                    raise ResponseTooLarge(f"Resposta de {length} bytes passa do limite de {limit} bytes.")
        if len(data) - (head_len or 0) > limit:
            raise ResponseTooLarge(f"Resposta passou do limite de {limit} bytes sem terminar.")
    return bytes(data)


class _CountingReader:
    """Repassa `read()` contando quantos bytes da resposta chegaram."""

    def __init__(self, connection):
        self.connection = connection
        self.received = 0

    def read(self):
        piece = self.connection.read()
        if piece:
            self.received += len(piece)
        return piece


def _close_quietly(connection):
    try:
        connection.close()
    except (OSError, TLSError):
        # Lendo só até o fim do corpo, o servidor pode já ter fechado o socket
        # quando o close_notify sai; a resposta já está completa (ou o erro real já subiu).
        pass


def _peer_closed(connection):
    """A conexão ociosa já tem algo para ler (FIN, alerta ou lixo): não serve para outro pedido."""
    buffered = getattr(connection.sock, "_read_buffer", b"")
    if buffered:
        return True
    raw = getattr(connection.sock, "socket", connection.sock)
    try:
        readable, _, _ = select.select([raw], [], [], 0)
    except (OSError, ValueError):
        return True
    return bool(readable)


def _message_end(data, method):
    """Índice logo após o fim da resposta em `data`, ou None se ela só termina no fechamento."""
    index = data.find(_HEAD_END)
    if index < 0:
        return None
    head_len = index + 4
    status, headers = _parse_head(data[:index])
    kind, length = _framing(status, headers, method)
    if kind == "none":
        return head_len
    if kind == "length":
        return head_len + length
    if kind == "chunked":
        return _scan_chunks(data, head_len)[0]
    return None


def _reusable(response, data, method):
    """A conexão pode levar outro pedido: HTTP/1.1, sem `Connection: close`, corpo delimitado e nada sobrando."""
    if not response.status_line.startswith("HTTP/1.1 ") or response.status < 200:
        return False
    if any(token.strip().lower() == "close" for token in (response.header("Connection") or "").split(",")):
        return False
    return _message_end(data, method) == len(data)


class StaleConnection(IncompleteResponse):
    """A conexão reaproveitada foi fechada pelo servidor antes de qualquer byte da resposta."""


class TlsHttp:
    """Cliente HTTP/1.1 sobre tlslite.

    Padrão: uma conexão por requisição (`Connection: close`), como o CAS espera de um
    navegador simples. Com `keep_alive=True` (só a API do portal), as conexões ociosas
    ficam num pool por destino e são reaproveitadas entre requisições seguidas:

    - cada conexão NOVA passa pelo handshake e pela verificação do certificado do
      servidor antes de qualquer byte de dados (igual ao modo sem keep-alive);
    - uma conexão só volta ao pool se a resposta for HTTP/1.1, sem `Connection: close`,
      com corpo delimitado (Content-Length, chunked ou sem corpo) e nada além dela;
    - se o servidor fechou a conexão ociosa e NENHUM byte da resposta chegou, um GET é
      repetido uma vez numa conexão nova; qualquer outro método sobe o erro, sem repetir;
    - cada conexão é usada por uma thread de cada vez (sai do pool enquanto está em uso).
    """

    accept = "text/html,application/json,*/*"

    def __init__(self, client_chain=None, client_key=None, user_agent=USER_AGENT, keep_alive=False):
        self.client_chain = client_chain
        self.client_key = client_key
        self.user_agent = user_agent
        self.keep_alive = keep_alive
        self._pool_lock = threading.Lock()
        self._idle = {}  # (host, porta) -> [(conexão, handshake, ociosa desde)]
        self.connections_opened = 0  # quantos handshakes este cliente fez (diagnóstico e testes)

    def _head(self, method, target, host_header, content_type, body, referer, cookies, headers):
        """Linhas do pedido (sem a linha em branco final), na ordem em que vão ao servidor."""
        lines = [f"{method} {target} HTTP/1.1", f"Host: {host_header}", f"User-Agent: {self.user_agent}",
                 f"Accept: {self.accept}", "Connection: keep-alive" if self.keep_alive else "Connection: close"]
        if content_type:
            lines += [f"Content-Type: {content_type}", f"Content-Length: {len(body)}",
                      f"Origin: https://{host_header}"]
        if referer:
            lines.append(f"Referer: {referer}")
        if cookies:
            lines.append("Cookie: " + "; ".join(f"{k}={v}" for k, v in cookies.items()))
        for name, value in (headers or {}).items():
            lines.append(f"{name}: {value}")
        return lines

    def _connect(self, hostname, port):
        """Conexão nova: TCP (túnel, se houver) + handshake + verificação do servidor."""
        # O túnel muda só o TCP: SNI, Host e verificação seguem com o nome real.
        address = tcp_target(hostname, port)
        sock = socket.create_connection(address, timeout=30)
        connection = TLSConnection(sock)
        try:
            use_cert = self.client_chain is not None and port == MTLS_PORT
            started = time.monotonic()
            connection.handshakeClientCert(
                self.client_chain if use_cert else None,
                self.client_key if use_cert else None,
                settings=tls_settings(),
                serverName=hostname,
            )
            elapsed = time.monotonic() - started
            server_cert = verify_server(connection, hostname)  # antes de qualquer byte de dados
        except BaseException:
            _close_quietly(connection)
            raise
        self.connections_opened += 1
        handshake = Handshake(
            connection.getVersionName(), connection.getCipherName(),
            connection.getCipherImplementation(), elapsed, server_cert, address,
        )
        return connection, handshake

    def _checkout(self, key):
        """Uma conexão ociosa e ainda aberta para o destino, ou None."""
        now = time.monotonic()
        stale = []
        found = None
        with self._pool_lock:
            entries = self._idle.get(key, [])
            while entries:
                connection, handshake, since = entries.pop()
                if now - since <= KEEPALIVE_IDLE and not _peer_closed(connection):
                    found = connection, handshake
                    break
                stale.append(connection)
        for connection in stale:
            _close_quietly(connection)
        return found

    def _checkin(self, key, connection, handshake):
        with self._pool_lock:
            entries = self._idle.setdefault(key, [])
            if len(entries) < KEEPALIVE_POOL:
                entries.append((connection, handshake, time.monotonic()))
                return
        _close_quietly(connection)

    def close(self):
        """Fecha as conexões ociosas (as em uso fecham ao terminar a requisição)."""
        with self._pool_lock:
            entries = [entry for items in self._idle.values() for entry in items]
            self._idle.clear()
        for connection, _, _ in entries:
            _close_quietly(connection)

    def request(self, method, url, form=None, cookies=None, referer=None, headers=None, json_body=None):
        parts = urlsplit(url)
        port = parts.port or 443
        host_header = parts.hostname if port == 443 else f"{parts.hostname}:{port}"
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        body, content_type = b"", None
        if json_body is not None:
            body, content_type = json.dumps(json_body).encode(), "application/json"
        elif form is not None:
            body, content_type = urlencode(form).encode(), "application/x-www-form-urlencoded"
        lines = self._head(method, target, host_header, content_type, body, referer, cookies, headers)
        payload = ("\r\n".join(lines) + "\r\n\r\n").encode() + body
        if self.keep_alive:
            return self._request_keep_alive(method, url, parts.hostname, port, payload)

        connection, handshake = self._connect(parts.hostname, port)
        try:
            connection.write(payload)
            data = read_response(connection, method)
        finally:
            _close_quietly(connection)
        response = parse_response(url, data, method)
        response.handshake = handshake
        return response

    def _request_keep_alive(self, method, url, hostname, port, payload):
        key = (hostname, port)
        pooled = self._checkout(key)
        if pooled is not None:
            connection, handshake = pooled
            reader = _CountingReader(connection)
            try:
                connection.write(payload)
                data = read_response(reader, method)
                if not data:
                    raise IncompleteResponse("O servidor fechou a conexão sem enviar resposta.")
            except Exception as error:
                _close_quietly(connection)
                timed_out = isinstance(error, TimeoutError) or isinstance(error.__cause__, TimeoutError)
                if reader.received or timed_out or not isinstance(error, (IncompleteResponse, OSError, TLSError)):
                    raise
                if method.upper() != "GET":
                    raise StaleConnection(
                        f"A conexão reaproveitada foi fechada pelo servidor antes da resposta; o {method} "
                        "não foi repetido (confira se ele chegou antes de tentar de novo)."
                    ) from error
                # GET sem nenhum byte de resposta: o servidor fechou a ociosa; repete numa conexão nova.
            else:
                return self._finish(key, url, method, connection, handshake, data)
        connection, handshake = self._connect(hostname, port)
        try:
            connection.write(payload)
            data = read_response(connection, method)
        except BaseException:
            _close_quietly(connection)
            raise
        return self._finish(key, url, method, connection, handshake, data)

    def _finish(self, key, url, method, connection, handshake, data):
        try:
            response = parse_response(url, data, method)
            reusable = _reusable(response, data, method)
        except BaseException:
            _close_quietly(connection)
            raise
        response.handshake = handshake
        if reusable:
            self._checkin(key, connection, handshake)
        else:
            _close_quietly(connection)
        return response

    def get(self, url, cookies=None, referer=None, headers=None):
        return self.request("GET", url, cookies=cookies, referer=referer, headers=headers)

    def post(self, url, form, cookies=None, referer=None, headers=None):
        return self.request("POST", url, form=form, cookies=cookies, referer=referer, headers=headers)

    def post_json(self, url, payload, cookies=None, referer=None, headers=None):
        return self.request("POST", url, cookies=cookies, referer=referer, headers=headers, json_body=payload)


CAS_USER_AGENT = "gerid-adapter-poc"


class CasHttp(TlsHttp):
    """TlsHttp com os cabeçalhos, na ordem, que o login/authorize/logout do CAS sempre mandou.

    O CAS pode ser sensível a eles e não há como testar contra o GERID real: GET
    leva Host, User-Agent, Accept, Cookie e Connection; POST leva Content-Type,
    Content-Length e Origin antes do Connection, e Referer e Cookie depois.
    """

    accept = "text/html,*/*"

    def __init__(self, client_chain=None, client_key=None, user_agent=CAS_USER_AGENT):
        super().__init__(client_chain, client_key, user_agent)

    def _head(self, method, target, host_header, content_type, body, referer, cookies, headers):
        lines = [f"{method} {target} HTTP/1.1", f"Host: {host_header}", f"User-Agent: {self.user_agent}",
                 f"Accept: {self.accept}"]
        cookie = "Cookie: " + "; ".join(f"{k}={v}" for k, v in cookies.items()) if cookies else None
        if content_type:
            lines += [f"Content-Type: {content_type}", f"Content-Length: {len(body)}",
                      f"Origin: https://{host_header}", "Connection: close"]
            if referer:
                lines.append(f"Referer: {referer}")
            if cookie:
                lines.append(cookie)
        else:
            if cookie:
                lines.append(cookie)
            lines.append("Connection: close")
            if referer:
                lines.append(f"Referer: {referer}")
        for name, value in (headers or {}).items():
            lines.append(f"{name}: {value}")
        return lines


def impersonated_post_json(url, payload, headers=None, timeout=30, *, allow_redirects=True):
    """POST JSON com TLS impersonando o Chrome.

    O transporte tlslite tem fingerprint TLS próprio e o TLS padrão do Python
    tem a conexão derrubada: alguns endpoints protegidos por WAF só aceitam
    stacks comuns, então aqui o TLS imita o Chrome (via curl_cffi).
    """
    from curl_cffi import requests as curl_requests

    head = {"Content-Type": "application/json", "Accept": "application/json"}
    for name, value in (headers or {}).items():
        head[name] = value
    session = curl_requests.Session(impersonate="chrome", verify=certifi.where())
    try:
        body = {"data": b"null"} if payload is None else {"json": payload}
        redirects = {} if allow_redirects else {"allow_redirects": False}
        result = session.post(url, **body, headers=head, timeout=timeout, **redirects)
    except Exception as error:
        raise RuntimeError(f"Falha de rede ao chamar o portal ({type(error).__name__})") from None
    return Response(url, result.status_code, list(result.headers.items()), result.content)
