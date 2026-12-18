"""HTTP/1.1 mínimo sobre tlslite-ng para o GERID, com ou sem certificado de cliente.

O GERID só negocia TLS 1.2 com troca de chave RSA, que o módulo ssl do Python recusa
por padrão; por isso o tlslite também é usado nas conexões sem certificado.
"""

import json
import socket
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


@dataclass
class Response:
    url: str
    status: int
    headers: list = field(default_factory=list)  # [(nome, valor)]
    body: bytes = b""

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
    s.minVersion = s.maxVersion = (3, 3)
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
    return Response(url, status, headers, body)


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


class TlsHttp:
    """Uma conexão por requisição (Connection: close), como o CAS espera de um navegador simples."""

    def __init__(self, client_chain=None, client_key=None, user_agent=USER_AGENT):
        self.client_chain = client_chain
        self.client_key = client_key
        self.user_agent = user_agent

    def request(self, method, url, form=None, cookies=None, referer=None, headers=None, json_body=None):
        parts = urlsplit(url)
        port = parts.port or 443
        host_header = parts.hostname if port == 443 else f"{parts.hostname}:{port}"
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        body = b""
        lines = [f"{method} {target} HTTP/1.1", f"Host: {host_header}", f"User-Agent: {self.user_agent}",
                 "Accept: text/html,application/json,*/*", "Connection: close"]
        if json_body is not None:
            body = json.dumps(json_body).encode()
            lines += ["Content-Type: application/json", f"Content-Length: {len(body)}",
                      f"Origin: https://{host_header}"]
        elif form is not None:
            body = urlencode(form).encode()
            lines += ["Content-Type: application/x-www-form-urlencoded", f"Content-Length: {len(body)}",
                      f"Origin: https://{host_header}"]
        if referer:
            lines.append(f"Referer: {referer}")
        if cookies:
            lines.append("Cookie: " + "; ".join(f"{k}={v}" for k, v in cookies.items()))
        for name, value in (headers or {}).items():
            lines.append(f"{name}: {value}")

        sock = socket.create_connection((parts.hostname, port), timeout=30)
        connection = TLSConnection(sock)
        try:
            use_cert = self.client_chain is not None and port == 8443
            connection.handshakeClientCert(
                self.client_chain if use_cert else None,
                self.client_key if use_cert else None,
                settings=tls_settings(),
                serverName=parts.hostname,
            )
            verify_server(connection, parts.hostname)
            connection.write(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
            data = read_response(connection, method)
        finally:
            try:
                connection.close()
            except (OSError, TLSError):
                # Lendo só até o fim do corpo, o servidor pode já ter fechado o socket
                # quando o close_notify sai; a resposta já está completa (ou o erro real já subiu).
                pass
        return parse_response(url, data, method)

    def get(self, url, cookies=None, referer=None, headers=None):
        return self.request("GET", url, cookies=cookies, referer=referer, headers=headers)

    def post(self, url, form, cookies=None, referer=None, headers=None):
        return self.request("POST", url, form=form, cookies=cookies, referer=referer, headers=headers)

    def post_json(self, url, payload, cookies=None, referer=None, headers=None):
        return self.request("POST", url, cookies=cookies, referer=referer, headers=headers, json_body=payload)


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
