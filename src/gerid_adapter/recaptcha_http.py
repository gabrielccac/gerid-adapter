"""EXPERIMENTAL: `tokenReCAPTCHA` (reCAPTCHA Enterprise) cunhado só por HTTP, sem navegador.

O portal chama ``grecaptcha.enterprise.execute(SITE_KEY, {action})``. Dentro do navegador isso
são duas requisições ao Google: ``GET /recaptcha/enterprise/anchor`` (devolve um token de âncora
num ``<input type="hidden" id="recaptcha-token">``) e ``POST /recaptcha/enterprise/reload`` com um
corpo protobuf pequeno (versão, token de âncora, motivo, ação, site key), cuja resposta
``)]}'["rresp","<token>",...]`` traz o token final. Este módulo repete exatamente essa troca com
``curl_cffi`` imitando o TLS do Chrome: não abre navegador, não importa playwright e não precisa do
``portal-session.json``.

O Google entrega o token; se o portal o aceita (a nota do Enterprise é avaliada pelo INSS) só se
sabe medindo com sessão real. Por isso é opcional (``INSS_BROWSER=http`` ou
``gerid-poc api --browser http``) e nunca entra sozinho na fila padrão do MCP.

Crédito do protocolo: EvickaStudio/BypassV3 (Apache-2.0), via o cliente anchor/reload do
jurisync (``connectors/esaj/recaptcha.py``, v3 comum), com as duas correções achadas lá contra o
Google: o ``co`` usa ``.`` em vez de ``=`` no preenchimento do base64, e o anchor exige um
User-Agent de navegador. Aqui os caminhos são os do Enterprise (``enterprise.js``,
``/recaptcha/enterprise/anchor`` e ``/reload``) e o anchor leva ``anchor-ms``/``execute-ms``
como o ``enterprise.js`` do portal declara. Só a ação do próprio portal é enviada.

Nenhum token (de âncora, final ou JWT) aparece em erros: só o status HTTP e o tipo da falha.
"""

import base64
import json
import re
import secrets
import string
import threading
import time
import urllib.parse

GOOGLE = "https://www.google.com"
API = GOOGLE + "/recaptcha/enterprise"
SCRIPT_URL = GOOGLE + "/recaptcha/enterprise.js"
# O enterprise.js do portal declara estes prazos (cfg['anchor-ms'], cfg['execute-ms']).
ANCHOR_MS = "20000"
EXECUTE_MS = "30000"
VERSION_TTL = 300  # segundos de cache da versão lida do enterprise.js
IMPERSONATE = "chrome"

RELEASE = re.compile(r"recaptcha/releases/([A-Za-z0-9_-]+)/")
ANCHOR_TOKEN = re.compile(r'id="recaptcha-token"\s+value="([^"]+)"|value="([^"]+)"\s+id="recaptcha-token"')
BROWSER_UA = re.compile(r"^Mozilla/5\.0 \(.+\) AppleWebKit/[\d.]+ \(KHTML, like Gecko\) Chrome/\d")


class MintHttpError(RuntimeError):
    """O Google não entregou o token pelo caminho HTTP (mensagem sem segredo)."""


_VERSION = {"value": None, "at": 0.0}
_VERSION_LOCK = threading.Lock()


def _varint(value):
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _field(number, payload):
    return _varint((number << 3) | 2) + _varint(len(payload)) + payload


def encode_reload_body(*, version, anchor_token, key, action, reason="q"):
    """Corpo protobuf do reload: 1 versão, 2 token de âncora, 6 motivo, 8 ação, 14 site key."""
    body = _field(1, version.encode()) + _field(2, anchor_token.encode()) + _field(6, reason.encode())
    if action:
        body += _field(8, action.encode())
    return body + _field(14, key.encode())


def encode_origin(origin):
    """Parâmetro ``co``: base64 de ``esquema://host:porta`` com ``.`` no lugar do ``=``."""
    parts = urllib.parse.urlsplit(origin)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    raw = f"{parts.scheme}://{parts.hostname}:{port}".encode()
    return base64.b64encode(raw).decode().replace("=", ".")


def _callback_name():
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(12))


def anchor_url(key, origin, version, hl="pt-BR", cb=None):
    query = {
        "ar": "1", "k": key, "co": encode_origin(origin), "hl": hl, "v": version,
        "size": "invisible", "anchor-ms": ANCHOR_MS, "execute-ms": EXECUTE_MS,
        "cb": cb or _callback_name(),
    }
    return API + "/anchor?" + urllib.parse.urlencode(query)


def parse_reload_response(text):
    """O token de ``)]}'["rresp","<token>",...]``; ``None`` se a resposta não trouxer um."""
    text = (text or "").strip().removeprefix(")]}'").strip()
    try:
        items = json.loads(text)
    except ValueError:
        match = re.search(r'\["rresp","([^"]+)"', text)
        return match[1] if match else None
    if isinstance(items, list) and len(items) >= 2 and items[0] == "rresp" and isinstance(items[1], str):
        return items[1] or None
    return None


def parse_version(script):
    match = RELEASE.search(script or "")
    if not match:
        raise MintHttpError("o enterprise.js do Google não traz a versão do reCAPTCHA")
    return match.group(1)


def browser_user_agent(token):
    """O ``auth-user-agent`` do JWT ``ifs_auth`` quando é um UA de Chrome; senão ``None``.

    ``None`` faz o ``curl_cffi`` mandar o UA do próprio perfil de ``impersonate`` (o mesmo que as
    rotas POST do portal usam em ``http.impersonated_post_json``): TLS e UA coerentes.
    """
    if not token:
        return None
    try:
        from gerid_adapter.api import jwt_claims

        agent = jwt_claims(token).get("auth-user-agent")
    except Exception:
        return None
    return agent if isinstance(agent, str) and BROWSER_UA.match(agent) else None


def _ifs_auth(state):
    token = (state or {}).get("ifs_auth")
    if token:
        return token
    try:
        from gerid_adapter.api import load_token

        return load_token()
    except Exception:
        return None


def _session():
    import certifi
    from curl_cffi import requests as curl_requests

    return curl_requests.Session(impersonate=IMPERSONATE, verify=certifi.where())


def _headers(user_agent, extra):
    headers = {"Accept-Language": "pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7", **extra}
    if user_agent:
        headers["User-Agent"] = user_agent
    return headers


def _request(http, method, url, what, **kwargs):
    try:
        return getattr(http, method)(url, impersonate=IMPERSONATE, **kwargs)
    except Exception as error:  # a mensagem da biblioteca pode trazer a URL com o token de âncora
        raise MintHttpError(f"falha de rede ao falar com o Google no {what} ({type(error).__name__})") from None


def script_version(http, key, origin, user_agent=None, timeout=30, now=None):
    """Versão do reCAPTCHA lida do ``enterprise.js`` (cache de ``VERSION_TTL`` segundos)."""
    now = time.monotonic() if now is None else now
    with _VERSION_LOCK:
        if _VERSION["value"] and now - _VERSION["at"] < VERSION_TTL:
            return _VERSION["value"]
    response = _request(
        http, "get", f"{SCRIPT_URL}?render={urllib.parse.quote(key)}", "enterprise.js",
        headers=_headers(user_agent, {"Accept": "*/*", "Referer": origin + "/", "Sec-Fetch-Dest": "script",
                                      "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Site": "cross-site"}),
        timeout=timeout,
    )
    if response.status_code != 200:
        raise MintHttpError(f"o enterprise.js do Google falhou (HTTP {response.status_code})")
    version = parse_version(response.text)
    with _VERSION_LOCK:
        _VERSION.update(value=version, at=now)
    return version


def forget_version():
    with _VERSION_LOCK:
        _VERSION.update(value=None, at=0.0)


def mint_token(key, action, origin, http=None, user_agent=None, timeout=30, tries=2):
    """Token Enterprise com a ação do portal, via anchor + reload. Erro sem segredo se não vier."""
    own = http is None
    http = http or _session()
    try:
        version = script_version(http, key, origin, user_agent, timeout)
        failures = []
        for _ in range(max(1, tries)):
            url = anchor_url(key, origin, version)
            anchor = _request(
                http, "get", url, "anchor",
                headers=_headers(user_agent, {
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    "Referer": origin + "/", "Sec-Fetch-Dest": "iframe", "Sec-Fetch-Mode": "navigate",
                    "Sec-Fetch-Site": "cross-site",
                }),
                timeout=timeout,
            )
            if anchor.status_code != 200:
                failures.append(f"anchor HTTP {anchor.status_code}")
                continue
            match = ANCHOR_TOKEN.search(anchor.text or "")
            if not match:
                failures.append("anchor sem token")
                continue
            reload = _request(
                http, "post", f"{API}/reload?k={urllib.parse.quote(key)}", "reload",
                content=encode_reload_body(version=version, anchor_token=match[1] or match[2], key=key,
                                           action=action),
                headers=_headers(user_agent, {
                    "Content-Type": "application/x-protobuffer", "Accept": "*/*", "Origin": GOOGLE,
                    "Referer": url, "Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors",
                    "Sec-Fetch-Site": "same-origin",
                }),
                timeout=timeout,
            )
            if reload.status_code != 200:
                failures.append(f"reload HTTP {reload.status_code}")
                continue
            token = parse_reload_response(reload.text)
            if token:
                return token
            failures.append("reload sem token")
        forget_version()  # versão velha é causa provável: a próxima chamada relê o script
        raise MintHttpError("o Google não entregou o token pelo caminho HTTP (" + "; ".join(failures) + ")")
    finally:
        if own:
            try:
                http.close()
            except Exception:
                pass


def mint(state=None, action=None, timeout_ms=60_000):
    """Ponto de entrada do backend ``http`` (ver ``recaptcha.mint``). ``state`` é opcional."""
    from gerid_adapter.recaptcha import PORTAL, PORTAL_ACTION, site_key

    agent = browser_user_agent(_ifs_auth(state))
    timeout = max(5, min(60, timeout_ms / 1000 / 2))
    return mint_token(site_key(), action or PORTAL_ACTION, PORTAL, user_agent=agent, timeout=timeout)
