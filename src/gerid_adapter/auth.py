"""Sessão do GERID como serviço: o núcleo que a CLI e o MCP usam.

Passos (cada um devolve um resultado tipado ou levanta `FalhaSessao` com um
`Motivo` e mensagem em português):

1. `login`: um C_Login no token A3 (ou o assinador de GERID_SIGNER) + handshake mTLS na 8443 +
   GET no CAS: grava o TGC.
2. `authorize`: OAuth implícito do portal com o TGC; envia o TOTP no máximo uma vez.
3. `complete_session`: troca do access_token + papel; grava os JWTs e o estado do portal.
4. `logout`: GET /cas/logout com o TGC.

`ensure` encadeia os passos em cascata (reusar → troca → authorize → login
completo) sob `session_lock`. Nada aqui escreve no stdout: o progresso sai por
`on_event` (a CLI imprime; o MCP ignora). Nenhum segredo (PIN, TOTP, TGC,
tokens, JWT) vai para eventos, exceções ou arquivos além dos de sempre.
"""

import json
import os
import re
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import StrEnum
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

from cryptography import x509

from gerid_adapter import api as api_mod
from gerid_adapter import net as netprobe
from gerid_adapter import paths
from gerid_adapter import pin as pin_store
from gerid_adapter import session as session_mod
from gerid_adapter import token as token_mod
from gerid_adapter import totp
from gerid_adapter.signers import select as signer_select
from gerid_adapter.http import GERID_HOST, MTLS_PORT, CasHttp, tcp_target, to_tlslite_chain
from gerid_adapter.tlskey import Pkcs11RSAKey

HOST = GERID_HOST
PORT = MTLS_PORT
CAS_PATH = "/cas/login"  # login X.509 do CAS (o botão "Entrar com Certificado Digital" leva aqui)
AUTHORIZE_PATH = "/cas/oauth2.0/authorize"
SAG_CLIENT_ID = "SAG"  # client OAuth do portal atendimento.inss.gov.br (tirado do JS do site)
SAG_REDIRECT = "https://atendimento.inss.gov.br"
LOGOUT_PATH = "/cas/logout"  # o mesmo que o botão "Sair" do portal abre (tirado do JS do site)
SESSION_FILES = ("cookies.json", "oauth-fragment.txt", "ifs_auth.jwt", "gerid_token.jwt", "portal-session.json")
FRAGMENT_TTL = 600  # segundos em que o access_token do fragmento ainda vale para a troca
REUSE_MARGIN = 120  # abaixo disso o ifs_auth é renovado mesmo ainda válido
MAX_HOPS = 10
DEBUG_PAGES_ENV = "GERID_DEBUG_PAGES"


# --- tipos ------------------------------------------------------------------------


class Motivo(StrEnum):
    """Causa estruturada de uma falha da sessão."""

    SEM_TOKEN = "sem_token"  # A3 não detectado (biblioteca PKCS#11, token desplugado)
    TOKEN_A3 = "token_a3"  # token presente, mas recusou a operação ou o certificado
    PIN_AUSENTE = "pin_ausente"
    PIN_INSEGURO = "pin_inseguro"  # tentativa errada anterior, última tentativa, bloqueado...
    PIN_RECUSADO = "pin_recusado"  # o token recusou o PIN: nunca repetido
    COFRE_INACESSIVEL = "cofre_inacessivel"
    TOTP_AUSENTE = "totp_ausente"
    TOTP_RECUSADO = "totp_recusado"  # o CAS não aceitou o código: nunca reenviado
    REDE_8443 = "rede_8443"  # sem rota TCP para a 8443 (o token nem foi tocado)
    MTLS = "mtls"  # handshake mTLS ou GET na 8443 falhou
    REDE = "rede"  # falha de rede no CAS (443)
    SEM_TGC = "sem_tgc"
    CAS_RECUSOU = "cas_recusou"  # o CAS parou o fluxo sem TGC/access_token
    SEM_ACCESS_TOKEN = "sem_access_token"
    TROCA_FALHOU = "troca_falhou"  # troca do access_token ou seleção do papel


PIN_MOTIVOS = {Motivo.PIN_AUSENTE, Motivo.PIN_INSEGURO, Motivo.PIN_RECUSADO}


class FalhaSessao(RuntimeError):
    """Falha de um passo da sessão. A mensagem é em português e nunca traz segredos.

    `detalhes`: linhas extras (ex.: os itens da pré-verificação). `totp_enviado`:
    o passo chegou a enviar um TOTP (a cascata então não tenta outro).
    """

    def __init__(self, motivo, mensagem, detalhes=(), totp_enviado=False):
        super().__init__(mensagem)
        self.motivo = Motivo(motivo)
        self.mensagem = mensagem
        self.detalhes = tuple(detalhes)
        self.totp_enviado = totp_enviado


class Acao(StrEnum):
    """O que `ensure` precisou fazer."""

    REUSADA = "reusada"
    TROCA = "troca"  # access_token fresco: só troca + papel
    AUTHORIZE = "authorize"  # TGC válido: OAuth + TOTP + troca
    LOGIN_COMPLETO = "login_completo"  # login no A3 + authorize + troca


@dataclass(frozen=True)
class Resultado:
    acao: Acao
    segundos: int  # validade restante do ifs_auth

    @property
    def minutos(self):
        return self.segundos // 60

    @property
    def renovada(self):
        return self.acao is not Acao.REUSADA


@dataclass(frozen=True)
class Evento:
    """Progresso para quem quiser mostrar. `tipo`:

    - ``aviso``: linha de nível de topo; ``detalhe``: linha subordinada ao passo;
    - ``token``: dados do token (``rotulo``, ``titular``);
    - ``handshake``: ``handshake`` (http.Handshake) e ``assinaturas`` feitas pelo token;
    - ``resposta``: ``resposta`` (`RespostaCas`, já sem valores de cookies nem parâmetros);
    - ``sessao``: ``papel``, ``nome_papel``, ``nome``, ``cpf``, ``segundos``, ``pasta``.
    """

    tipo: str
    mensagem: str = ""
    dados: dict = field(default_factory=dict)


def _emit(on_event, tipo, mensagem="", **dados):
    if on_event is not None:
        on_event(Evento(tipo, mensagem, dados))


# --- páginas e respostas do CAS (sem valores) -------------------------------------


KEYWORDS = re.compile(r"(c[óo]digo|autenticador|totp|2fa|dois fatores|verifica[çc][ãa]o|segundo fator|token|otp)", re.I)


class PageSummary(HTMLParser):
    """Estrutura da página: título, cabeçalhos, formulários, campos e textos-chave.

    Os valores dos campos ficam em ``forms[i]["values"]`` só para o authorize montar
    o POST do TOTP; `page_view` devolve a página sem eles.
    """

    def __init__(self):
        super().__init__()
        self.title, self.headings, self.forms, self.texts = "", [], [], []
        self._tag = None
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style"):
            self._skip += 1
        self._tag = tag
        if tag == "form":
            self.forms.append({"id": a.get("id"), "action": a.get("action"), "method": a.get("method"), "fields": []})
        elif tag in ("input", "select", "textarea", "button") and self.forms:
            self.forms[-1]["fields"].append(
                {k: a.get(k) for k in ("type", "name", "id", "autocomplete", "maxlength", "inputmode") if a.get(k)}
            )
            if a.get("name"):
                self.forms[-1].setdefault("values", {})[a["name"]] = a.get("value") or ""

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        self._tag = None

    def handle_data(self, data):
        text = " ".join(data.split())
        if not text or self._skip:
            return
        if self._tag == "title":
            self.title += text
        elif self._tag in ("h1", "h2", "h3", "h4", "label", "legend"):
            self.headings.append(text)
        elif KEYWORDS.search(text) and len(text) < 200:
            self.texts.append(text)


def parse_page(body):
    page = PageSummary()
    page.feed(body.decode("utf-8", "replace"))
    return page


@dataclass(frozen=True)
class PageView:
    """Página para exibição: nenhum valor de campo."""

    title: str
    headings: tuple
    texts: tuple
    forms: tuple  # ({"id", "action", "method", "fields": [...]},)


def page_view(body):
    page = parse_page(body)
    forms = tuple(
        {k: (hide_query(v) if k == "action" and v else v) for k, v in form.items() if k != "values"}
        for form in page.forms
    )
    return PageView(page.title, tuple(page.headings), tuple(page.texts), forms)


def hide_query(url):
    """Mostra a URL com os nomes dos parâmetros (query e fragmento) e os valores ocultos."""
    parts = urlsplit(url)
    public = {"service", "client_id", "redirect_uri", "response_type", "token_type", "expires_in", "scope"}

    def keys(text):
        return "&".join(
            f"{k}={hide_query(v) if k in ('service', 'redirect_uri') and '://' in v else v}" if k in public else f"{k}=<oculto>"
            for k, v in parse_qsl(text, keep_blank_values=True)
        )
    shown = f"{parts.scheme}://{parts.netloc}{parts.path}" if parts.scheme else parts.path
    if parts.query:
        shown += "?" + keys(parts.query)
    if parts.fragment:
        shown += "#" + keys(parts.fragment)
    return shown


@dataclass(frozen=True)
class RespostaCas:
    """Resumo exibível de uma resposta do CAS: sem valores de cookies nem de parâmetros."""

    passo: str  # "pos-login", "authorize-1", "authorize-1b"...
    metodo: str
    url: str  # parâmetros ocultos
    status: int
    linha_status: str
    bytes_corpo: int
    location: str | None  # parâmetros ocultos
    cookies: tuple  # só os nomes
    content_type: str | None
    server: str | None
    pagina: PageView | None  # quando o corpo é HTML


def summarize(passo, metodo, url, response, location=None):
    html = bool(response.body) and b"<html" in response.body[:2000].lower()
    return RespostaCas(
        passo, metodo, hide_query(url), response.status, response.status_line, len(response.body),
        hide_query(location) if location else None, tuple(response.cookies()),
        response.header("Content-Type"), response.header("Server"), page_view(response.body) if html else None,
    )


# --- arquivos da pasta de estado --------------------------------------------------


def debug_pages():
    """GERID_DEBUG_PAGES=1 grava as páginas e cabeçalhos de cada salto do CAS."""
    return os.environ.get(DEBUG_PAGES_ENV, "").strip().lower() in ("1", "true", "sim", "yes")


def _folder(state_dir):
    folder = paths.state_dir(state_dir)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(folder, 0o700)
    return folder


def load_cookies(folder):
    try:
        return json.loads((Path(folder) / "cookies.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_cookies(folder, cookies):
    target = Path(folder) / "cookies.json"
    target.write_text(json.dumps(cookies), encoding="utf-8")
    os.chmod(target, 0o600)


def save_page(folder, name, response):
    """Página e cabeçalhos (Set-Cookie sem valor) de um salto, só com GERID_DEBUG_PAGES=1."""
    if not debug_pages():
        return False
    folder = Path(folder)
    (folder / f"{name}.html").write_bytes(response.body)
    lines = [
        f"{k}: {v}" if k.lower() != "set-cookie" else f"{k}: {v}".split("=", 1)[0] + "=<oculto>"
        for k, v in response.headers
    ]
    (folder / f"{name}.headers.txt").write_text(response.status_line + "\n" + "\n".join(lines), encoding="utf-8")
    return True


def artifact_fresh(path, ttl_seconds):
    """Arquivo existe e foi escrito há menos de `ttl_seconds`?"""
    if ttl_seconds <= 0:
        return False
    try:
        return time.time() - Path(path).stat().st_mtime < ttl_seconds
    except OSError:
        return False


# --- passos -----------------------------------------------------------------------


@dataclass(frozen=True)
class Login:
    rotulo: str
    titular: str
    tgc: bool  # o CAS devolveu o TGC
    resposta: RespostaCas
    handshake: object
    assinaturas: int
    pagina_salva: bool
    assinador: str = "pkcs11"  # "pkcs11", "windows" ou "pfx": de onde veio a chave


def _vault_reason(error, missing):
    return Motivo.COFRE_INACESSIVEL if "inacessível" in str(error) else missing


def _requested_signer():
    """O GERID_SIGNER pedido, como escrito (para mensagens); o padrão é o token PKCS#11 de sempre."""
    return os.environ.get(signer_select.SIGNER_ENV, "").strip().lower() or "pkcs11"


def _open_signer(module, interactive=False):
    """Abre o assinador de GERID_SIGNER. Não lê segredo nenhum: a senha do A1 vem do cofre depois."""
    return signer_select.open_signer(module=module, interactive=interactive)


def _signer_kind(signer, requested):
    kind = getattr(signer, "kind", requested)
    return kind if kind in signer_select.KINDS else requested


def _unavailable(requested, error):
    if requested == "pkcs11":
        return f"Token A3 indisponível: {error}"
    return f"Assinador {requested} (GERID_SIGNER) indisponível: {error}"


def _holder_name(cert):
    return cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value


def _unlock_from_vault(signer, leaf=None):
    """Lê o PIN/senha do cofre e faz UMA tentativa no assinador. PinError nunca é repetido nem
    seguido de outro assinador: vira FalhaSessao e o login para aqui."""
    unsafe = signer.unsafe_pin_state()
    if unsafe:
        raise FalhaSessao(Motivo.PIN_INSEGURO, "Login automático cancelado: " + "; ".join(unsafe) + ".")
    try:
        pin = pin_store.get_pin(signer.pin_id(leaf))
    except LookupError as error:
        raise FalhaSessao(_vault_reason(error, Motivo.PIN_AUSENTE), str(error)) from None
    try:
        signer.unlock(pin)  # pkcs11: um único C_Login; pfx: abre o arquivo uma vez
    except token_mod.PinError as error:
        reason = Motivo.PIN_INSEGURO if str(error).startswith("Login automático cancelado") else Motivo.PIN_RECUSADO
        raise FalhaSessao(reason, str(error)) from None
    except Exception as error:
        raise FalhaSessao(Motivo.TOKEN_A3, str(error)) from None
    finally:
        pin = None


def login(state_dir=None, module=None, path=CAS_PATH, on_event=None):
    """Um C_Login no token + handshake mTLS + GET no CAS; grava os cookies (TGC).

    O assinador vem de GERID_SIGNER (padrão: token A3 por PKCS#11, como sempre). Sonda a 8443 antes
    de tocar no assinador. PIN recusado nunca é repetido nem tentado em outro assinador.
    """
    folder = paths.state_dir(state_dir)
    target_host, target_port = tcp_target(HOST, PORT)
    via_tunnel = (target_host, target_port) != (HOST, PORT)
    check_host = target_host if via_tunnel else netprobe.HOST
    ok, detail = netprobe.tcp_probe(check_host, target_port)
    if not ok:
        where = f"{check_host}:{target_port}" + (" (túnel SSH)" if via_tunnel else "")
        hint = ("Confira o túnel: ssh -N -L <porta>:geridinss.dataprev.gov.br:8443 usuario@servidor" if via_tunnel
                else "Não toquei no token: troque de rede (ex.: hotspot do celular), "
                     "ou aguarde e rode: uv run gerid-poc watch")
        raise FalhaSessao(Motivo.REDE_8443, f"Sem rota TCP para {where} ({detail}).", (hint,))
    if via_tunnel:
        _emit(on_event, "aviso", f"Túnel ok ({check_host}:{target_port}); mTLS termina na Dataprev.")
    requested = _requested_signer()
    try:
        token = _open_signer(module, interactive=True)
    except Exception as error:
        raise FalhaSessao(Motivo.SEM_TOKEN, _unavailable(requested, error)) from error
    kind = _signer_kind(token, requested)
    try:
        if kind != "pkcs11":
            _emit(on_event, "detalhe", f"assinador: {kind} (GERID_SIGNER)")
        if kind == "pfx":  # o A1 só mostra os certificados depois de aberto com a senha
            _unlock_from_vault(token)
        try:
            ident, chain = token.end_entity()
        except Exception as error:
            raise FalhaSessao(Motivo.TOKEN_A3, f"Certificado do titular: {error}") from error
        holder = _holder_name(chain[0])
        _emit(on_event, "token", rotulo=token.label, titular=holder)
        if kind == "pkcs11":
            _unlock_from_vault(token, chain[0])
            _emit(on_event, "detalhe", "login no token: OK (PIN lido do cofre)")
        elif kind == "pfx":
            _emit(on_event, "detalhe", "arquivo A1 aberto (senha lida do cofre)")
        else:  # windows: sem PIN no cofre; se a chave pedir, a janela é do próprio driver
            _emit(on_event, "detalhe", "repositório do Windows: sem PIN do cofre (o driver pede, se precisar)")
        try:
            handle = token.private_key(ident)
        except token_mod.PinError as error:
            raise FalhaSessao(Motivo.PIN_RECUSADO, str(error)) from None
        except Exception as error:
            raise FalhaSessao(Motivo.TOKEN_A3, str(error)) from None
        key = Pkcs11RSAKey(token, handle, chain[0].public_key().public_numbers())
        _emit(on_event, "aviso", f"\nHandshake COM certificado de cliente com {HOST}:{PORT}")
        url = f"https://{HOST}:{PORT}{path}"
        try:
            response = CasHttp(client_chain=to_tlslite_chain(chain), client_key=key).get(url)
        except token_mod.PinError as error:  # PIN recusado na assinatura (janela do driver): não repete
            raise FalhaSessao(Motivo.PIN_RECUSADO, str(error)) from None
        except Exception as error:
            if isinstance(error.__cause__ or error.__context__, token_mod.PinError):
                raise FalhaSessao(Motivo.PIN_RECUSADO, str(error.__cause__ or error.__context__)) from None
            raise FalhaSessao(Motivo.MTLS, f"Handshake mTLS/GET na 8443 falhou ({type(error).__name__}): {error}") from error
        _emit(on_event, "handshake", handshake=response.handshake, assinaturas=key.signatures)
        summary = summarize("pos-login", "GET", url, response, response.location)
        _emit(on_event, "resposta", resposta=summary)
        folder = _folder(folder)
        cookies = load_cookies(folder)
        cookies.update(response.cookies())
        save_cookies(folder, cookies)
        saved = save_page(folder, "pos-login", response)
        _emit(on_event, "detalhe",
              f"{'página e cookies salvos' if saved else 'cookies salvos'} em {folder} (fora do git)")
        return Login(token.label, holder, "TGC" in response.cookies(), summary, response.handshake,
                     key.signatures, saved, kind)
    finally:
        token.close()


@dataclass(frozen=True)
class Autorizacao:
    fragmento: dict  # access_token, expires_in... (nunca exibir)
    totp_enviado: bool


def _cas(call, url, totp_sent, **kwargs):
    try:
        return call(url, **kwargs)
    except Exception as error:
        raise FalhaSessao(Motivo.REDE, f"Falha de rede no CAS ({type(error).__name__}): {error}",
                          totp_enviado=totp_sent) from error


def authorize(state_dir=None, on_event=None):
    """OAuth implícito do portal com o TGC salvo; devolve o fragmento com o access_token.

    Envia o TOTP no máximo uma vez e nunca o `_eventId_requestDeviceReset` (que pede o
    reset do autenticador). Grava cookies.json e oauth-fragment.txt (0600).
    """
    folder = paths.state_dir(state_dir)
    cookies = load_cookies(folder)
    if "TGC" not in cookies:
        raise FalhaSessao(Motivo.SEM_TGC, "Sem TGC salvo; rode antes: uv run gerid-poc login")
    folder = _folder(folder)
    transport = CasHttp()
    url = f"https://{HOST}{AUTHORIZE_PATH}?" + urlencode(
        {"client_id": SAG_CLIENT_ID, "response_type": "token", "redirect_uri": SAG_REDIRECT}
    )
    totp_sent = False
    for hop in range(1, MAX_HOPS + 1):
        parts = urlsplit(url)
        if parts.hostname != HOST:
            _emit(on_event, "aviso", f"\n[{hop}] saiu do GERID para {parts.hostname}: fim do fluxo no CAS")
            raise FalhaSessao(Motivo.CAS_RECUSOU, f"O CAS mandou para {parts.hostname} sem entregar o access_token.",
                              totp_enviado=totp_sent)
        response = _cas(transport.get, url, totp_sent, cookies=cookies)
        cookies.update(response.cookies())
        save_cookies(folder, cookies)
        location = urljoin(url, response.header("Location").strip()) if response.header("Location") else ""
        _emit(on_event, "resposta", resposta=summarize(f"authorize-{hop}", "GET", url, response, location))
        save_page(folder, f"authorize-{hop}", response)
        if not location:
            page = parse_page(response.body)
            totp_form = next((f for f in page.forms if "token" in f.get("values", {})), None)
            if totp_form is None or totp_sent:
                _emit(on_event, "detalhe", "(sem redirecionamento: o fluxo parou nesta página)")
                if totp_sent:
                    raise FalhaSessao(Motivo.TOTP_RECUSADO,
                                      "O código TOTP não foi aceito. Não vou tentar de novo: "
                                      "confira o segredo e o relógio do computador.", totp_enviado=True)
                raise FalhaSessao(Motivo.CAS_RECUSOU, "O CAS parou o fluxo sem redirecionar (TGC vencido ou recusado).")
            try:
                secret = pin_store.get_totp_secret()
            except LookupError as error:
                raise FalhaSessao(_vault_reason(error, Motivo.TOTP_AUSENTE), f"O CAS pede o código TOTP. {error}") from None
            form = {k: v for k, v in totp_form["values"].items() if not k.startswith("_eventId")}
            form["token"] = totp.fresh_code(secret)
            form["_eventId_submit"] = totp_form["values"].get("_eventId_submit", "")
            # _eventId_requestDeviceReset NUNCA é enviado: ele pede o reset do autenticador.
            secret = None
            totp_sent = True  # antes do envio: mesmo se a rede cair depois, não há segundo código
            action = urljoin(url, totp_form.get("action") or parts.path)
            port = parts.port or 443
            post_url = f"https://{HOST}{'' if port == 443 else f':{port}'}{urlsplit(action).path}"
            response = _cas(transport.post, post_url, totp_sent, form=form, cookies=cookies, referer=url)
            form = None
            cookies.update(response.cookies())
            save_cookies(folder, cookies)
            location = urljoin(url, response.header("Location").strip()) if response.header("Location") else ""
            _emit(on_event, "resposta", resposta=summarize(f"authorize-{hop}b", "POST", action, response, location))
            save_page(folder, f"authorize-{hop}b", response)
            if not location:
                _emit(on_event, "detalhe", "(sem redirecionamento após o código: provavelmente recusado; não vou repetir)")
                raise FalhaSessao(Motivo.TOTP_RECUSADO, "O CAS não redirecionou após o código TOTP (recusado); "
                                  "não vou repetir.", totp_enviado=True)
        if "#" in location and "access_token" in location.split("#", 1)[1]:
            raw = location.split("#", 1)[1]
            fragment_file = folder / "oauth-fragment.txt"
            fragment_file.write_text(raw, encoding="utf-8")
            os.chmod(fragment_file, 0o600)
            _emit(on_event, "detalhe", "access_token recebido e salvo em oauth-fragment.txt na pasta de estado (não exibido)")
            fragment = dict(item.split("=", 1) for item in raw.split("&") if "=" in item)
            return Autorizacao(fragment, totp_sent)
        url = location
    raise FalhaSessao(Motivo.CAS_RECUSOU, f"{MAX_HOPS} redirecionamentos sem access_token.", totp_enviado=totp_sent)


@dataclass(frozen=True)
class Sessao:
    papel: str
    nome_papel: str
    nome: str
    cpf: str
    segundos: int
    pasta: Path


def complete_session(state_dir=None, fragment=None, fragment_file=None, on_event=None):
    """Troca do access_token + papel; grava gerid_token.jwt, ifs_auth.jwt e portal-session.json."""
    folder = paths.state_dir(state_dir)
    source = Path(fragment_file) if fragment_file else folder / "oauth-fragment.txt"
    if fragment is None:
        try:
            fragment = session_mod.read_fragment(source)
        except OSError:
            fragment = {}
    access_token = fragment.get("access_token", "")
    if not access_token.startswith("AT-"):
        raise FalhaSessao(Motivo.SEM_ACCESS_TOKEN,
                          f"Sem access_token válido em {source}; rode antes: uv run gerid-poc authorize")
    transport = session_mod.make_transport()
    try:
        gerid_token = session_mod.exchange(transport, access_token)
        role, ifs_auth = session_mod.select_role(transport, access_token, gerid_token)
    except Exception as error:
        raise FalhaSessao(Motivo.TROCA_FALHOU, f"Falhou: {error}") from None
    session_mod.save_session(folder, access_token, fragment.get("expires_in", "600"), gerid_token, ifs_auth)
    claims = api_mod.jwt_claims(ifs_auth)
    left = session_mod.seconds_left(ifs_auth)
    result = Sessao(str(role.get("name")), str(role.get("fullName")), str(claims.get("nome")),
                    str(claims.get("cpf")), left, folder)
    _emit(on_event, "sessao", papel=result.papel, nome_papel=result.nome_papel, nome=result.nome,
          cpf=result.cpf, segundos=left, pasta=folder)
    if left <= 0:
        raise FalhaSessao(Motivo.TROCA_FALHOU, "O portal emitiu um token já vencido.")
    return result


def logout(cookies):
    """GET /cas/logout com o TGC na 8443 (como o botão "Sair"): encerra o SSO. Devolve (ok, detalhe).

    Não revoga o `ifs_auth` já emitido: é um JWT sem estado e segue valendo na API até o `exp`.
    """
    try:
        response = CasHttp().get(f"https://{HOST}:{PORT}{LOGOUT_PATH}", cookies=cookies)
    except OSError as error:
        return False, f"sem conexão com o GERID ({type(error).__name__}): {error}"
    except Exception as error:
        return False, f"falha na chamada ({type(error).__name__}): {error}"
    done = str(response.status).startswith("30") or (response.status == 200 and b"deslog" in response.body.lower())
    return done, response.status_line


# --- diagnóstico ------------------------------------------------------------------


class Estado(StrEnum):
    OK = "ok"
    AUSENTE = "ausente"
    INSEGURO = "inseguro"
    COFRE = "cofre"  # cofre do sistema inacessível
    DESCONHECIDO = "desconhecido"


BLOQUEIOS = {Estado.AUSENTE, Estado.INSEGURO, Estado.COFRE}


@dataclass(frozen=True)
class Verificacao:
    estado: Estado
    detalhe: str  # o texto de sempre (ex.: "ok (no cofre)", "inseguro: PIN bloqueado")

    @property
    def bloqueia(self):
        return self.estado in BLOQUEIOS

    @classmethod
    def de_texto(cls, text):
        """Classifica um texto no formato antigo pelo prefixo."""
        for estado in (Estado.AUSENTE, Estado.INSEGURO, Estado.COFRE, Estado.DESCONHECIDO):
            if text.startswith(estado.value):
                return cls(estado, text)
        return cls(Estado.OK, text)


@dataclass(frozen=True)
class Diagnostico:
    token: Verificacao
    pin: Verificacao
    totp: Verificacao
    navegador: Verificacao | None = None
    assinador: str | None = None  # "pkcs11", "windows", "pfx" ou "auto: <tipo>" (GERID_SIGNER)

    def como_dict(self):
        """O dicionário de strings de sempre (compatibilidade: prefixos "ausente", "ok"...), mais
        "assinador" quando conhecido (chave acrescentada; as antigas não mudam)."""
        result = {"token": self.token.detalhe, "pin": self.pin.detalhe, "totp": self.totp.detalhe}
        if self.navegador is not None:
            result["navegador"] = self.navegador.detalhe
        if self.assinador is not None:
            result["assinador"] = self.assinador
        return result

    @classmethod
    def de_dict(cls, values):
        navegador = values.get("navegador")
        return cls(*(Verificacao.de_texto(values[k]) for k in ("token", "pin", "totp")),
                   Verificacao.de_texto(navegador) if navegador else None, values.get("assinador"))  # pyright: ignore[reportCallIssue] (o gerador rende 3 itens)


def _browser_state():
    """Chrome do captcha (cdp-headed, padrão do MCP): só olha o disco, não abre nada."""
    from gerid_adapter import recaptcha

    try:
        return Verificacao.de_texto(recaptcha.chrome_state())
    except Exception as error:  # diagnóstico nunca derruba: reporta e segue
        return Verificacao(Estado.DESCONHECIDO, f"desconhecido ({type(error).__name__})")


def _totp_state():
    try:
        pin_store.get_totp_secret()
        return Verificacao(Estado.OK, "ok (no cofre)")
    except LookupError:
        return Verificacao(Estado.AUSENTE, "ausente no cofre (grave com: uv run gerid-poc totp-set)")
    except Exception as error:
        return Verificacao(Estado.COFRE, f"cofre inacessível ({error})")


def _vault_check(pin_id, ok_text="ok (no cofre)"):
    try:
        pin_store.get_pin(pin_id)
        return Verificacao(Estado.OK, ok_text)
    except LookupError:
        return Verificacao(Estado.AUSENTE, "ausente no cofre (grave com: uv run gerid-poc pin-set)")
    except Exception as error:
        return Verificacao(Estado.COFRE, f"cofre inacessível ({error})")


def _signer_checks(signer, kind):
    """(token, pin) do assinador aberto, sem PIN e sem assinar nada."""
    if kind == "pfx":  # não abre o arquivo: só confere que existe e que a senha está no cofre
        return (Verificacao(Estado.OK, f"{signer.label} ({signer.path})"),
                _vault_check(signer.pin_id(), "ok (senha do A1 no cofre)"))
    if kind == "windows":  # lista o repositório e escolhe o certificado: nada de chave nem janela
        try:
            ident, chain = signer.end_entity()
        except Exception as error:
            return (Verificacao(Estado.AUSENTE, f"ausente ({error})"), Verificacao(Estado.DESCONHECIDO, "desconhecido"))
        provider = signer.provider(ident) if hasattr(signer, "provider") else None
        token_check = Verificacao(Estado.OK, f"{signer.label}: {_holder_name(chain[0])}"
                                  + (f"; provedor {provider}" if provider else ""))
        return token_check, Verificacao(Estado.OK, "ok (sem PIN no cofre: o driver do Windows pede o PIN na janela dele, se precisar)")
    lib = getattr(signer, "module", None)
    token_check = Verificacao(
        Estado.OK, f"{signer.label} (série {signer.serial})" + (f"; biblioteca {os.path.basename(lib)}" if lib else "")
    )
    unsafe = signer.unsafe_pin_state()
    if unsafe:
        return token_check, Verificacao(Estado.INSEGURO, "inseguro: " + "; ".join(unsafe))
    return token_check, _vault_check(signer.pin_id())


def diagnose(module=None):
    """Pré-verificação local (sem rede, sem login): assinador (A3 plugado?), PIN/TOTP no cofre?
    Chrome do captcha? O assinador vem de GERID_SIGNER (padrão: token PKCS#11).

    Só estados, nunca segredos.
    """
    browser = _browser_state()
    requested = _requested_signer()
    try:
        signer = _open_signer(module)
    except Exception as error:
        return Diagnostico(Verificacao(Estado.AUSENTE, f"ausente ({error})"),
                           Verificacao(Estado.DESCONHECIDO, "desconhecido"), _totp_state(), browser, requested)
    kind = _signer_kind(signer, requested)
    try:
        token_check, pin_check = _signer_checks(signer, kind)
    finally:
        try:
            signer.close()
        except Exception:
            pass
    return Diagnostico(token_check, pin_check, _totp_state(), browser,
                       f"auto: {kind}" if requested == "auto" else kind)


# --- trava ------------------------------------------------------------------------


_SESSION_THREAD_LOCK = threading.Lock()


@contextmanager
def session_lock(state_dir):
    """Uma renovação por vez: entre threads do MCP e entre processos (MCP x CLI).

    Duas cascatas simultâneas disputam o token A3 (CKR_USER_NOT_LOGGED_IN) e
    gravam ifs_auth/portal-session pela metade; quem chega depois espera e,
    ao entrar, reavalia a sessão que o primeiro acabou de renovar.
    """
    folder = Path(state_dir)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    with _SESSION_THREAD_LOCK, open(folder / "session.lock", "a+b") as handle:
        _lock_file(handle)
        try:
            yield
        finally:
            _unlock_file(handle)


def _lock_file(handle):
    """Trava exclusiva do arquivo inteiro, esperando quem tem. POSIX: flock; Windows: msvcrt."""
    try:
        import fcntl
    except ImportError:
        import msvcrt

        # O Windows trava um intervalo de bytes e desiste após ~10 s; repete até conseguir.
        handle.seek(0)
        while True:
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
                return
            except OSError:
                continue
    fcntl.flock(handle, fcntl.LOCK_EX)


def _unlock_file(handle):
    try:
        import fcntl
    except ImportError:
        import msvcrt

        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        return
    fcntl.flock(handle, fcntl.LOCK_UN)


# --- cascata ----------------------------------------------------------------------


def _ifs_seconds_left(folder):
    try:
        return api_mod.seconds_left((folder / "ifs_auth.jwt").read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return -1


def _require_totp():
    try:
        pin_store.get_totp_secret()
    except Exception as error:
        raise FalhaSessao(
            _vault_reason(error, Motivo.TOTP_AUSENTE), f"Pré-verificação: TOTP: {error}",
            (f"TOTP: {error}", "Sem o segredo do autenticador, nem authorize nem login avançam."),
        ) from None


def _require_login_ready(module):
    """Não toca no token se ele falta ou se o PIN falta/está inseguro/cofre quebrado."""
    state = diagnose(module)
    blockers = [(name, check) for name, check in (("token", state.token), ("pin", state.pin)) if check.bloqueia]
    if not blockers:
        return
    name, check = blockers[0]
    if name == "token":
        reason = Motivo.SEM_TOKEN
    else:
        reason = {Estado.INSEGURO: Motivo.PIN_INSEGURO, Estado.COFRE: Motivo.COFRE_INACESSIVEL}.get(
            check.estado, Motivo.PIN_AUSENTE)
    lines = tuple(f"{n}: {c.detalhe}" for n, c in blockers)
    raise FalhaSessao(reason, "Pré-verificação: " + "; ".join(lines), lines)


def _login_chain(folder, module, on_event):
    """Login no A3 → authorize → troca (sem trava: quem chama segura)."""
    result = login(folder, module, on_event=on_event)
    if not result.tgc:
        raise FalhaSessao(Motivo.CAS_RECUSOU, "O login no CAS não devolveu o TGC.")
    authorized = authorize(folder, on_event=on_event)
    return complete_session(folder, authorized.fragmento, on_event=on_event)


def full_login(state_dir=None, module=None, on_event=None):
    """Login completo sob a trava (o `watch` usa quando a 8443 volta)."""
    folder = paths.state_dir(state_dir)
    with session_lock(folder):
        session = _login_chain(folder, module, on_event)
    return Resultado(Acao.LOGIN_COMPLETO, session.segundos)


def ensure(state_dir=None, module=None, on_event=None, *, verificar=False, forcar=False, recusado=None):
    """Garante sessão válida, renovando sozinho só o que expirou (sem digitar nada).

    Cascata: ifs_auth no prazo → reusar; access_token fresco → só troca+papel;
    TGC válido → authorize; senão login completo. Precisa do token A3 plugado e
    dos segredos no cofre só nos níveis que chegarem até eles. Um TOTP por chamada,
    no máximo: depois que o authorize enviou um código, a cascata não tenta outro.

    - Padrão: ifs_auth dentro do prazo (margem `REUSE_MARGIN`) é reusado sem rede.
      Se o servidor o tiver derrubado, a chamada real à API recebe 401 e quem chama
      renova com ``forcar`` (ver `repetir_apos_401`).
    - ``verificar=True``: prova de vida no servidor mesmo dentro do prazo (o usuário
      pediu a verificação: `gerid-poc ensure`, `gerid_ensure_session`).
    - ``forcar=True``: a API acabou de recusar o token (401): pula o degrau "reusar".
      Com ``recusado`` (o ifs_auth recusado), se outra thread/processo já gravou um
      token diferente enquanto esta esperava a trava, ele é reusado em vez de renovar
      de novo.
    """
    folder = paths.state_dir(state_dir)
    with session_lock(folder):
        return _ensure_locked(folder, module, on_event, verificar=verificar, forcar=forcar, recusado=recusado)


def _ensure_locked(folder, module, on_event, verificar=False, forcar=False, recusado=None):
    left = _ifs_seconds_left(folder)
    if left > REUSE_MARGIN:
        token_text = (folder / "ifs_auth.jwt").read_text(encoding="utf-8").strip()
        if forcar and (recusado is None or token_text == recusado):
            _emit(on_event, "aviso", "Token recusado pelo servidor (401) apesar do prazo; renovando...")
        elif forcar or not verificar:
            # Sem verificação: confia no prazo. Forçado com token já trocado: outra thread renovou.
            return Resultado(Acao.REUSADA, left)
        else:
            try:
                live = api_mod.PortalApi(token_text).alive()
            except Exception:
                live = False
            if live:
                return Resultado(Acao.REUSADA, left)
            _emit(on_event, "aviso", "Token vencido no servidor apesar do prazo; renovando...")
    if artifact_fresh(folder / "oauth-fragment.txt", FRAGMENT_TTL):
        try:
            return Resultado(Acao.TROCA, complete_session(folder, on_event=on_event).segundos)
        except FalhaSessao as error:
            _emit(on_event, "aviso", str(error))
    _require_totp()
    _emit(on_event, "aviso", "Renovando a sessão automaticamente...")
    try:
        authorized = authorize(folder, on_event=on_event)
    except FalhaSessao as error:
        if error.motivo not in (Motivo.SEM_TGC, Motivo.CAS_RECUSOU) or error.totp_enviado:
            raise
        _emit(on_event, "aviso", str(error))
    else:
        return Resultado(Acao.AUTHORIZE, complete_session(folder, authorized.fragmento, on_event=on_event).segundos)
    _require_login_ready(module)
    return Resultado(Acao.LOGIN_COMPLETO, _login_chain(folder, module, on_event).segundos)


def repetir_apos_401(chamada, renovar):
    """Roda `chamada()`; se a API recusar o token (401), `renovar()` e repete UMA vez.

    É o ponto único da renovação no 401: o caminho normal confia no prazo do
    ifs_auth (sem prova de vida) e só renova quando a chamada real é recusada.
    Use SÓ com leituras/idempotentes: as rotas que criam protocolo ou incluem
    procurador (`requerimentos.motor`) nunca passam por aqui. Um segundo 401
    (e qualquer outro erro, inclusive o 406 de excesso de chamadas) sobe como está.
    """
    try:
        return chamada()
    except api_mod.ApiError as error:
        if getattr(error, "status", None) != 401:
            raise
    renovar()
    return chamada()


def end_session(state_dir=None):
    """Encerra a sessão: logout do CAS no servidor e apagão dos tokens/cookies locais.

    Antes de apagar, testa se o `ifs_auth` antigo ainda vale no servidor, para saber
    se o logout do CAS o derruba ou se ele segue valendo até o `exp`. Os downloads ficam.
    """
    folder = paths.state_dir(state_dir)
    with session_lock(folder):
        cookies = load_cookies(folder)
        try:
            old_token = (folder / "ifs_auth.jwt").read_text(encoding="utf-8").strip()
        except OSError:
            old_token = ""
        if cookies.get("TGC"):
            server_ok, detail = logout(cookies)
        else:
            server_ok, detail = None, "sem TGC salvo (nada a encerrar no servidor)"
        still_valid = None
        if old_token and api_mod.seconds_left(old_token) > 0 and server_ok is not None:
            try:
                still_valid = bool(api_mod.PortalApi(old_token).alive())
            except Exception:
                still_valid = None
        removed = []
        for name in SESSION_FILES:
            try:
                (folder / name).unlink()
                removed.append(name)
            except OSError:
                pass
        for pattern in ("*.html", "*.headers.txt"):
            for path in folder.glob(pattern):
                try:
                    path.unlink()
                    removed.append(path.name)
                except OSError:
                    pass
    return {"servidor": {"encerrada": server_ok, "detalhe": detail},
            "tokenAntigoAindaValidoNoServidor": still_valid, "arquivosApagados": sorted(removed)}
