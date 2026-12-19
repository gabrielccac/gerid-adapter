"""Backend experimental `http` do captcha: protocolo Enterprise offline, seleção e fila do MCP.

Nada aqui fala com o Google nem com o portal: o transporte é falso.
"""

import base64
import json
import urllib.parse

import pytest

from gerid_adapter import mcp_server as mcp
from gerid_adapter import recaptcha, recaptcha_http
from gerid_adapter.api import ApiError, CaptchaChallenge

KEY = recaptcha.SITE_KEY
ORIGIN = recaptcha.PORTAL
ANCHOR_SECRET = "ANCHOR-SECRET-0123456789"
FINAL_SECRET = "0cFINAL-SECRET-abcdefghij"
SCRIPT = (
    "(function(){w['__recaptcha_api']='https://www.google.com/recaptcha/enterprise/';"
    "po.src='https://www.gstatic.com/recaptcha/releases/VeRsIoN_123-x/recaptcha__en.js';})()"
)
ANCHOR_HTML = f'<html><input type="hidden" id="recaptcha-token" value="{ANCHOR_SECRET}"></html>'
CHROME_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36")


def _jwt(claims):
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJub25lIn0.{body}.c2ln"


class Resp:
    def __init__(self, status, text=""):
        self.status_code = status
        self.text = text


class FakeGoogle:
    def __init__(self, script=(200, SCRIPT), anchors=None, reloads=None):
        self.script = script
        self.anchors = list(anchors or [(200, ANCHOR_HTML)])
        self.reloads = list(reloads or [(200, ")]}'\n" + json.dumps(["rresp", FINAL_SECRET, None, 120]))])
        self.calls = []
        self.closed = False

    def get(self, url, **kwargs):
        self.calls.append(("GET", url, kwargs))
        if "enterprise.js" in url:
            return Resp(*self.script)
        return Resp(*self.anchors.pop(0))

    def post(self, url, **kwargs):
        self.calls.append(("POST", url, kwargs))
        return Resp(*self.reloads.pop(0))

    def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def _clean_version_cache():
    recaptcha_http.forget_version()
    yield
    recaptcha_http.forget_version()


def _read_fields(body):
    """Decodifica o protobuf (só campos length-delimited) para conferir o corpo."""
    fields, i = [], 0
    while i < len(body):
        tag, shift = 0, 0
        while True:
            byte = body[i]
            i += 1
            tag |= (byte & 0x7F) << shift
            shift += 7
            if byte < 0x80:
                break
        size, shift = 0, 0
        while True:
            byte = body[i]
            i += 1
            size |= (byte & 0x7F) << shift
            shift += 7
            if byte < 0x80:
                break
        assert tag & 7 == 2
        fields.append((tag >> 3, body[i:i + size].decode()))
        i += size
    return fields


def test_reload_body_carries_version_anchor_action_and_key_in_order():
    long_anchor = "A" * 1900  # tamanho real observado: precisa de varint de 2 bytes
    body = recaptcha_http.encode_reload_body(version="V1", anchor_token=long_anchor, key=KEY,
                                             action=recaptcha.PORTAL_ACTION)
    assert _read_fields(body) == [(1, "V1"), (2, long_anchor), (6, "q"), (8, "buscaRequerimentos"), (14, KEY)]


def test_reload_body_without_action_omits_field_8():
    body = recaptcha_http.encode_reload_body(version="V1", anchor_token="c", key=KEY, action=None)
    assert [number for number, _ in _read_fields(body)] == [1, 2, 6, 14]


def test_origin_is_base64_with_dot_padding_and_explicit_port():
    co = recaptcha_http.encode_origin(ORIGIN)
    assert "=" not in co and co.endswith(".")
    assert base64.b64decode(co.replace(".", "=")) == b"https://atendimento.inss.gov.br:443"


def test_anchor_url_uses_enterprise_path_and_invisible_params():
    url = recaptcha_http.anchor_url(KEY, ORIGIN, "VER", cb="abc")
    parts = urllib.parse.urlsplit(url)
    query = dict(urllib.parse.parse_qsl(parts.query))
    assert parts.netloc == "www.google.com" and parts.path == "/recaptcha/enterprise/anchor"
    assert query == {"ar": "1", "k": KEY, "co": recaptcha_http.encode_origin(ORIGIN), "hl": "pt-BR",
                     "v": "VER", "size": "invisible", "anchor-ms": "20000", "execute-ms": "30000", "cb": "abc"}


@pytest.mark.parametrize("text, expected", [
    (")]}'\n" + json.dumps(["rresp", "TOK", None, 120, None]), "TOK"),
    (json.dumps(["rresp", "TOK"]), "TOK"),
    (")]}'\n[\"rresp\",\"TOK\",null,120,broken", "TOK"),
    (")]}'\n" + json.dumps(["rresp", None, None, 120]), None),
    (")]}'\n" + json.dumps(["other", "x"]), None),
    ("", None),
])
def test_parse_reload_response(text, expected):
    assert recaptcha_http.parse_reload_response(text) == expected


def test_version_is_read_from_enterprise_script_and_cached():
    google = FakeGoogle()
    assert recaptcha_http.script_version(google, KEY, ORIGIN, now=1000.0) == "VeRsIoN_123-x"
    assert recaptcha_http.script_version(google, KEY, ORIGIN, now=1000.0 + 60) == "VeRsIoN_123-x"
    assert sum("enterprise.js" in call[1] for call in google.calls) == 1
    assert google.calls[0][1] == f"https://www.google.com/recaptcha/enterprise.js?render={KEY}"
    recaptcha_http.script_version(google, KEY, ORIGIN, now=1000.0 + recaptcha_http.VERSION_TTL + 1)
    assert sum("enterprise.js" in call[1] for call in google.calls) == 2


def test_script_without_version_is_a_clear_error():
    with pytest.raises(recaptcha_http.MintHttpError, match="versão"):
        recaptcha_http.script_version(FakeGoogle(script=(200, "nada")), KEY, ORIGIN)
    with pytest.raises(recaptcha_http.MintHttpError, match="HTTP 503"):
        recaptcha_http.script_version(FakeGoogle(script=(503, "")), KEY, ORIGIN)


def test_mint_token_does_anchor_then_reload_with_portal_action():
    google = FakeGoogle()
    token = recaptcha_http.mint_token(KEY, recaptcha.PORTAL_ACTION, ORIGIN, http=google, user_agent=CHROME_UA)
    assert token == FINAL_SECRET
    methods = [(method, urllib.parse.urlsplit(url).path) for method, url, _ in google.calls]
    assert methods == [("GET", "/recaptcha/enterprise.js"), ("GET", "/recaptcha/enterprise/anchor"),
                       ("POST", "/recaptcha/enterprise/reload")]
    post = google.calls[2]
    assert post[1] == f"https://www.google.com/recaptcha/enterprise/reload?k={KEY}"
    fields = dict(_read_fields(post[2]["content"]))
    assert fields == {1: "VeRsIoN_123-x", 2: ANCHOR_SECRET, 6: "q", 8: "buscaRequerimentos", 14: KEY}
    assert post[2]["headers"]["Content-Type"] == "application/x-protobuffer"
    assert all(call[2]["impersonate"] == "chrome" for call in google.calls)
    assert all(call[2]["headers"]["User-Agent"] == CHROME_UA for call in google.calls)
    assert not google.closed  # sessão do chamador: quem abriu fecha


def test_without_browser_ua_the_impersonate_profile_ua_is_kept():
    google = FakeGoogle()
    recaptcha_http.mint_token(KEY, "a", ORIGIN, http=google, user_agent=None)
    assert all("User-Agent" not in call[2]["headers"] for call in google.calls)


def test_browser_user_agent_only_from_a_chrome_ua_in_the_jwt():
    assert recaptcha_http.browser_user_agent(_jwt({"auth-user-agent": CHROME_UA})) == CHROME_UA
    assert recaptcha_http.browser_user_agent(_jwt({"auth-user-agent": "gerid-adapter-poc"})) is None
    assert recaptcha_http.browser_user_agent(_jwt({})) is None
    assert recaptcha_http.browser_user_agent("lixo") is None
    assert recaptcha_http.browser_user_agent(None) is None


def test_failure_never_carries_tokens_and_forgets_the_version():
    google = FakeGoogle(anchors=[(200, ANCHOR_HTML), (200, ANCHOR_HTML)],
                        reloads=[(200, ")]}'" + json.dumps(["rresp", None, ANCHOR_SECRET])), (403, ANCHOR_SECRET)])
    with pytest.raises(recaptcha_http.MintHttpError) as caught:
        recaptcha_http.mint_token(KEY, "a", ORIGIN, http=google, tries=2)
    text = str(caught.value)
    assert "reload sem token" in text and "reload HTTP 403" in text
    assert ANCHOR_SECRET not in text and FINAL_SECRET not in text and KEY not in text
    assert recaptcha_http._VERSION["value"] is None


def test_network_error_message_hides_the_url_with_the_anchor_token():
    class Broken(FakeGoogle):
        def post(self, url, **kwargs):
            raise OSError(f"conexão caiu em {url} body={kwargs['content']!r}")

    with pytest.raises(recaptcha_http.MintHttpError) as caught:
        recaptcha_http.mint_token(KEY, "a", ORIGIN, http=Broken())
    assert "OSError" in str(caught.value) and ANCHOR_SECRET not in str(caught.value)


def test_recaptcha_mint_dispatches_http_without_browser(monkeypatch):
    seen = {}

    def fake(state, action, timeout_ms):
        seen.update(state=state, action=action)
        return "RC-http"

    monkeypatch.setattr(recaptcha_http, "mint", fake)
    monkeypatch.setattr(recaptcha, "mint_cdp_persistent", lambda *a, **k: pytest.fail("não abre Chrome"))
    monkeypatch.setattr(recaptcha, "mint_cloak", lambda *a, **k: pytest.fail("não abre cloak"))
    assert recaptcha.mint({}, backend_name="http") == "RC-http"
    assert seen["action"] == recaptcha.PORTAL_ACTION
    monkeypatch.setenv("INSS_BROWSER", "http")
    assert recaptcha.mint({}) == "RC-http"


def test_recaptcha_mint_http_failure_is_runtime_error_without_secret(monkeypatch):
    def fake(state, action, timeout_ms):
        raise recaptcha_http.MintHttpError("o Google não entregou o token pelo caminho HTTP (reload HTTP 403)")

    monkeypatch.setattr(recaptcha_http, "mint", fake)
    with pytest.raises(RuntimeError, match="MintHttpError"):
        recaptcha.mint({"ifs_auth": "eyJsecret"}, backend_name="http")


def test_http_mint_end_to_end_with_fake_session(monkeypatch, tmp_path):
    google = FakeGoogle()
    monkeypatch.setattr(recaptcha_http, "_session", lambda: google)
    token = recaptcha.mint({"ifs_auth": _jwt({"auth-user-agent": CHROME_UA})}, backend_name="http")
    assert token == FINAL_SECRET and google.closed
    assert google.calls[1][2]["headers"]["User-Agent"] == CHROME_UA


def test_default_is_unchanged(monkeypatch):
    monkeypatch.delenv("INSS_BROWSER", raising=False)
    assert recaptcha.backend() == "cloak"
    assert mcp._attempts() == ["cdp-headed", "cdp-headed", "cdp-headed", "cloak"]
    assert "http" not in mcp._attempts()


def test_env_puts_http_in_front_of_the_mcp_queue(monkeypatch):
    monkeypatch.setenv("INSS_BROWSER", "http")
    assert recaptcha.backend() == "http"
    assert mcp._attempts() == ["http", "cdp-headed", "cdp-headed", "cdp-headed"]


def test_mcp_mint_http_needs_no_portal_session(monkeypatch, tmp_path):
    (tmp_path / "ifs_auth.jwt").write_text("JWT-1")
    seen = {}
    monkeypatch.setattr(recaptcha, "mint", lambda state, backend_name=None, **k: seen.update(
        state=state, backend=backend_name) or "RC")
    assert mcp._mint(tmp_path, backend="http") == "RC"  # sem portal-session.json na pasta
    assert seen == {"state": {"ifs_auth": "JWT-1"}, "backend": "http"}


def _refused(status=400):
    error = ApiError(f"POST x falhou ({status}): Erro de validação do reCAPTCHA.")
    error.status = status
    return error


def test_mcp_queue_falls_from_http_to_headed_on_400_and_records_it(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("INSS_BROWSER", "http")
    monkeypatch.setattr(mcp, "CAPTCHA_STATS", {})
    used = []
    monkeypatch.setattr(mcp, "_mint", lambda state_dir, backend=None: used.append(backend) or f"RC-{backend}")

    def call(token):
        if token == "RC-http":
            raise _refused()
        return {"ok": token}

    assert mcp._with_fresh_captcha(call, tmp_path) == {"ok": "RC-cdp-headed"}
    assert used == ["http", "cdp-headed"]
    assert mcp.captcha_stats() == {
        "http": {"aceitos": 0, "recusados": 1, "desafios_ocr": 0, "falhas_mint": 0},
        "cdp-headed": {"aceitos": 1, "recusados": 0, "desafios_ocr": 0, "falhas_mint": 0},
    }
    err = capsys.readouterr().err
    assert "aceito com o backend cdp-headed" in err and "http: 400" in err and "RC-" not in err


def test_mcp_queue_http_accepted_counts_one_of_one(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("INSS_BROWSER", "http")
    monkeypatch.setattr(mcp, "CAPTCHA_STATS", {})
    monkeypatch.setattr(mcp, "_mint", lambda state_dir, backend=None: f"RC-{backend}")
    assert mcp._with_fresh_captcha(lambda token: {"ok": token}, tmp_path) == {"ok": "RC-http"}
    assert mcp.captcha_stats()["http"]["aceitos"] == 1
    assert "aceito com o backend http (recusas/falhas antes: nenhuma)" in capsys.readouterr().err


def test_search_428_with_http_goes_to_ocr_and_is_measured(monkeypatch):
    from gerid_adapter import captcha_image

    monkeypatch.setenv("INSS_BROWSER", "http")
    monkeypatch.setattr(mcp, "CAPTCHA_STATS", {})
    monkeypatch.setattr(mcp, "do_ensure", lambda _: None)
    monkeypatch.setattr(mcp, "_mint", lambda state_dir, backend=None: f"RC-{backend}")
    monkeypatch.setattr(captcha_image, "solve", lambda png: "abcd")

    class Portal:
        def search_tasks(self, token, **options):
            error = CaptchaChallenge("desafio de imagem")
            error.status = 428
            error.images = {"id-1": base64.b64encode(b"png").decode()}
            raise error

        def search_tasks_challenge(self, captcha_id, solution, **options):
            return {"ok": (captcha_id, solution)}

    assert mcp.do_search_tasks(calls=(Portal(), None)) == {"ok": ("id-1", "abcd")}
    assert mcp.captcha_stats()["http"] == {"aceitos": 1, "recusados": 0, "desafios_ocr": 1, "falhas_mint": 0}


def test_mcp_queue_http_mint_failure_goes_to_next(monkeypatch, tmp_path):
    monkeypatch.setenv("INSS_BROWSER", "http")
    monkeypatch.setattr(mcp, "CAPTCHA_STATS", {})

    def mint(state_dir, backend=None):
        if backend == "http":
            raise RuntimeError("Mint do captcha falhou (MintHttpError): reload HTTP 403")
        return "RC-ok"

    monkeypatch.setattr(mcp, "_mint", mint)
    assert mcp._with_fresh_captcha(lambda token: {"ok": token}, tmp_path) == {"ok": "RC-ok"}
    assert mcp.captcha_stats()["http"]["falhas_mint"] == 1


def test_406_from_http_token_is_never_retried(monkeypatch, tmp_path):
    monkeypatch.setenv("INSS_BROWSER", "http")
    monkeypatch.setattr(mcp, "CAPTCHA_STATS", {})
    used = []
    monkeypatch.setattr(mcp, "_mint", lambda state_dir, backend=None: used.append(backend) or "RC")

    def call(token):
        raise _refused(406)

    with pytest.raises(ApiError):
        mcp._with_fresh_captcha(call, tmp_path)
    assert used == ["http"]


def test_diagnose_shows_measurement_only_when_there_is_one(monkeypatch):
    from gerid_adapter import auth

    monkeypatch.setattr(auth, "diagnose", lambda module=None: auth.Diagnostico.de_dict(
        {"token": "T (série 1)", "pin": "ok (no cofre)", "totp": "ok (no cofre)"}))
    monkeypatch.setattr("gerid_adapter.net.gerid_status", lambda: {
        "tcp_443": "ok", "tcp_8443": "ok", "egress_ip": "1.2.3.4", "veredito": "rede ok"})
    monkeypatch.setattr(mcp, "CAPTCHA_STATS", {})
    assert "captcha_medicao" not in mcp.do_diagnose()  # padrão: a resposta não muda
    mcp._count("http", "aceitos")
    assert mcp.do_diagnose()["captcha_medicao"] == {
        "http": {"aceitos": 1, "recusados": 0, "desafios_ocr": 0, "falhas_mint": 0}}


def test_cli_accepts_http_and_needs_no_portal_session(monkeypatch, tmp_path, capsys):
    from types import SimpleNamespace

    from gerid_adapter import poc

    seen = {}
    monkeypatch.setattr(recaptcha, "mint", lambda state, backend_name=None, **k: seen.update(
        state=state, backend=backend_name) or "RC-1")

    class Client:
        token = "JWT-CLI"

        def notifications(self, captcha, first=0):
            return {"notificacoes": [captcha]}

    args = SimpleNamespace(session_state=tmp_path / "ausente.json", browser="http", headless=False,
                           first=0, page=1, page_size=20)
    result, failure = poc._captcha_call(args, Client(), "notifications")
    assert failure is None and result == {"notificacoes": ["RC-1"]}
    assert seen == {"state": {"ifs_auth": "JWT-CLI"}, "backend": "http"}
    assert "backend http, tentativa 1: aceito" in capsys.readouterr().err


def test_cli_parser_offers_http(monkeypatch):
    from gerid_adapter import poc

    called = {}
    monkeypatch.setattr(poc, "cmd_api", lambda args: called.setdefault("browser", args.browser) and 0)
    with pytest.raises(SystemExit):
        poc.main(["api", "--notifications", "--browser", "http"])
    assert called["browser"] == "http"


def test_400_de_validacao_do_pedido_nao_e_captcha_e_nao_se_repete(monkeypatch, tmp_path):
    """O portal recusou o período (não o captcha): um token novo não muda nada, então sobe na hora."""
    monkeypatch.delenv("INSS_BROWSER", raising=False)
    monkeypatch.setattr(mcp, "CAPTCHA_STATS", {})
    used = []
    monkeypatch.setattr(mcp, "_mint", lambda state_dir, backend=None: used.append(backend) or "RC")

    def call(token):
        error = ApiError("POST /x/tarefa/consulta falhou (400): O intervalo entre as datas não pode ultrapassar 6 meses")
        error.status = 400
        error.corpo = "O intervalo entre as datas não pode ultrapassar 6 meses"
        raise error

    with pytest.raises(ApiError, match="6 meses"):
        mcp._with_fresh_captcha(call, tmp_path)
    assert used == ["cdp-headed"]
    assert mcp.captcha_stats() == {}


def test_recusa_de_captcha_distingue_o_400_do_captcha():
    from gerid_adapter.api import _error, recusa_de_captcha

    assert recusa_de_captcha(_error("POST x falhou (400): ...", 400, corpo='{"mensagem":"Erro de valida\\u00e7\\u00e3o do reCAPTCHA."}'))
    assert recusa_de_captcha(_error("POST x falhou (400): Erro de validação do reCAPTCHA.", 400))
    assert recusa_de_captcha(_error("desafio", 428))
    assert not recusa_de_captcha(_error("POST x falhou (400): ...", 400, corpo="O intervalo entre as datas não pode ultrapassar 6 meses"))
    assert not recusa_de_captcha(_error("POST x falhou (406)", 406))


def test_list_downloads_so_do_gerid_com_filtro_e_limite(tmp_path):
    import os

    for index, name in enumerate(["111-processo.pdf", "111-9-Despacho.pdf", "222-processo.pdf", "peticao.pdf"]):
        (tmp_path / name).write_bytes(b"x")
        os.utime(tmp_path / name, (1000 + index, 1000 + index))
    names = lambda result: [item["filename"] for item in result["files"]]  # noqa: E731
    padrao = mcp.do_list_downloads(tmp_path)
    assert names(padrao) == ["111-9-Despacho.pdf", "111-processo.pdf", "222-processo.pdf"]
    assert padrao["total"] == 3 and padrao["omitidos"] == 0
    assert names(mcp.do_list_downloads(tmp_path, todos=True))[-1] == "peticao.pdf"
    assert names(mcp.do_list_downloads(tmp_path, protocolo="111")) == ["111-9-Despacho.pdf", "111-processo.pdf"]
    recente = mcp.do_list_downloads(tmp_path, limite=1)
    assert names(recente) == ["222-processo.pdf"] and recente["omitidos"] == 2
    with pytest.raises(ValueError):
        mcp.do_list_downloads(tmp_path, protocolo="../x")
