"""Núcleo da sessão (auth.py): passos, cascata e falhas estruturadas, sem rede e sem token real."""

import base64
import json
import time

import pytest

from gerid_adapter import api as api_mod
from gerid_adapter import auth, paths
from gerid_adapter import pin as pin_mod
from gerid_adapter import session as session_mod
from gerid_adapter import token as token_mod
from gerid_adapter.auth import Acao, FalhaSessao, Motivo
from gerid_adapter.http import Response

GERID = "https://geridinss.dataprev.gov.br"
FRAGMENT_URL = "https://atendimento.inss.gov.br/#access_token=AT-novo&expires_in=600&token_type=bearer"
TOTP_PAGE = (
    b"<html><head><title>CAS</title></head><body>"
    b'<form id="fm1" action="/cas/login?execution=e1s2" method="post">'
    b'<label>C\xc3\xb3digo do autenticador</label><input name="token" value=""/>'
    b'<input type="hidden" name="execution" value="e1s2"/>'
    b'<input type="submit" name="_eventId_submit" value="Entrar"/>'
    b'<input type="submit" name="_eventId_requestDeviceReset" value="Resetar"/>'
    b"</form></body></html>"
)
LOGIN_PAGE = b"<html><body><form id='login' action='/cas/login'><input name='username'/></form></body></html>"


def jwt(exp_offset, **claims):
    seg = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    return f"{seg({'alg': 'none'})}.{seg({'exp': int(time.time()) + exp_offset, **claims})}.sig"


def resp(status, headers=(), body=b""):
    return Response("", status, list(headers), body, f"HTTP/1.1 {status} X")


def redirect(location, *cookies):
    return resp(302, [("Location", location)] + [("Set-Cookie", f"{c}; Path=/") for c in cookies])


@pytest.fixture
def cas(monkeypatch):
    """CAS falso: responde em ordem e registra cada pedido (método, url, form, cookies, referer)."""

    class FakeCas:
        script = []
        calls = []

        def __init__(self, client_chain=None, client_key=None, user_agent=None):
            self.client_key = client_key

        def _next(self, method, url, form, cookies, referer):
            FakeCas.calls.append({"method": method, "url": url, "form": dict(form or {}),
                                  "cookies": dict(cookies or {}), "referer": referer})
            item = FakeCas.script.pop(0)
            if isinstance(item, Exception):
                raise item
            if self.client_key is not None and hasattr(self.client_key, "signatures"):
                self.client_key.signatures += 1
            return item

        def get(self, url, cookies=None, referer=None, headers=None):
            return self._next("GET", url, None, cookies, referer)

        def post(self, url, form, cookies=None, referer=None, headers=None):
            return self._next("POST", url, form, cookies, referer)

    monkeypatch.setattr(auth, "CasHttp", FakeCas)
    monkeypatch.setattr(pin_mod, "get_totp_secret", lambda: "JBSWY3DPEHPK3PXP")
    monkeypatch.setattr(auth.totp, "fresh_code", lambda secret: "123456")
    monkeypatch.delenv(auth.DEBUG_PAGES_ENV, raising=False)
    return FakeCas


def with_tgc(folder, tgc="TGC-1"):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "cookies.json").write_text(json.dumps({"TGC": tgc}), encoding="utf-8")


# --- authorize --------------------------------------------------------------------


def test_authorize_sends_totp_once_and_saves_fragment(cas, tmp_path):
    with_tgc(tmp_path)
    cas.script = [resp(200, [("Set-Cookie", "JSESSIONID=j1; Path=/")], TOTP_PAGE),
                  redirect(FRAGMENT_URL, "CASPRIVACY=1")]
    result = auth.authorize(tmp_path)
    assert result.fragmento["access_token"] == "AT-novo" and result.totp_enviado is True
    get, post = cas.calls
    assert get["cookies"] == {"TGC": "TGC-1"} and get["url"].startswith(GERID + "/cas/oauth2.0/authorize?")
    assert post["method"] == "POST" and post["url"] == GERID + "/cas/login"  # só o caminho da action
    assert post["referer"] == get["url"]
    assert post["form"] == {"token": "123456", "execution": "e1s2", "_eventId_submit": "Entrar"}
    assert "_eventId_requestDeviceReset" not in post["form"]
    assert post["cookies"]["JSESSIONID"] == "j1"
    assert (tmp_path / "oauth-fragment.txt").read_text(encoding="utf-8").startswith("access_token=AT-novo")
    saved = json.loads((tmp_path / "cookies.json").read_text(encoding="utf-8"))
    assert saved == {"TGC": "TGC-1", "JSESSIONID": "j1", "CASPRIVACY": "1"}


def test_authorize_refused_totp_is_never_resent(cas, tmp_path):
    with_tgc(tmp_path)
    cas.script = [resp(200, body=TOTP_PAGE), resp(200, body=TOTP_PAGE)]
    with pytest.raises(FalhaSessao) as caught:
        auth.authorize(tmp_path)
    assert caught.value.motivo is Motivo.TOTP_RECUSADO and caught.value.totp_enviado
    assert [c["method"] for c in cas.calls] == ["GET", "POST"]


def test_authorize_totp_form_after_accepted_code_is_not_answered_again(cas, tmp_path):
    with_tgc(tmp_path)
    cas.script = [resp(200, body=TOTP_PAGE), redirect(GERID + "/cas/login?x=1"), resp(200, body=TOTP_PAGE)]
    with pytest.raises(FalhaSessao) as caught:
        auth.authorize(tmp_path)
    assert caught.value.motivo is Motivo.TOTP_RECUSADO
    assert [c["method"] for c in cas.calls] == ["GET", "POST", "GET"]


def test_authorize_without_tgc_touches_nothing(cas, tmp_path):
    with pytest.raises(FalhaSessao) as caught:
        auth.authorize(tmp_path)
    assert caught.value.motivo is Motivo.SEM_TGC and cas.calls == []


def test_authorize_dead_tgc_is_cas_refusal_without_totp(cas, tmp_path):
    with_tgc(tmp_path)
    cas.script = [redirect(GERID + "/cas/login?service=x"), resp(200, body=LOGIN_PAGE)]
    with pytest.raises(FalhaSessao) as caught:
        auth.authorize(tmp_path)
    assert caught.value.motivo is Motivo.CAS_RECUSOU and not caught.value.totp_enviado


def test_authorize_leaving_gerid_without_token(cas, tmp_path):
    with_tgc(tmp_path)
    cas.script = [redirect("https://outro.gov.br/x")]
    with pytest.raises(FalhaSessao, match="outro.gov.br") as caught:
        auth.authorize(tmp_path)
    assert caught.value.motivo is Motivo.CAS_RECUSOU


def test_authorize_network_error_is_structured(cas, tmp_path):
    with_tgc(tmp_path)
    cas.script = [ConnectionResetError("caiu")]
    with pytest.raises(FalhaSessao, match="caiu") as caught:
        auth.authorize(tmp_path)
    assert caught.value.motivo is Motivo.REDE


def test_authorize_asks_totp_without_secret(cas, tmp_path, monkeypatch):
    with_tgc(tmp_path)
    monkeypatch.setattr(pin_mod, "get_totp_secret", lambda: (_ for _ in ()).throw(LookupError("sem totp")))
    cas.script = [resp(200, body=TOTP_PAGE)]
    with pytest.raises(FalhaSessao) as caught:
        auth.authorize(tmp_path)
    assert caught.value.motivo is Motivo.TOTP_AUSENTE and len(cas.calls) == 1


def test_debug_pages_only_with_variable(cas, tmp_path, monkeypatch):
    with_tgc(tmp_path / "a")
    cas.script = [resp(200, [("Set-Cookie", "JSESSIONID=segredo; Path=/")], TOTP_PAGE), redirect(FRAGMENT_URL)]
    auth.authorize(tmp_path / "a")
    assert not list((tmp_path / "a").glob("*.html")) and not list((tmp_path / "a").glob("*.headers.txt"))

    monkeypatch.setenv(auth.DEBUG_PAGES_ENV, "1")
    with_tgc(tmp_path / "b")
    cas.script = [resp(200, [("Set-Cookie", "JSESSIONID=segredo; Path=/")], TOTP_PAGE), redirect(FRAGMENT_URL)]
    auth.authorize(tmp_path / "b")
    assert (tmp_path / "b" / "authorize-1.html").read_bytes() == TOTP_PAGE
    headers = (tmp_path / "b" / "authorize-1.headers.txt").read_text(encoding="utf-8")
    assert "JSESSIONID=<oculto>" in headers and "segredo" not in headers
    assert (tmp_path / "b" / "authorize-1b.headers.txt").exists()


def test_events_carry_no_secret_values(cas, tmp_path):
    with_tgc(tmp_path)
    cas.script = [resp(200, [("Set-Cookie", "JSESSIONID=j-segredo; Path=/")], TOTP_PAGE),
                  redirect(FRAGMENT_URL, "TGC=tgc-novo")]
    events = []
    auth.authorize(tmp_path, on_event=events.append)
    text = repr(events)
    for secret in ("TGC-1", "j-segredo", "tgc-novo", "AT-novo", "123456", "e1s2"):
        assert secret not in text
    assert any(e.tipo == "resposta" and e.dados["resposta"].cookies == ("JSESSIONID",) for e in events)


# --- login ------------------------------------------------------------------------


class FakeToken:
    """Token PKCS#11 falso com a interface de Signer usada pelo login (pin_id, unlock == login)."""

    kind = "pkcs11"

    def __init__(self, unsafe=(), login_error=None):
        from tests.test_http import _self_signed

        self.label, self.serial = "TOKEN", "123"
        self.cert, _ = _self_signed("FULANA:00000000000")
        self.unsafe, self.login_error = list(unsafe), login_error
        self.logins, self.closed = 0, False

    def end_entity(self):
        return b"id", [self.cert]

    def unsafe_pin_state(self):
        return list(self.unsafe)

    def pin_id(self, leaf=None):
        return self.serial

    def login(self, pin):
        self.logins += 1
        if self.login_error:
            raise self.login_error

    unlock = login

    def private_key(self, ident):
        return "handle"

    def close(self):
        self.closed = True


@pytest.fixture
def hardware(monkeypatch):
    holder = {}

    def install(token, pin="1234", route=True):
        holder["token"] = token
        monkeypatch.setattr(token_mod, "Token", lambda module=None: token)
        monkeypatch.setattr(pin_mod, "get_pin", (lambda serial: pin) if not isinstance(pin, Exception)
                            else (lambda serial: (_ for _ in ()).throw(pin)))
        monkeypatch.setattr(auth.netprobe, "tcp_probe",
                            lambda *a, **k: (True, "0.01s") if route else (False, "TimeoutError após 4.0s"))
        return token

    monkeypatch.delenv("GERID_TUNNEL", raising=False)
    return install


def test_login_dead_port_never_touches_token(hardware, monkeypatch, tmp_path):
    hardware(None, route=False)
    monkeypatch.setattr(token_mod, "Token", lambda module=None: pytest.fail("tocou no token sem rota"))
    with pytest.raises(FalhaSessao) as caught:
        auth.login(tmp_path)
    assert caught.value.motivo is Motivo.REDE_8443 and caught.value.detalhes


def test_login_pin_error_is_never_retried(hardware, cas, tmp_path):
    token = hardware(FakeToken(login_error=token_mod.PinError("O token recusou o PIN (CKR_PIN_INCORRECT).")))
    with pytest.raises(FalhaSessao) as caught:
        auth.login(tmp_path)
    assert caught.value.motivo is Motivo.PIN_RECUSADO
    assert token.logins == 1 and cas.calls == [] and token.closed


def test_login_unsafe_pin_does_not_try(hardware, cas, tmp_path):
    token = hardware(FakeToken(unsafe=["resta só uma tentativa de PIN"]))
    with pytest.raises(FalhaSessao) as caught:
        auth.login(tmp_path)
    assert caught.value.motivo is Motivo.PIN_INSEGURO and token.logins == 0


def test_login_missing_pin(hardware, cas, tmp_path):
    token = hardware(FakeToken(), pin=LookupError("PIN do token 123 não está no cofre."))
    with pytest.raises(FalhaSessao) as caught:
        auth.login(tmp_path)
    assert caught.value.motivo is Motivo.PIN_AUSENTE and token.logins == 0


def test_login_without_token(hardware, monkeypatch, tmp_path):
    hardware(None)
    monkeypatch.setattr(token_mod, "Token", lambda module=None: (_ for _ in ()).throw(RuntimeError("Nenhum token")))
    with pytest.raises(FalhaSessao) as caught:
        auth.login(tmp_path)
    assert caught.value.motivo is Motivo.SEM_TOKEN


def test_login_saves_tgc_and_reports_handshake(hardware, cas, tmp_path):
    token = hardware(FakeToken())
    cas.script = [redirect(GERID + ":8443/cas/login?x", "TGC=TGT-1")]
    events = []
    result = auth.login(tmp_path, on_event=events.append)
    assert result.tgc and token.logins == 1 and token.closed
    assert cas.calls[0]["url"] == GERID + ":8443/cas/login" and result.assinaturas == 1
    assert json.loads((tmp_path / "cookies.json").read_text(encoding="utf-8")) == {"TGC": "TGT-1"}
    assert not (tmp_path / "pos-login.html").exists()
    assert "TGT-1" not in repr(events) and any(e.tipo == "handshake" for e in events)


# --- troca + papel ----------------------------------------------------------------


@pytest.fixture
def portal(monkeypatch):
    fresh = jwt(3600, nome="FULANA", cpf="00000000000")
    calls = []
    monkeypatch.setattr(session_mod, "make_transport", lambda: object())
    monkeypatch.setattr(session_mod, "exchange", lambda t, at: calls.append(("exchange", at)) or jwt(3600))
    monkeypatch.setattr(session_mod, "select_role",
                        lambda t, at, g: calls.append(("role", at)) or ({"name": "ADV", "fullName": "Adv"}, fresh))
    return calls, fresh


def test_complete_session_saves_tokens(portal, tmp_path):
    calls, fresh = portal
    result = auth.complete_session(tmp_path, {"access_token": "AT-1", "expires_in": "600"})
    assert calls == [("exchange", "AT-1"), ("role", "AT-1")] and result.segundos > 3000
    assert (tmp_path / "ifs_auth.jwt").read_text(encoding="utf-8").strip() == fresh


def test_complete_session_failures_are_structured(portal, monkeypatch, tmp_path):
    with pytest.raises(FalhaSessao) as caught:
        auth.complete_session(tmp_path)
    assert caught.value.motivo is Motivo.SEM_ACCESS_TOKEN
    monkeypatch.setattr(session_mod, "exchange", lambda t, at: (_ for _ in ()).throw(api_mod.ApiError("500")))
    with pytest.raises(FalhaSessao) as caught:
        auth.complete_session(tmp_path, {"access_token": "AT-1"})
    assert caught.value.motivo is Motivo.TROCA_FALHOU


# --- cascata (passos simulados) ---------------------------------------------------


@pytest.fixture
def steps(monkeypatch):
    """Passos do núcleo programáveis; cada valor é uma lista de resultados ou exceções."""
    plan = {"login": [], "authorize": [], "complete_session": []}
    calls = []

    def make(name, default):
        def fake(*args, **kwargs):
            calls.append(name)
            outcome = plan[name].pop(0) if plan[name] else default()
            if isinstance(outcome, Exception):
                raise outcome
            return outcome
        return fake

    monkeypatch.setattr(auth, "login", make("login", lambda: auth.Login("T", "F", True, None, None, 1, False)))
    monkeypatch.setattr(auth, "authorize", make("authorize", lambda: auth.Autorizacao({"access_token": "AT-n"}, True)))
    monkeypatch.setattr(auth, "complete_session",
                        make("complete_session", lambda: auth.Sessao("P", "Papel", "N", "C", 3600, None)))
    monkeypatch.setattr(auth, "diagnose", lambda module=None: auth.Diagnostico.de_dict(
        {"token": "T (série 1)", "pin": "ok (no cofre)", "totp": "ok (no cofre)"}))
    monkeypatch.setattr(pin_mod, "get_totp_secret", lambda: "JBSWY3DPEHPK3PXP")

    class Alive:
        def __init__(self, token):
            pass

        def alive(self):
            return plan.get("alive", True)

    monkeypatch.setattr(api_mod, "PortalApi", Alive)
    return plan, calls


def refused(motivo, totp=False):
    return FalhaSessao(motivo, f"falhou: {motivo}", totp_enviado=totp)


def test_cascade_reuses_live_session(steps, tmp_path):
    plan, calls = steps
    (tmp_path / "ifs_auth.jwt").write_text(jwt(3600))
    result = auth.ensure(tmp_path)
    assert result.acao is Acao.REUSADA and not result.renovada and result.minutos >= 59 and calls == []


def test_cascade_server_dead_session_is_renewed(steps, tmp_path):
    plan, calls = steps
    plan["alive"] = False
    (tmp_path / "ifs_auth.jwt").write_text(jwt(3600))
    (tmp_path / "oauth-fragment.txt").write_text("access_token=AT-1")
    events = []
    assert auth.ensure(tmp_path, on_event=events.append, verificar=True).acao is Acao.TROCA
    assert "vencido no servidor" in events[0].mensagem


def test_cascade_fresh_access_token_only_exchanges(steps, tmp_path):
    plan, calls = steps
    (tmp_path / "oauth-fragment.txt").write_text("access_token=AT-1")
    assert auth.ensure(tmp_path).acao is Acao.TROCA and calls == ["complete_session"]


def test_cascade_dead_access_token_goes_to_authorize(steps, tmp_path):
    plan, calls = steps
    (tmp_path / "oauth-fragment.txt").write_text("access_token=AT-1")
    plan["complete_session"] = [refused(Motivo.TROCA_FALHOU)]
    assert auth.ensure(tmp_path).acao is Acao.AUTHORIZE
    assert calls == ["complete_session", "authorize", "complete_session"]


@pytest.mark.parametrize("motivo", [Motivo.SEM_TGC, Motivo.CAS_RECUSOU])
def test_cascade_dead_tgc_goes_to_full_login(steps, tmp_path, motivo):
    plan, calls = steps
    plan["authorize"] = [refused(motivo)]
    assert auth.ensure(tmp_path).acao is Acao.LOGIN_COMPLETO
    assert calls == ["authorize", "login", "authorize", "complete_session"]


@pytest.mark.parametrize("motivo, totp", [(Motivo.TOTP_RECUSADO, True), (Motivo.CAS_RECUSOU, True),
                                          (Motivo.REDE, False)])
def test_cascade_never_sends_a_second_totp_nor_logs_in_after_it(steps, tmp_path, motivo, totp):
    plan, calls = steps
    plan["authorize"] = [refused(motivo, totp)]
    with pytest.raises(FalhaSessao) as caught:
        auth.ensure(tmp_path)
    assert caught.value.motivo is motivo and calls == ["authorize"]


def test_cascade_exchange_failure_after_authorize_stops(steps, tmp_path):
    plan, calls = steps
    plan["complete_session"] = [refused(Motivo.TROCA_FALHOU)]
    with pytest.raises(FalhaSessao) as caught:
        auth.ensure(tmp_path)
    assert caught.value.motivo is Motivo.TROCA_FALHOU and "login" not in calls


def test_cascade_without_totp_touches_nothing(steps, monkeypatch, tmp_path):
    plan, calls = steps
    monkeypatch.setattr(pin_mod, "get_totp_secret", lambda: (_ for _ in ()).throw(LookupError("sem totp")))
    with pytest.raises(FalhaSessao) as caught:
        auth.ensure(tmp_path)
    assert caught.value.motivo is Motivo.TOTP_AUSENTE and calls == []
    assert caught.value.detalhes[0] == "TOTP: sem totp"


@pytest.mark.parametrize("state, motivo", [
    ({"token": "ausente (Nenhum token)", "pin": "desconhecido"}, Motivo.SEM_TOKEN),
    ({"token": "T (série 1)", "pin": "inseguro: PIN bloqueado"}, Motivo.PIN_INSEGURO),
    ({"token": "T (série 1)", "pin": "ausente no cofre (grave com: x)"}, Motivo.PIN_AUSENTE),
    ({"token": "T (série 1)", "pin": "cofre inacessível (dbus)"}, Motivo.COFRE_INACESSIVEL),
])
def test_cascade_preflight_blocks_login(steps, monkeypatch, tmp_path, state, motivo):
    plan, calls = steps
    plan["authorize"] = [refused(Motivo.CAS_RECUSOU)]
    monkeypatch.setattr(auth, "diagnose", lambda module=None: auth.Diagnostico.de_dict({**state, "totp": "ok"}))
    with pytest.raises(FalhaSessao) as caught:
        auth.ensure(tmp_path)
    assert caught.value.motivo is motivo and "login" not in calls
    assert str(caught.value).startswith("Pré-verificação")


def test_cascade_login_without_tgc_stops(steps, tmp_path):
    plan, calls = steps
    plan["authorize"] = [refused(Motivo.SEM_TGC)]
    plan["login"] = [auth.Login("T", "F", False, None, None, 1, False)]
    with pytest.raises(FalhaSessao) as caught:
        auth.ensure(tmp_path)
    assert caught.value.motivo is Motivo.CAS_RECUSOU and calls == ["authorize", "login"]


def test_cascade_uses_gerid_state_dir(steps, monkeypatch, tmp_path):
    monkeypatch.setenv("GERID_STATE_DIR", str(tmp_path / "estado"))
    monkeypatch.setattr(paths, "DEFAULT_STATE_DIR", tmp_path / "padrao")
    seen = []
    monkeypatch.setattr(auth, "authorize", lambda folder, on_event=None: seen.append(folder) or
                        auth.Autorizacao({"access_token": "AT-n"}, True))
    assert auth.ensure().acao is Acao.AUTHORIZE
    assert seen == [tmp_path / "estado"] and (tmp_path / "estado" / "session.lock").exists()
    assert not (tmp_path / "padrao").exists()


# --- ponta a ponta no núcleo: nada no stdout --------------------------------------


def test_core_never_writes_to_stdout(cas, hardware, portal, monkeypatch, tmp_path, capsys):
    """Login completo + authorize + troca + logout pelo núcleo: o stdout fica vazio."""
    hardware(FakeToken())
    monkeypatch.setattr(auth, "diagnose", lambda module=None: auth.Diagnostico.de_dict(
        {"token": "T (série 1)", "pin": "ok (no cofre)", "totp": "ok (no cofre)"}))

    class Dead:
        def __init__(self, token):
            pass

        def alive(self):
            return False

    monkeypatch.setattr(api_mod, "PortalApi", Dead)
    cas.script = [
        redirect(GERID + ":8443/cas/login?x", "TGC=TGT-1"),  # login
        resp(200, body=TOTP_PAGE), redirect(FRAGMENT_URL),  # authorize
    ]
    result = auth.ensure(tmp_path, on_event=lambda event: None)
    assert result.acao is Acao.LOGIN_COMPLETO and result.renovada
    assert [c["method"] for c in cas.calls].count("POST") == 1
    cas.script = [resp(302)]
    assert auth.end_session(tmp_path)["servidor"]["encerrada"] is True
    assert capsys.readouterr().out == ""


# --- diagnóstico ------------------------------------------------------------------


def test_diagnosis_is_structured_and_keeps_the_legacy_dict(monkeypatch):
    class Hardware:
        label, serial, module = "TOKEN", "123", "/lib/libaetpkss.so"

        def unsafe_pin_state(self):
            return []

        def pin_id(self, leaf=None):
            return self.serial

        def close(self):
            pass

    monkeypatch.setattr(token_mod, "Token", lambda module=None: Hardware())
    monkeypatch.setattr(pin_mod, "get_pin", lambda serial: "1234")
    monkeypatch.setattr(pin_mod, "get_totp_secret", lambda: (_ for _ in ()).throw(LookupError("x")))
    monkeypatch.setattr(auth, "_browser_state", lambda: auth.Verificacao(auth.Estado.OK, "ok (/chrome)"))
    state = auth.diagnose()
    assert state.token.estado is auth.Estado.OK and state.pin.estado is auth.Estado.OK
    assert state.totp.estado is auth.Estado.AUSENTE and state.totp.bloqueia
    assert state.como_dict() == {
        "token": "TOKEN (série 123); biblioteca libaetpkss.so", "pin": "ok (no cofre)",
        "totp": "ausente no cofre (grave com: uv run gerid-poc totp-set)", "navegador": "ok (/chrome)",
        "assinador": "pkcs11",
    }
    assert auth.Diagnostico.de_dict(state.como_dict()) == state
