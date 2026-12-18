"""Renovação no 401: sem prova de vida no caminho normal; 401 renova e repete UMA vez (só leituras)."""

import argparse
import asyncio

import pytest

from gerid_adapter import api as api_mod
from gerid_adapter import auth, poc
from gerid_adapter import mcp_server as mcp
from gerid_adapter.api import ApiError, PortalBloqueado
from gerid_adapter.auth import Acao
from tests.test_ensure import jwt, stub


def recusa(status=401):
    error = ApiError(f"GET /x falhou ({status}): ")
    error.status = status
    return error


@pytest.fixture
def cascata(monkeypatch, tmp_path):
    """Cascata real (`auth.ensure`) com passos falsos; conta as provas de vida."""
    alive_calls = []

    def session_ok():
        (tmp_path / "ifs_auth.jwt").write_text(jwt(7200))
        return 0

    calls = stub(monkeypatch, session=[session_ok, session_ok, session_ok])

    class CountingApi:
        def __init__(self, token):
            pass

        def alive(self):
            alive_calls.append(1)
            return True

    monkeypatch.setattr(api_mod, "PortalApi", CountingApi)
    (tmp_path / "ifs_auth.jwt").write_text(jwt(3600))
    (tmp_path / "oauth-fragment.txt").write_text("access_token=AT-1&expires_in=600")
    return calls, alive_calls


# --- auth.ensure -------------------------------------------------------------------


def test_normal_path_trusts_the_deadline_without_network(cascata, tmp_path):
    calls, alive_calls = cascata
    assert auth.ensure(tmp_path).acao is Acao.REUSADA
    assert alive_calls == [] and calls == []


def test_explicit_verification_still_proves_liveness(cascata, tmp_path):
    calls, alive_calls = cascata
    assert auth.ensure(tmp_path, verificar=True).acao is Acao.REUSADA
    assert alive_calls == [1] and calls == []
    # gerid-poc ensure (e as CLIs de requerimentos) continuam verificando.
    assert poc.ensure_session(argparse.Namespace(dir=str(tmp_path)), quiet=True) == 0
    assert alive_calls == [1, 1]


def test_forced_renewal_skips_reuse_for_the_rejected_token(cascata, tmp_path):
    calls, alive_calls = cascata
    rejected = (tmp_path / "ifs_auth.jwt").read_text().strip()
    events = []
    result = auth.ensure(tmp_path, forcar=True, recusado=rejected, on_event=events.append)
    assert result.acao is Acao.TROCA and calls == ["session"] and alive_calls == []
    assert "recusado pelo servidor (401)" in events[0].mensagem
    assert (tmp_path / "ifs_auth.jwt").read_text().strip() != rejected


def test_forced_renewal_reuses_a_token_another_thread_already_renewed(cascata, tmp_path):
    calls, alive_calls = cascata
    result = auth.ensure(tmp_path, forcar=True, recusado="token-antigo-ja-trocado")
    assert result.acao is Acao.REUSADA and calls == [] and alive_calls == []


def test_concurrent_401s_renew_once(cascata, tmp_path):
    """Duas ferramentas recebem 401 com o mesmo token: só a primeira renova."""
    import threading

    calls, _ = cascata
    rejected = (tmp_path / "ifs_auth.jwt").read_text().strip()
    results = []
    threads = [threading.Thread(target=lambda: results.append(
        auth.ensure(tmp_path, forcar=True, recusado=rejected).acao)) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == sorted([Acao.TROCA, Acao.REUSADA]) and calls == ["session"]


# --- repetir_apos_401 ----------------------------------------------------------------


def test_401_renews_and_repeats_once():
    outcomes = [recusa(), "ok"]
    renewals = []

    def call():
        outcome = outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    assert auth.repetir_apos_401(call, lambda: renewals.append(1)) == "ok"
    assert renewals == [1] and outcomes == []


def test_second_401_is_raised():
    attempts, renewals = [], []

    def call():
        attempts.append(1)
        raise recusa()

    with pytest.raises(ApiError) as caught:
        auth.repetir_apos_401(call, lambda: renewals.append(1))
    assert caught.value.status == 401 and len(attempts) == 2 and renewals == [1]


@pytest.mark.parametrize("error", [recusa(406), recusa(500), RuntimeError("rede")])
def test_other_errors_are_never_repeated(error):
    attempts = []

    def call():
        attempts.append(1)
        raise error

    with pytest.raises(type(error)):
        auth.repetir_apos_401(call, lambda: pytest.fail("não deveria renovar"))
    assert attempts == [1]


# --- MCP -------------------------------------------------------------------------------


class Portal:
    def __init__(self, token, outcomes):
        self.token = token
        self.outcomes = outcomes

    def _next(self, value):
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return value

    def get_task(self, protocolo):
        return self._next({"protocolo": int(protocolo), "status": "X"})

    def notifications(self, captcha, first=0):
        return self._next({"captcha": captcha})

    def attachment(self, protocolo, anexo_id):
        return self._next(None)


@pytest.fixture
def mcp_session(monkeypatch, tmp_path, cascata):
    """MCP com a cascata real na pasta temporária; o portal lê o token do disco a cada criação."""
    monkeypatch.setattr(mcp, "_state_dir", lambda: tmp_path)
    outcomes = []
    portals = []

    def portal():
        portals.append(Portal((tmp_path / "ifs_auth.jwt").read_text().strip(), outcomes))
        return portals[-1]

    monkeypatch.setattr(mcp, "_portal", portal)
    return outcomes, portals, cascata


def test_mcp_tool_makes_no_liveness_call_on_the_normal_path(mcp_session):
    outcomes, portals, (calls, alive_calls) = mcp_session
    outcomes += ["ok"]
    assert mcp.do_get_task("12", full=True) == {"protocolo": 12, "status": "X"}
    assert alive_calls == [] and calls == [] and len(portals) == 1


def test_mcp_explicit_ensure_tool_still_verifies(mcp_session):
    _, _, (_, alive_calls) = mcp_session
    assert asyncio.run(mcp.ensure_session_tool())["ok"] is True
    assert alive_calls == [1]


def test_mcp_401_renews_and_repeats_with_the_new_token(mcp_session):
    outcomes, portals, (calls, alive_calls) = mcp_session
    outcomes += [recusa(), "ok"]
    assert mcp.do_get_task("12", full=True)["protocolo"] == 12
    assert calls == ["session"] and alive_calls == []
    assert len(portals) == 2 and portals[0].token != portals[1].token


def test_mcp_second_401_surfaces_as_tool_error(mcp_session):
    outcomes, portals, (calls, _) = mcp_session
    outcomes += [recusa(), recusa()]
    with pytest.raises(mcp.ToolError, match="401"):
        asyncio.run(mcp.get_task_tool("12"))
    assert calls == ["session"] and len(portals) == 2


def test_mcp_406_is_a_clear_error_and_never_repeated(mcp_session):
    outcomes, portals, (calls, _) = mcp_session
    blocked = PortalBloqueado("GET /x: " + api_mod.BLOQUEIO)
    blocked.status = 406
    outcomes += [blocked]
    with pytest.raises(mcp.ToolError, match="excesso de chamadas"):
        asyncio.run(mcp.get_task_tool("12"))
    assert calls == [] and len(portals) == 1


def test_mcp_captcha_route_401_mints_a_new_captcha_after_renewal(mcp_session, monkeypatch):
    outcomes, portals, (calls, _) = mcp_session
    monkeypatch.delenv("INSS_BROWSER", raising=False)
    mints = []
    monkeypatch.setattr(mcp, "_mint", lambda state_dir, backend=None: mints.append(backend) or f"RC-{len(mints)}")
    outcomes += [recusa(), "ok"]
    assert mcp.do_notifications() == {"captcha": "RC-2"}
    assert len(mints) == 2 and calls == ["session"] and len(portals) == 2


def test_mcp_captcha_route_406_is_not_retried_by_the_browser_queue(mcp_session, monkeypatch):
    outcomes, _, (calls, _) = mcp_session
    monkeypatch.delenv("INSS_BROWSER", raising=False)
    mints = []
    monkeypatch.setattr(mcp, "_mint", lambda state_dir, backend=None: mints.append(backend) or "RC")
    blocked = PortalBloqueado(api_mod.BLOQUEIO)
    blocked.status = 406
    outcomes += [blocked]
    with pytest.raises(PortalBloqueado):
        mcp.do_notifications()
    assert len(mints) == 1 and calls == []


# --- CLI (gerid-poc api) ------------------------------------------------------------------


def test_cli_api_renews_on_401_and_repeats_once(monkeypatch, tmp_path, capsys):
    (tmp_path / "ifs_auth.jwt").write_text(jwt(3600))
    ensures = []

    def fake_ensure(args, quiet=False, verificar=True, forcar=False, recusado=None):
        ensures.append({"verificar": verificar, "forcar": forcar, "recusado": recusado is not None})
        if forcar:
            (tmp_path / "ifs_auth.jwt").write_text(jwt(7200))
        return 0

    outcomes = [recusa(), "ok"]
    tokens = []

    class Api(api_mod.PortalApi):
        def get_task(self, protocolo):
            tokens.append(self.token)
            outcome = outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return {"protocolo": int(protocolo)}

    monkeypatch.setattr(poc, "ensure_session", fake_ensure)
    monkeypatch.setattr(api_mod, "PortalApi", Api)
    args = poc.argparse.Namespace(dir=str(tmp_path), session_state=None, no_refresh=False, token=None, module=None,
                                  task="7", process=None, attachment=None, notifications=False, search=False)
    assert poc.cmd_api(args) == 0
    assert ensures == [{"verificar": False, "forcar": False, "recusado": False},
                       {"verificar": True, "forcar": True, "recusado": True}]
    assert len(tokens) == 2 and tokens[0] != tokens[1]
    assert '"protocolo": 7' in capsys.readouterr().out


# --- requerimentos: criação nunca é repetida ----------------------------------------------


def test_creation_and_attorney_routes_are_never_repeated_on_401(tmp_path):
    from tests.test_caracterizacao_requerimentos import resposta
    from tests.test_motor_requerimentos import Fluxo

    f = Fluxo("TBSBAPD", tmp_path)
    try:
        f.preparar()
        original = f.portal.__class__.__call__

        def refuse_creation(portal, url, payload, headers=None):
            if url.split("?")[0].endswith("/cadastro/requerimento"):
                portal.registrar("POST", url, headers, payload)
                return resposta({}, 401)
            return original(portal, url, payload, headers)

        f.portal.__class__ = type("Recusa", (f.portal.__class__,), {"__call__": refuse_creation})
        resultado = f.protocolar()
        assert resultado["estado"] == "protocolo_indeterminado"
        assert len(f.portal.posts("/cadastro/requerimento")) == 1 and f.estado() == "enviando"
        f.protocolar()  # nem uma segunda execução reenvia
        assert len(f.portal.posts("/cadastro/requerimento")) == 1
    finally:
        f.registro.close()
