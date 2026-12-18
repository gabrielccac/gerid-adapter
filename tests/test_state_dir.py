"""Pasta de estado de ponta a ponta: uma fonte da verdade (GERID_STATE_DIR ou .local/)."""

import argparse
import base64
import json
import os
import time
from pathlib import Path

import pytest

from gerid_adapter import api as api_mod
from gerid_adapter import auth, paths, poc
from gerid_adapter.http import Response
from gerid_adapter import session as session_mod

REPO_LOCAL = Path(__file__).resolve().parents[1] / ".local"


def jwt(exp_offset, **claims):
    seg = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    return f"{seg({'alg': 'none'})}.{seg({'exp': int(time.time()) + exp_offset, **claims})}.sig"


def snapshot(folder):
    """Nomes e mtimes de tudo na pasta (vazio se não existe)."""
    if not folder.exists():
        return {}
    return {str(p.relative_to(folder)): p.stat().st_mtime_ns for p in folder.rglob("*")}


@pytest.fixture
def isolated(monkeypatch, tmp_path):
    """GERID_STATE_DIR num tmp e o padrão desviado para uma sentinela que não pode nascer."""
    state = tmp_path / "estado"
    sentinel = tmp_path / "padrao-nao-usar"
    monkeypatch.setenv("GERID_STATE_DIR", str(state))
    monkeypatch.setattr(paths, "DEFAULT_STATE_DIR", sentinel)
    return state, sentinel


def test_state_dir_precedence(monkeypatch, tmp_path):
    monkeypatch.delenv("GERID_STATE_DIR", raising=False)
    assert paths.state_dir() == paths.DEFAULT_STATE_DIR == REPO_LOCAL
    monkeypatch.setenv("GERID_STATE_DIR", str(tmp_path / "env"))
    assert paths.state_dir() == tmp_path / "env"
    assert paths.state_dir(tmp_path / "cli") == tmp_path / "cli"  # --dir vence a variável


def test_compat_names_follow_the_variable(monkeypatch, tmp_path):
    """Os nomes antigos continuam importáveis e nunca divergem de state_dir()."""
    from gerid_adapter import recaptcha

    monkeypatch.setenv("GERID_STATE_DIR", str(tmp_path))
    assert poc.STATE_DIR == tmp_path
    assert session_mod.DEFAULT_DIR == tmp_path
    assert api_mod.DEFAULT_TOKEN_PATH == tmp_path / "ifs_auth.jwt"
    assert api_mod.DEFAULT_STATE_PATH == tmp_path / "portal-session.json"
    assert recaptcha.DEFAULT_CDP_PROFILE == tmp_path / "chrome-cdp-profile"
    monkeypatch.setenv("GERID_STATE_DIR", str(tmp_path / "outra"))
    assert poc.STATE_DIR == tmp_path / "outra"


def _fake_network(monkeypatch):
    """CAS (authorize) e troca de token simulados: nenhum byte sai da máquina."""
    hops = []

    class FakeCas:
        def __init__(self, *args, **kwargs):
            pass

        def get(self, url, cookies=None, referer=None, headers=None):
            hops.append((url, dict(cookies or {})))
            return Response(url, 302, [
                ("Location", "https://atendimento.inss.gov.br/#access_token=AT-novo&expires_in=600&token_type=bearer"),
                ("Set-Cookie", "CASPRIVACY=1; Path=/"),
            ], b"", "HTTP/1.1 302 Found")

    monkeypatch.setattr(auth, "CasHttp", FakeCas)
    monkeypatch.setattr(session_mod, "make_transport", lambda: object())
    monkeypatch.setattr(session_mod, "exchange", lambda transport, at: jwt(3600, rawRoles=[{"id": 1}]))
    fresh = jwt(3600, nome="FULANA", cpf="00000000000")
    monkeypatch.setattr(session_mod, "select_role",
                        lambda transport, at, gerid: ({"name": "ADV", "fullName": "Advogado"}, fresh))
    import gerid_adapter.pin as pin_mod

    monkeypatch.setattr(pin_mod, "get_totp_secret", lambda: "JBSWY3DPEHPK3PXP")

    class AliveApi:
        def __init__(self, token):
            self.token = token

        def alive(self):
            return True

    monkeypatch.setattr(api_mod, "PortalApi", AliveApi)
    return hops, fresh


def test_cascade_reads_and_writes_only_in_gerid_state_dir(monkeypatch, isolated):
    """Regressão: com GERID_STATE_DIR, authorize → session → ensure → API → mint → logout
    usam a mesma pasta, e nada é gravado no .local/ do repositório."""
    from gerid_adapter import mcp_server as mcp

    state, sentinel = isolated
    repo_before = snapshot(REPO_LOCAL)
    state.mkdir()
    (state / "cookies.json").write_text(json.dumps({"TGC": "tgc-salvo"}), encoding="utf-8")
    (state / "ifs_auth.jwt").write_text(jwt(-10), encoding="utf-8")
    old = time.time() - 3600
    os.utime(state / "ifs_auth.jwt", (old, old))
    hops, fresh = _fake_network(monkeypatch)
    monkeypatch.setenv("GERID_DEBUG_PAGES", "1")  # as páginas de depuração também vão para a pasta certa

    # Sem --dir: a pasta sai só da variável.
    assert poc.ensure_session(argparse.Namespace(module=None)) == 0

    assert hops and hops[0][1].get("TGC") == "tgc-salvo"  # o authorize leu o TGC da pasta certa
    assert "access_token=AT-novo" in (state / "oauth-fragment.txt").read_text(encoding="utf-8")
    assert (state / "ifs_auth.jwt").read_text(encoding="utf-8").strip() == fresh
    assert (state / "authorize-1.html").exists() and (state / "portal-session.json").exists()
    assert "CASPRIVACY" in json.loads((state / "cookies.json").read_text(encoding="utf-8"))

    # MCP: o token e o estado do portal vêm da mesma pasta.
    assert mcp._state_dir() == state
    assert mcp._load_token() == fresh
    assert mcp.do_ensure()["refreshed"] is False
    seen = {}
    monkeypatch.setattr(mcp.recaptcha_mod, "mint",
                        lambda st, backend_name=None, headless=False: seen.update(st) or "RC")
    assert mcp._mint(mcp._state_dir(), backend="cdp-headed") == "RC"
    assert seen["ifs_auth"] == fresh

    # Logout apaga da mesma pasta.
    monkeypatch.setattr(auth, "logout", lambda cookies: (True, "HTTP/1.1 302"))
    result = mcp.do_end_session()
    assert "ifs_auth.jwt" in result["arquivosApagados"] and not (state / "ifs_auth.jwt").exists()

    assert not sentinel.exists()
    assert snapshot(REPO_LOCAL) == repo_before


def test_cli_dir_wins_for_the_whole_cascade(monkeypatch, isolated, tmp_path):
    """--dir vale para authorize e session, não só para o ifs_auth."""
    state, sentinel = isolated
    chosen = tmp_path / "cli"
    chosen.mkdir()
    (chosen / "cookies.json").write_text(json.dumps({"TGC": "tgc-cli"}), encoding="utf-8")
    hops, fresh = _fake_network(monkeypatch)

    assert poc.cmd_authorize(argparse.Namespace(dir=str(chosen))) == 0
    assert poc.cmd_session(argparse.Namespace(dir=str(chosen), fragment=None)) == 0
    assert hops[0][1]["TGC"] == "tgc-cli"
    assert (chosen / "ifs_auth.jwt").read_text(encoding="utf-8").strip() == fresh
    assert not state.exists() and not sentinel.exists()


def test_login_and_watch_receive_the_state_dir(monkeypatch, isolated):
    state, _ = isolated
    seen = []
    monkeypatch.setattr(auth, "login", lambda folder, module=None, on_event=None:
                        seen.append(("login", str(folder))) or auth.Login("T", "F", True, None, None, 1, False))
    monkeypatch.setattr(auth, "authorize", lambda folder, on_event=None:
                        seen.append(("authorize", str(folder))) or auth.Autorizacao({"access_token": "AT-1"}, True))
    monkeypatch.setattr(auth, "complete_session", lambda folder, fragment=None, on_event=None:
                        auth.Sessao("P", "Papel", "N", "C", 3600, folder))
    import gerid_adapter.net as net_mod

    monkeypatch.setattr(net_mod, "wait_for_port", lambda **k: True)
    assert poc.cmd_watch(argparse.Namespace(timeout=1, interval=1, module=None)) == 0
    assert seen == [("login", str(state)), ("authorize", str(state))]
    assert (state / "session.lock").exists()


def test_cookies_and_debug_pages_use_the_given_folder(isolated, tmp_path, monkeypatch):
    state, sentinel = isolated
    page = Response("", 200, [("Set-Cookie", "TGC=x; Path=/")], b"<html></html>", "HTTP/1.1 200")
    folder = auth._folder(None)  # sem pasta explícita: GERID_STATE_DIR
    auth.save_cookies(folder, page.cookies())
    assert json.loads((state / "cookies.json").read_text(encoding="utf-8")) == {"TGC": "x"}
    assert auth.save_page(folder, "pagina", page) is False and not (state / "pagina.html").exists()
    monkeypatch.setenv("GERID_DEBUG_PAGES", "1")
    other = tmp_path / "outra"
    other.mkdir()
    assert auth.save_page(other, "pagina", page) is True
    assert (other / "pagina.html").exists() and not sentinel.exists()
    assert "TGC=<oculto>" in (other / "pagina.headers.txt").read_text(encoding="utf-8")


def test_load_token_default_follows_the_variable(isolated):
    state, _ = isolated
    state.mkdir()
    (state / "ifs_auth.jwt").write_text("abc\n", encoding="utf-8")
    assert api_mod.load_token() == "abc"
