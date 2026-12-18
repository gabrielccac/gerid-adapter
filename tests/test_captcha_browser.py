"""Navegador do captcha: Chrome ausente vira causa visível, não três tentativas mudas."""

import argparse
import asyncio
from pathlib import Path

import pytest

from gerid_adapter import auth
from gerid_adapter import mcp_server as mcp
from gerid_adapter import poc
from gerid_adapter import recaptcha
from gerid_adapter.api import ApiError
from tests.test_ensure import FakeHardware, fake_hardware

MISSING = "Google Chrome não encontrado; " + recaptcha.CHROME_HELP


def rejected(message="POST x falhou (400): Erro de validação do reCAPTCHA."):
    error = ApiError(message)
    error.status = 400
    return error


def test_missing_chrome_is_tried_once_and_every_cause_is_reported(monkeypatch, tmp_path):
    """Produção (Mac sem Chrome): o usuário via só o 400 do cloak. Agora vê as duas causas."""
    monkeypatch.delenv("INSS_BROWSER", raising=False)
    used = []

    def mint(state_dir, backend=None):
        used.append(backend)
        if backend == "cdp-headed":
            raise recaptcha.ChromeNotFound(MISSING)
        return f"RC-{backend}"

    def call(token):
        raise rejected()

    monkeypatch.setattr(mcp, "_mint", mint)
    with pytest.raises(ApiError) as caught:
        mcp._with_fresh_captcha(call, tmp_path)
    message = str(caught.value)
    assert used == ["cdp-headed", "cloak"]  # Chrome ausente: uma tentativa, não três
    assert message.count("cdp-headed:") == 1 and message.count("cloak:") == 1
    assert "Google Chrome não encontrado" in message and "INSS_CHROME_PATH" in message
    assert "Erro de validação do reCAPTCHA" in message
    assert caught.value.status == 400


def test_failure_reaches_the_agent_sanitized(monkeypatch, tmp_path):
    from mcp.server.mcpserver.exceptions import ToolError

    monkeypatch.delenv("INSS_BROWSER", raising=False)

    def mint(state_dir, backend=None):
        if backend == "cdp-headed":
            raise recaptcha.ChromeNotFound(MISSING)
        raise RuntimeError("Mint do captcha falhou (Error): https://x.test/a access_token=AT-1")

    monkeypatch.setattr(mcp, "_mint", mint)
    with pytest.raises(ToolError) as caught:
        asyncio.run(mcp._call(lambda: mcp._with_fresh_captcha(lambda t: t, tmp_path), "gerid_list_notifications"))
    text = str(caught.value)
    assert "cdp-headed: Google Chrome não encontrado" in text and "| cloak: Mint do captcha falhou" in text
    assert "AT-1" not in text and "x.test" not in text


def test_repeated_rejection_on_one_browser_is_reported_once(monkeypatch, tmp_path):
    monkeypatch.setenv("INSS_BROWSER", "cdp-headed")
    used = []
    monkeypatch.setattr(mcp, "_mint", lambda state_dir, backend=None: used.append(backend) or "RC")

    def call(token):
        raise rejected()

    with pytest.raises(ApiError) as caught:
        mcp._with_fresh_captcha(call, tmp_path)
    assert used == ["cdp-headed"] * 3  # nota baixa é aleatória: essa sim merece repetir
    assert str(caught.value).count("cdp-headed:") == 1


def test_mint_does_not_bury_missing_chrome(monkeypatch):
    def boom(*args, **kwargs):
        raise recaptcha.ChromeNotFound(MISSING)

    monkeypatch.setattr(recaptcha, "mint_cdp_persistent", boom)
    with pytest.raises(recaptcha.ChromeNotFound, match="INSS_CHROME_PATH"):
        recaptcha.mint({}, backend_name="cdp-headed")


def test_persistent_chrome_fails_before_creating_a_profile(monkeypatch):
    monkeypatch.setattr(recaptcha, "chrome_executable", lambda configured=None: (_ for _ in ()).throw(
        recaptcha.ChromeNotFound(MISSING)))
    monkeypatch.setattr(recaptcha, "_stage_fresh", lambda: pytest.fail("não deve criar perfil sem Chrome"))
    monkeypatch.setitem(recaptcha._PERSISTENT, "process", None)
    with pytest.raises(recaptcha.ChromeNotFound):
        recaptcha._persistent_port()


def test_chrome_missing_message_says_how_to_fix(monkeypatch, tmp_path):
    monkeypatch.delenv("INSS_CHROME_PATH", raising=False)
    monkeypatch.setattr(recaptcha, "_chrome_candidates", lambda: [])
    with pytest.raises(recaptcha.ChromeNotFound) as caught:
        recaptcha.chrome_executable()
    assert "instale o Google Chrome" in str(caught.value) and "INSS_CHROME_PATH" in str(caught.value)
    wrong = tmp_path / "nao-existe" / "chrome"
    monkeypatch.setenv("INSS_CHROME_PATH", str(wrong))
    with pytest.raises(recaptcha.ChromeNotFound) as caught:
        recaptcha.chrome_executable()
    assert "INSS_CHROME_PATH" in str(caught.value) and str(wrong) not in str(caught.value)


def test_wrong_configured_path_still_finds_installed_chrome(monkeypatch, tmp_path):
    installed = tmp_path / "chrome"
    installed.write_bytes(b"x")
    monkeypatch.setenv("INSS_CHROME_PATH", str(tmp_path / "errado"))
    monkeypatch.setattr(recaptcha, "_chrome_candidates", lambda: [str(installed)])
    assert recaptcha.chrome_executable() == str(installed)


def test_mac_user_applications_folder(monkeypatch, tmp_path):
    monkeypatch.setattr(recaptcha.sys, "platform", "darwin")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    expected = str(tmp_path / "Applications" / "Google Chrome.app" / "Contents" / "MacOS" / "Google Chrome")
    assert expected in recaptcha._chrome_candidates()
    assert "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" in recaptcha._chrome_candidates()


def test_windows_per_user_install(monkeypatch, tmp_path):
    monkeypatch.setattr(recaptcha.sys, "platform", "win32")
    monkeypatch.setenv("PROGRAMFILES", str(tmp_path / "pf"))
    monkeypatch.setenv("PROGRAMFILES(X86)", str(tmp_path / "pf86"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    monkeypatch.delenv("INSS_CHROME_PATH", raising=False)
    target = Path(tmp_path / "local") / r"Google\Chrome\Application\chrome.exe"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(b"x")
    assert str(target) in recaptcha._chrome_candidates()
    assert recaptcha.chrome_executable() == str(target)


def test_linux_uses_path_lookup(monkeypatch, tmp_path):
    monkeypatch.setattr(recaptcha.sys, "platform", "linux")
    fake = str(tmp_path / "chromium-browser")
    monkeypatch.setattr(recaptcha.shutil, "which", lambda name: fake if name == "chromium-browser" else None)
    candidates = recaptcha._chrome_candidates()
    assert fake in candidates and "/usr/bin/google-chrome-stable" in candidates


def test_chrome_state_for_diagnosis(monkeypatch, tmp_path):
    binary = tmp_path / "chrome"
    binary.write_bytes(b"x")
    monkeypatch.setenv("INSS_CHROME_PATH", str(binary))
    assert recaptcha.chrome_state() == f"ok ({binary})"
    monkeypatch.delenv("INSS_CHROME_PATH")
    monkeypatch.setattr(recaptcha, "_chrome_candidates", lambda: [])
    state = recaptcha.chrome_state()
    assert state.startswith("ausente") and "notificações" in state and "busca" in state


def test_cli_default_browser_follows_environment(monkeypatch):
    monkeypatch.delenv("INSS_BROWSER", raising=False)
    assert recaptcha.backend() == "cloak"
    monkeypatch.setenv("INSS_BROWSER", "cdp-headed")
    assert recaptcha.backend() == "cdp-headed"


NET_OK = {"tcp_443": "ok (0.05s)", "tcp_8443": "ok (0.05s)", "egress_ip": "1.2.3.4", "veredito": "rede ok"}


def test_mcp_diagnose_flags_missing_chrome(monkeypatch):
    monkeypatch.setattr(auth, "diagnose", lambda module=None: auth.Diagnostico.de_dict({
        "token": "T (série 1)", "pin": "ok (no cofre)", "totp": "ok (no cofre)",
        "navegador": "ausente (Google Chrome não encontrado). As consultas com captcha (notificações e busca) dependem dele"}))
    monkeypatch.setattr("gerid_adapter.net.gerid_status", lambda: NET_OK)
    result = mcp.do_diagnose()
    assert [item["item"] for item in result["problemas"]] == ["navegador do captcha"]
    assert "notificações" in result["problemas"][0]["estado"]


def test_mcp_diagnose_chrome_ok_is_not_a_problem(monkeypatch):
    monkeypatch.setattr(auth, "diagnose", lambda module=None: auth.Diagnostico.de_dict({
        "token": "T (série 1)", "pin": "ok (no cofre)", "totp": "ok (no cofre)", "navegador": "ok (/x/chrome)"}))
    monkeypatch.setattr("gerid_adapter.net.gerid_status", lambda: NET_OK)
    result = mcp.do_diagnose()
    assert result["problemas"] == [] and result["navegador"] == "ok (/x/chrome)"


def test_cli_diagnose_reports_browser_without_changing_exit_code(monkeypatch, capsys):
    """Decisão conservadora: reporta sempre; o código de saída segue sendo "dá para logar?"."""
    fake_hardware(monkeypatch, FakeHardware())
    monkeypatch.setattr("gerid_adapter.net.gerid_status", lambda: NET_OK)
    monkeypatch.setattr(recaptcha, "_chrome_candidates", lambda: [])
    monkeypatch.delenv("INSS_CHROME_PATH", raising=False)
    state = poc.diagnose()
    assert state["navegador"].startswith("ausente")
    assert poc.cmd_diagnose(argparse.Namespace()) == 0
    assert "Navegador do captcha: ausente" in capsys.readouterr().out


def test_diagnose_reports_browser_even_without_token(monkeypatch):
    fake_hardware(monkeypatch, RuntimeError("Nenhum token conectado."))
    monkeypatch.setattr(recaptcha, "_chrome_candidates", lambda: [])
    monkeypatch.delenv("INSS_CHROME_PATH", raising=False)
    assert poc.diagnose()["navegador"].startswith("ausente")
