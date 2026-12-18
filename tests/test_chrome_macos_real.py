"""Chrome de verdade no macOS, em cada modo de ``INSS_CHROME_MAC``: sobe, executa JavaScript,
timers vivos, encerra limpo; o modo ``discreto`` (padrão) também não muda o app da frente.

Só roda no macOS com o Google Chrome instalado (o runner `macos-latest` do GitHub Actions tem).
A página vem de um servidor HTTP local: nada de portal do INSS, Google ou internet.
As medições saem no resumo de avisos do pytest (e no resumo do job, no GitHub Actions).

Ressalvas do runner: o app da frente inicial é ``UserNotificationCenter``/``Finder`` (não há
usuário) e o Chrome do Homebrew Cask vem com ``com.apple.quarantine`` nunca aprovado; por isso
o ``open`` (modos ``oculto``/``fundo``) fica pendurado (sem a quarentena, devolve em menos de
1 s: medido). Esses modos são medidos
numa cópia sem quarentena, como num Mac em que o Chrome já foi aberto uma vez.
"""

import http.server
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import warnings
from pathlib import Path

import pytest

from gerid_adapter import recaptcha

pytestmark = pytest.mark.skipif(sys.platform != "darwin", reason="Chrome sem foco é assunto do macOS")

PAGE = b"""<!doctype html><html><head><title>gerid-teste-local</title></head><body>
<script>
window.ticks = 0;
setInterval(() => { window.ticks++; }, 100);
window.frames_ = 0;
(function frame() { window.frames_++; requestAnimationFrame(frame); })();
</script></body></html>"""


class MedicaoChromeMac(UserWarning):
    """Medição do Chrome no macOS (resultado, não defeito)."""


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, *args):
        pass


@pytest.fixture
def local_page():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/"
    finally:
        server.shutdown()
        server.server_close()


def _front_app():
    """Nome do aplicativo em primeiro plano (`lsappinfo`, sem permissão de acessibilidade), ou None."""
    try:
        asn = subprocess.run(["lsappinfo", "front"], capture_output=True, text=True, timeout=5).stdout.strip()
        if not asn.startswith("ASN:"):
            return None
        info = subprocess.run(["lsappinfo", "info", "-only", "name", asn],
                              capture_output=True, text=True, timeout=5).stdout
        match = re.search(r'"(?:LSDisplayName|name)"="([^"]*)"', info)
        return match.group(1) if match else None
    except Exception:
        return None


def _chrome_visible():
    """O Chrome aparece na lista de apps visíveis? (no runner, o único Chrome é o do teste)"""
    try:
        listing = subprocess.run(["lsappinfo", "visibleProcessList"],
                                 capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return None
    return "Google Chrome" in listing if listing.strip() else None


def _report(line):
    warnings.warn(line, MedicaoChromeMac, stacklevel=2)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as out:
            out.write(f"- {line}\n")


def _quarantined(path):
    try:
        return "com.apple.quarantine" in subprocess.run(
            ["xattr", str(path)], capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return False


@pytest.fixture(scope="module")
def chrome_aprovado():
    """Chrome cujo ``.app`` o LaunchServices abre sem o diálogo do Gatekeeper.

    No runner o pacote vem com ``com.apple.quarantine`` (Homebrew Cask) e o ``open`` fica
    pendurado (medido: mais de 30 s, sem processo do Chrome). Uma cópia sem a quarentena
    equivale ao Mac de um usuário que já abriu o Chrome.
    """
    try:
        chrome = recaptcha.chrome_executable()
    except recaptcha.ChromeNotFound:
        pytest.skip("Google Chrome não instalado")
    bundle = recaptcha._app_bundle(chrome)
    if bundle is None or not _quarantined(bundle):
        yield chrome, False
        return
    root = tempfile.mkdtemp(prefix="gerid-teste-app-")
    copy = os.path.join(root, bundle.name)
    try:
        subprocess.run(["ditto", str(bundle), copy], check=True, timeout=300)
        subprocess.run(["xattr", "-dr", "com.apple.quarantine", copy], check=True, timeout=120)
        yield os.path.join(copy, "Contents", "MacOS", Path(chrome).name), True
    finally:
        shutil.rmtree(root, ignore_errors=True)


# Modo silencioso: o critério inteiro (app da frente, timers >= 80%, JavaScript) é exigido.
SILENCIOSOS = {"discreto"}


@pytest.mark.parametrize("mode", ["discreto", "oculto", "fundo", "normal"])
def test_chrome_real_no_mac(monkeypatch, local_page, chrome_aprovado, mode):
    from playwright.sync_api import sync_playwright

    try:
        chrome = recaptcha.chrome_executable()
    except recaptcha.ChromeNotFound:
        pytest.skip("Google Chrome não instalado")
    measured = {}
    if mode in ("oculto", "fundo"):
        chrome, copied = chrome_aprovado
        measured["copia_sem_quarentena"] = copied
    monkeypatch.setenv("INSS_CHROME_MAC", mode)
    monkeypatch.setattr(recaptcha, "_PERSISTENT", {"process": None, "port": None, "profile": None, "atexit": True})

    front_before = _front_app()
    started = time.monotonic()
    port = None
    handle = profile = None
    try:
        port = recaptcha._persistent_port(chrome)
        handle, profile = recaptcha._PERSISTENT["process"], recaptcha._PERSISTENT["profile"]
        measured["subida_s"] = round(time.monotonic() - started, 1)
        quiet = mode in SILENCIOSOS
        assert isinstance(handle, recaptcha._ChromeMac) is (mode in ("oculto", "fundo"))
        # (a) porta CDP de pé e JavaScript rodando numa página local
        assert recaptcha._cdp_alive(port)
        front_after_launch = _front_app()
        playwright = sync_playwright().start()
        try:
            browser = playwright.chromium.connect_over_cdp(f"http://127.0.0.1:{port}", timeout=30000)
            context = browser.contexts[0]
            page = recaptcha._new_page(browser, context)
            page.goto(local_page, wait_until="domcontentloaded", timeout=30000)
            assert page.evaluate("() => 6 * 7") == 42
            # (b) timers: um setInterval de 100 ms contado contra o relógio da página
            page.wait_for_function("() => window.ticks > 0", timeout=10000)
            t0, ms0, f0 = page.evaluate("() => [window.ticks, performance.now(), window.frames_]")
            time.sleep(4)
            t1, ms1, f1 = page.evaluate("() => [window.ticks, performance.now(), window.frames_]")
            expected = (ms1 - ms0) / 100
            measured["timers"] = f"{t1 - t0}/{expected:.0f} ({(t1 - t0) / expected:.0%})"
            measured["raf_quadros_4s"] = f1 - f0
            measured["visibilityState"] = page.evaluate("() => document.visibilityState")
            measured["hasFocus"] = page.evaluate("() => document.hasFocus()")
            measured["janela_xy"] = page.evaluate("() => [window.screenX, window.screenY]")
            measured["paginas_abertas"] = len(context.pages)
        finally:
            playwright.stop()
        front_after = _front_app()
        measured["frente_antes/apos_subir/apos_uso"] = f"{front_before}/{front_after_launch}/{front_after}"
        measured["chrome_na_lista_de_visiveis"] = _chrome_visible()
        measured["chrome_veio_para_a_frente"] = "Chrome" in f"{front_after_launch}{front_after}"
        # timers a pelo menos ~80% do esperado, em todos os modos
        assert (t1 - t0) >= 0.8 * expected, f"timers estrangulados com o app {mode}: {measured}"
        if quiet:
            # (c) o app da frente não mudou
            if front_before is not None and front_after is not None:
                assert front_after_launch == front_before and front_after == front_before, measured
                assert "Chrome" not in (front_after or "")
            else:
                measured["frente"] = "lsappinfo indisponível no runner: asserção pulada"
    finally:
        user_data_dir = handle.user_data_dir if isinstance(handle, recaptcha._ChromeMac) else (
            str(profile.resolve()) if profile else None)
        recaptcha._close_persistent()
        _report(f"INSS_CHROME_MAC={mode}: {measured}")
    # (d) encerramento: nenhum processo com aquele perfil e a pasta apagada
    deadline = time.monotonic() + 10
    while recaptcha._pids_with_profile(user_data_dir) and time.monotonic() < deadline:
        time.sleep(0.2)
    assert recaptcha._pids_with_profile(user_data_dir) == []
    assert not profile.exists()
    assert not recaptcha._cdp_alive(port)
