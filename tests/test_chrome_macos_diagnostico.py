"""Diagnóstico do Chrome no macOS: como cada forma de subir o Chrome se comporta no runner.

Só roda no macOS com o Google Chrome instalado. Não reprova: mede e registra (avisos
``MedicaoChromeMac`` e resumo do job no GitHub Actions). Cada variante usa um perfil temporário
``gerid-mint-*`` próprio e uma página de um servidor HTTP local: nada de INSS, Google ou internet.
"""

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

import pytest

from gerid_adapter import recaptcha
from tests.test_chrome_macos_real import MedicaoChromeMac, _front_app, local_page  # noqa: F401

pytestmark = pytest.mark.skipif(sys.platform != "darwin", reason="diagnóstico do macOS")


def _report(title, data):
    import warnings

    line = f"{title}: {json.dumps(data, ensure_ascii=False, default=str)}"
    warnings.warn(line, MedicaoChromeMac, stacklevel=2)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as out:
            out.write(f"\n#### {title}\n```\n{json.dumps(data, ensure_ascii=False, indent=1, default=str)}\n```\n")


def _run(cmd, timeout=10):
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {"rc": done.returncode, "out": done.stdout[-1500:], "err": done.stderr[-1500:]}
    except Exception as error:
        return {"erro": f"{type(error).__name__}: {error}"[:300]}


def _chrome_ps():
    """Processos com Chrome/LaunchServices/quarentena no nome (argumentos cortados)."""
    listing = _run(["ps", "-axww", "-o", "pid=,ppid=,command="]).get("out", "")
    keep = ("Google Chrome", "CoreServicesUIAgent", "XprotectService", "syspolicyd", "open ")
    rows = [line.strip()[:260] for line in listing.splitlines() if any(k in line for k in keep)]
    return rows[:20]


def _profile_pids(profile):
    """PIDs do perfil, escrito como veio ou resolvido (/var → /private/var)."""
    return sorted({*recaptcha._pids_with_profile(str(profile)),
                   *recaptcha._pids_with_profile(str(profile.resolve()))})


def _kill_profile(profile):
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for pid in _profile_pids(profile):
            try:
                os.kill(pid, sig)
            except OSError:
                pass
        deadline = time.monotonic() + 5
        while _profile_pids(profile) and time.monotonic() < deadline:
            time.sleep(0.2)


def _wait_port(port, timeout):
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        if recaptcha._cdp_alive(port):
            return round(time.monotonic() - start, 1)
        time.sleep(0.3)
    return None


def _measure_page(page, local):
    page.goto(local, wait_until="domcontentloaded", timeout=20000)
    out = {"js": page.evaluate("() => 6 * 7") == 42}
    page.wait_for_function("() => window.ticks > 0", timeout=10000)
    t0, ms0 = page.evaluate("() => [window.ticks, performance.now()]")
    time.sleep(3)
    t1, ms1 = page.evaluate("() => [window.ticks, performance.now()]")
    expected = (ms1 - ms0) / 100
    out["timers"] = f"{t1 - t0}/{expected:.0f} ({(t1 - t0) / expected:.0%})"
    out["visibilityState"] = page.evaluate("() => document.visibilityState")
    out["hasFocus"] = page.evaluate("() => document.hasFocus()")
    out["janela_xy"] = page.evaluate("() => [window.screenX, window.screenY, window.outerWidth]")
    return out


def _page_over_cdp(playwright, port, background_target):
    browser = playwright.chromium.connect_over_cdp(f"http://127.0.0.1:{port}", timeout=20000)
    context = browser.contexts[0] if browser.contexts else None
    pages = list(context.pages) if context else []
    blank = next((p for p in pages if p.url in ("about:blank", "")), None)
    if blank is not None and not background_target:
        return browser, blank, "reusou about:blank"
    session = browser.new_browser_cdp_session()
    reply = session.send("Target.createTarget", {"url": "about:blank", "background": True})
    session.detach()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        for ctx in browser.contexts:
            for page in ctx.pages:
                if page.url in ("about:blank", "") and page is not blank:
                    return browser, page, f"createTarget background ({reply.get('targetId', '?')[:8]})"
        time.sleep(0.2)
    raise RuntimeError("createTarget não apareceu como página")


def _base_cmd(chrome, port, profile, *, startup_window=True, extra=()):
    cmd = recaptcha.chrome_cmd(chrome, port, profile, headless=False)
    cmd = [c for c in cmd if not (c == "about:blank" and not startup_window)]
    return cmd[:1] + list(extra) + cmd[1:]


OPEN_VARIANTS = {
    "open -n -g -j -a <cópia sem quarentena>": lambda b: ["-n", "-g", "-j", "-a", b],
    "open -n -g -a <cópia sem quarentena>": lambda b: ["-n", "-g", "-a", b],
}


@pytest.fixture(scope="module")
def chrome():
    try:
        return recaptcha.chrome_executable()
    except recaptcha.ChromeNotFound:
        pytest.skip("Google Chrome não instalado")


@pytest.fixture(scope="module")
def chrome_sem_quarentena(chrome):
    """Cópia do Chrome.app sem ``com.apple.quarantine`` (``xattr -dr``), como num Mac já aprovado."""
    bundle = recaptcha._app_bundle(chrome)
    root = tempfile.mkdtemp(prefix="gerid-diag-app-")
    copy = os.path.join(root, bundle.name)
    started = time.monotonic()
    done = _run(["ditto", str(bundle), copy], timeout=300)
    cleared = _run(["xattr", "-dr", "com.apple.quarantine", copy], timeout=120)
    info = {"ditto": done, "xattr_dr": cleared, "s": round(time.monotonic() - started, 1),
            "xattr": _run(["xattr", "-l", copy]), "spctl": _run(["spctl", "-a", "-vv", copy], timeout=60),
            "lsregister": _run(["/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices"
                                ".framework/Support/lsregister", "-f", copy], timeout=60)}
    _report("cópia sem quarentena", info)
    try:
        yield copy
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_diagnostico_ambiente(chrome):
    bundle = str(recaptcha._app_bundle(chrome))
    _report("ambiente", {
        "chrome": chrome,
        "versao": _run([chrome, "--version"], timeout=20),
        "xattr": _run(["xattr", "-l", bundle]),
        "spctl": _run(["spctl", "-a", "-vv", bundle], timeout=30),
        "lsappinfo_front": _front_app(),
        "sw_vers": _run(["sw_vers"]),
    })


@pytest.mark.parametrize("variant", list(OPEN_VARIANTS))
def test_diagnostico_open_sem_quarentena(chrome_sem_quarentena, local_page, variant):  # noqa: F811
    from playwright.sync_api import sync_playwright

    binary = os.path.join(chrome_sem_quarentena, "Contents", "MacOS", "Google Chrome")
    profile = recaptcha._stage_fresh()
    port = recaptcha._free_port()
    cmd = _base_cmd(binary, port, profile)
    open_cmd = ["open", *OPEN_VARIANTS[variant](chrome_sem_quarentena), "--args", *cmd[1:]]
    data = {"frente_antes": _front_app()}
    opener = subprocess.Popen(open_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    started = time.monotonic()
    try:
        out, err = opener.communicate(timeout=30)
        data["open"] = {"rc": opener.returncode, "s": round(time.monotonic() - started, 1),
                        "out": out[-800:], "err": err[-800:]}
    except subprocess.TimeoutExpired:
        data["open"] = {"rc": None, "s": ">30 (não devolveu)"}
    try:
        data["porta_s"] = _wait_port(port, 25)
        data["frente_apos_subir"] = _front_app()
        data["pids_do_perfil"] = len(_profile_pids(profile))
        if data["porta_s"] is not None:
            playwright = sync_playwright().start()
            try:
                _browser, page, how = _page_over_cdp(playwright, port, background_target=False)
                data["aba"] = how
                data.update(_measure_page(page, local_page))
            except Exception as error:
                data["erro_pagina"] = f"{type(error).__name__}: {error}"[:300]
            finally:
                playwright.stop()
            data["frente_apos_uso"] = _front_app()
        else:
            data["ps"] = _chrome_ps()
    finally:
        if opener.poll() is None:
            opener.kill()
            opener.communicate()
        if data.get("porta_s") is not None:
            recaptcha._cdp_browser_close(port)
        _kill_profile(profile)
        data["restou"] = len(_profile_pids(profile))
        shutil.rmtree(profile, ignore_errors=True)
        _report(f"variante {variant}", data)


@pytest.mark.parametrize("occlusion_off", [True, False])
def test_diagnostico_discreto_coberto(chrome, local_page, occlusion_off):  # noqa: F811
    """Janela do discreto coberta por outra janela grande: os timers e a visibilidade aguentam?"""
    from playwright.sync_api import sync_playwright

    profile, cover_profile = recaptcha._stage_fresh(), recaptcha._stage_fresh()
    port, cover_port = recaptcha._free_port(), recaptcha._free_port()
    extra = ["--no-startup-window"] + (["--disable-features=MacWebContentsOcclusion"] if occlusion_off else [])
    cmd = _base_cmd(chrome, port, profile, startup_window=False, extra=extra)
    data = {"oclusao_desligada": occlusion_off}
    process = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cover = None
    try:
        data["porta_s"] = _wait_port(port, 25)
        data["createTarget"] = bool(recaptcha._cdp_call(port, "Target.createTarget",
                                                       {"url": "about:blank", "background": True}, timeout=10))
        playwright = sync_playwright().start()
        try:
            _browser, page, how = _page_over_cdp(playwright, port, background_target=False)
            data["aba"] = how
            data["descoberta"] = _measure_page(page, local_page)
            cover_cmd = [chrome, f"--remote-debugging-port={cover_port}", f"--user-data-dir={cover_profile.resolve()}",
                         "--no-first-run", "--no-default-browser-check", "--window-position=0,0",
                         "--window-size=3000,2000", "about:blank"]
            cover = subprocess.Popen(cover_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            _wait_port(cover_port, 25)
            time.sleep(2)
            data["frente_com_capa"] = _front_app()
            t0, ms0 = page.evaluate("() => [window.ticks, performance.now()]")
            time.sleep(4)
            t1, ms1 = page.evaluate("() => [window.ticks, performance.now()]")
            expected = (ms1 - ms0) / 100
            data["coberta"] = {"timers": f"{t1 - t0}/{expected:.0f} ({(t1 - t0) / expected:.0%})",
                               "visibilityState": page.evaluate("() => document.visibilityState"),
                               "hasFocus": page.evaluate("() => document.hasFocus()")}
        except Exception as error:
            data["erro"] = f"{type(error).__name__}: {error}"[:300]
        finally:
            playwright.stop()
    finally:
        recaptcha._cdp_browser_close(port)
        if cover is not None:
            recaptcha._cdp_browser_close(cover_port)
        for proc in (process, cover):
            if proc is not None:
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        for prof in (profile, cover_profile):
            _kill_profile(prof)
            shutil.rmtree(prof, ignore_errors=True)
        _report(f"discreto coberto (oclusão {'desligada' if occlusion_off else 'ligada'})", data)
