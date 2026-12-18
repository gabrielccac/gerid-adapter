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
    "open -n -g -j -a <app>": lambda b: ["-n", "-g", "-j", "-a", b],
    "open -n -g -a <app>": lambda b: ["-n", "-g", "-a", b],
    "open -n -g -j -F -a <app>": lambda b: ["-n", "-g", "-j", "-F", "-a", b],
    "open -g -j -a <app> (sem -n)": lambda b: ["-g", "-j", "-a", b],
    "open -n -g -j -a 'Google Chrome' (nome)": lambda b: ["-n", "-g", "-j", "-a", "Google Chrome"],
    "open -n -g -j -b com.google.Chrome": lambda b: ["-n", "-g", "-j", "-b", "com.google.Chrome"],
}


@pytest.fixture(scope="module")
def chrome():
    try:
        return recaptcha.chrome_executable()
    except recaptcha.ChromeNotFound:
        pytest.skip("Google Chrome não instalado")


def test_diagnostico_ambiente(chrome):
    bundle = str(recaptcha._app_bundle(chrome))
    _report("ambiente", {
        "chrome": chrome,
        "versao": _run([chrome, "--version"], timeout=20),
        "xattr": _run(["xattr", "-l", bundle]),
        "spctl": _run(["spctl", "-a", "-vv", bundle], timeout=30),
        "lsappinfo_front": _front_app(),
        "sw_vers": _run(["sw_vers"]),
        "launchctl_managername": _run(["launchctl", "managername"]),
        "whoami/console": [_run(["whoami"]).get("out"), _run(["stat", "-f", "%Su", "/dev/console"]).get("out")],
        "ps": _chrome_ps(),
    })


@pytest.mark.parametrize("variant", list(OPEN_VARIANTS))
def test_diagnostico_open(chrome, local_page, variant):  # noqa: F811
    from playwright.sync_api import sync_playwright

    bundle = str(recaptcha._app_bundle(chrome))
    profile = recaptcha._stage_fresh()
    port = recaptcha._free_port()
    logs = tempfile.mkdtemp(prefix="gerid-diag-")
    out_path, err_path = os.path.join(logs, "out.txt"), os.path.join(logs, "err.txt")
    cmd = _base_cmd(chrome, port, profile)
    open_cmd = ["open", *OPEN_VARIANTS[variant](bundle), "--stdout", out_path, "--stderr", err_path,
                "--args", *cmd[1:]]
    data = {"frente_antes": _front_app()}
    opener = subprocess.Popen(open_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    started = time.monotonic()
    try:
        out, err = opener.communicate(timeout=20)
        data["open"] = {"rc": opener.returncode, "s": round(time.monotonic() - started, 1),
                        "out": out[-800:], "err": err[-800:]}
    except subprocess.TimeoutExpired:
        data["open"] = {"rc": None, "s": ">20 (não devolveu)"}
    try:
        data["porta_s"] = _wait_port(port, 25)
        data["frente_apos_subir"] = _front_app()
        data["pids_do_perfil"] = len(_profile_pids(profile))
        data["ps"] = _chrome_ps()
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
    finally:
        if opener.poll() is None:
            opener.kill()
            out, err = opener.communicate()
            data["open_saida_ao_matar"] = {"out": out[-800:], "err": err[-800:]}
        for name, path in (("chrome_stdout", out_path), ("chrome_stderr", err_path)):
            try:
                with open(path, encoding="utf-8", errors="replace") as handle:
                    data[name] = handle.read()[-1200:]
            except OSError:
                data[name] = None
        if data.get("porta_s") is not None:
            recaptcha._cdp_browser_close(port)
        _kill_profile(profile)
        data["restou"] = len(_profile_pids(profile))
        shutil.rmtree(profile, ignore_errors=True)
        shutil.rmtree(logs, ignore_errors=True)
        _report(f"variante {variant}", data)


POPEN_VARIANTS = {
    "popen normal (como hoje)": {},
    "popen --no-startup-window + createTarget bg": {"startup_window": False, "extra": ["--no-startup-window"],
                                                    "bg": True},
    "popen --silent-launch + createTarget bg": {"startup_window": False, "extra": ["--silent-launch"], "bg": True},
    "popen --start-minimized": {"extra": ["--start-minimized"]},
    "popen MacWebContentsOcclusion off + createTarget bg": {
        "startup_window": False, "extra": ["--no-startup-window", "--disable-features=MacWebContentsOcclusion"],
        "bg": True},
}


@pytest.mark.parametrize("variant", list(POPEN_VARIANTS))
def test_diagnostico_popen(chrome, local_page, variant):  # noqa: F811
    from playwright.sync_api import sync_playwright

    spec = POPEN_VARIANTS[variant]
    profile = recaptcha._stage_fresh()
    port = recaptcha._free_port()
    cmd = _base_cmd(chrome, port, profile, startup_window=spec.get("startup_window", True),
                    extra=spec.get("extra", ()))
    data = {"frente_antes": _front_app()}
    process = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        data["porta_s"] = _wait_port(port, 25)
        time.sleep(1)
        data["frente_apos_subir"] = _front_app()
        if data["porta_s"] is not None:
            playwright = sync_playwright().start()
            try:
                _browser, page, how = _page_over_cdp(playwright, port, background_target=spec.get("bg", False))
                data["aba"] = how
                data["frente_apos_aba"] = _front_app()
                data.update(_measure_page(page, local_page))
            except Exception as error:
                data["erro_pagina"] = f"{type(error).__name__}: {error}"[:300]
            finally:
                playwright.stop()
            data["frente_apos_uso"] = _front_app()
    finally:
        if data.get("porta_s") is not None:
            recaptcha._cdp_browser_close(port)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
        try:
            data["chrome_stderr"] = (process.stderr.read() if process.stderr else "")[-800:]
        except Exception:
            pass
        _kill_profile(profile)
        data["restou"] = len(_profile_pids(profile))
        shutil.rmtree(profile, ignore_errors=True)
        _report(f"variante {variant}", data)


PIPE_VARIANTS = {
    "playwright pipe persistente (about:blank)": {"persistent": True},
    "playwright pipe persistente + MacWebContentsOcclusion off": {
        "persistent": True, "args": ["--disable-features=MacWebContentsOcclusion"]},
    "playwright pipe launch + new_context (sem janela inicial)": {"persistent": False},
}


@pytest.mark.parametrize("variant", list(PIPE_VARIANTS))
def test_diagnostico_pipe(chrome, local_page, variant):  # noqa: F811
    from playwright.sync_api import sync_playwright

    spec = PIPE_VARIANTS[variant]
    profile = recaptcha._stage_fresh()
    args = ["--window-position=-32000,-32000", "--window-size=800,600", "--mute-audio",
            "--disable-background-timer-throttling", "--disable-backgrounding-occluded-windows",
            "--disable-renderer-backgrounding", *spec.get("args", [])]
    data = {"frente_antes": _front_app()}
    playwright = sync_playwright().start()
    started = time.monotonic()
    try:
        if spec["persistent"]:
            context = playwright.chromium.launch_persistent_context(
                str(profile), executable_path=chrome, headless=False, args=args, timeout=30000)
            data["subida_s"] = round(time.monotonic() - started, 1)
            data["frente_apos_subir"] = _front_app()
            page = context.pages[0] if context.pages else context.new_page()
            closer = context.close
        else:
            browser = playwright.chromium.launch(executable_path=chrome, headless=False, args=args, timeout=30000)
            data["subida_s"] = round(time.monotonic() - started, 1)
            data["frente_apos_subir"] = _front_app()
            page = browser.new_context().new_page()
            closer = browser.close
        data["frente_apos_aba"] = _front_app()
        data["args_chrome"] = [line[:400] for line in _chrome_ps() if "Google Chrome.app/Contents/MacOS" in line][:1]
        data.update(_measure_page(page, local_page))
        data["frente_apos_uso"] = _front_app()
        closer()
    except Exception as error:
        data["erro"] = f"{type(error).__name__}: {error}"[:400]
    finally:
        playwright.stop()
        _kill_profile(profile)
        data["restou"] = len(_profile_pids(profile))
        shutil.rmtree(profile, ignore_errors=True)
        _report(f"variante {variant}", data)
