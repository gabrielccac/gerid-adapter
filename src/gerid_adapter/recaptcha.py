"""Oráculo de `tokenReCAPTCHA`: minta o token dentro da página autenticada.

O mint roda na página autenticada do portal. Backends:

- ``cdp-headed``: o Google Chrome do sistema com a janela fora da tela,
  instância mantida aberta entre mints. É o padrão do MCP (com ``cloak`` como
  última reserva; ver ``mcp_server._attempts``). Exige o Chrome instalado.
- ``cloak``: o Chromium do cloakbrowser (baixado no primeiro uso). É o padrão
  da CLI ``gerid-poc api`` quando nem ``--browser`` nem ``INSS_BROWSER`` dizem outro.
- ``cdp``: o Chrome do sistema com uma cópia do perfil aquecido.

Uso típico (um token por chamada, válido por ~2 min)::

    state = read_state(state_dir() / "portal-session.json")
    token = mint(state, backend_name="cdp-headed")
    api.notifications(token)
"""

import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

from gerid_adapter.paths import state_dir

PORTAL = "https://atendimento.inss.gov.br"
TASKS_URL = PORTAL + "/tarefas"

# Key do anchor `recaptcha/enterprise` lida na página real do portal
# autenticado (não reutilizar chaves de terceiros: esta sai do nosso fluxo).
SITE_KEY = "6LfA-t8oAAAAAAMYMMHDthsSTek1eOYMwyjJcvoK"
# A ação usada pelo portal tanto em notificações quanto na busca de tarefas.
PORTAL_ACTION = "buscaRequerimentos"

# Seed fixa = identidade estável ("visitante recorrente") entre execuções.
FINGERPRINT_SEED = "424242"

DEFAULT_CDP_PORT = 9252

# O cloakbrowser baixa o próprio Chromium (centenas de MB) no primeiro launch e não
# tem trava: duas chamadas juntas baixariam em dobro. Um download por processo.
_CLOAK_BINARY_LOCK = threading.Lock()


def prepare_cloak():
    """Garante o Chromium do cloak no cache (~/.cloakbrowser), baixando se faltar. Devolve o caminho."""
    from cloakbrowser import ensure_binary

    with _CLOAK_BINARY_LOCK:
        return ensure_binary()


CHROME_HELP = "instale o Google Chrome ou defina INSS_CHROME_PATH com o caminho do executável"


class BrowserUnavailable(RuntimeError):
    """Falha determinística de ambiente: repetir o mesmo backend não adianta."""


class ChromeNotFound(BrowserUnavailable):
    """O Google Chrome (backends cdp e cdp-headed) não está instalado nem configurado."""


def __getattr__(name):
    # Compatibilidade: o perfil aquecido mora na pasta de estado efetiva (ver `paths.state_dir`).
    if name == "DEFAULT_CDP_PROFILE":
        return default_cdp_profile()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def default_cdp_profile():
    return state_dir() / "chrome-cdp-profile"


def site_key():
    return os.environ.get("INSS_RECAPTCHA_KEY") or SITE_KEY


def backend():
    """Backend de mint quando o chamador não escolhe: env INSS_BROWSER ou cloak.

    É o padrão de ``mint()`` e da CLI (``gerid-poc api --browser`` sem valor). O MCP
    não usa isto: tem fila própria, cdp-headed primeiro e cloak de reserva
    (ver ``mcp_server._attempts``).
    """
    return os.environ.get("INSS_BROWSER") or "cloak"


def _chrome_candidates():
    """Onde o Chrome costuma estar em cada sistema (sem os configurados)."""
    if sys.platform == "darwin":
        bundle = "Google Chrome.app/Contents/MacOS/Google Chrome"
        return ["/Applications/" + bundle, str(Path.home() / "Applications" / bundle)]
    if sys.platform == "win32":
        tail = r"Google\Chrome\Application\chrome.exe"
        roots = [os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMFILES(X86)"),
                 os.environ.get("LOCALAPPDATA"), r"C:\Program Files", r"C:\Program Files (x86)"]
        return [str(Path(root) / tail) for root in roots if root]
    found = [shutil.which(name) for name in
             ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser")]
    return ["/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium",
            "/usr/bin/chromium-browser", *found]


def chrome_executable(configured=None):
    """Chrome do usuário (backends cdp e cdp-headed); `ChromeNotFound` diz como resolver."""
    explicit = [configured, os.environ.get("INSS_CHROME_PATH")]
    for candidate in [*explicit, *_chrome_candidates()]:
        if candidate and Path(candidate).is_file():
            return candidate
    if any(explicit):
        raise ChromeNotFound(
            "Google Chrome não encontrado: o caminho configurado (INSS_CHROME_PATH) não existe "
            "e não há Chrome no local padrão; corrija o caminho ou instale o Google Chrome"
        )
    raise ChromeNotFound(f"Google Chrome não encontrado; {CHROME_HELP}")


def chrome_state():
    """Estado do navegador do captcha para o diagnóstico: "ok (<caminho>)" ou "ausente (...)"."""
    try:
        return f"ok ({chrome_executable()})"
    except ChromeNotFound as error:
        return (f"ausente ({error}). As consultas com captcha (notificações e busca de tarefas) "
                "dependem dele; as demais funcionam sem")


def chrome_cmd(chrome_path=None, port=DEFAULT_CDP_PORT, profile_dir=None, headless=False):
    """Linha de comando do Chrome CDP com perfil persistente (só o do usuário)."""
    profile = Path(profile_dir or default_cdp_profile())
    profile.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(profile, 0o700)  # o perfil guarda cookies/tokens: só o dono lê
    cmd = [
        chrome_executable(chrome_path),
        f"--remote-debugging-port={port}",
        f"--user-data-dir={profile.resolve()}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-component-update",
        "--disable-background-networking",
        "--disable-sync",
        "--disable-translate",
        "--disable-default-apps",
    ]
    if headless:
        # Headless só passa no captcha com o perfil já aquecido (histórico/score);
        # perfil frio costuma levar 400 na primeira vez (o retry cobre isso).
        cmd[1:1] = ["--headless=new", "--disable-gpu"]
    else:
        # Headed passa no captcha; a janela fica fora da tela (seamless) e o mint
        # usa perfil fresco: validado que o score headed não depende do histórico,
        # então sem cópia de perfil, sem imagens e com extras desligados (leve).
        # Anti-throttling: a instância é persistente e a janela oclusa não pode
        # adormecer os timers do grecaptcha entre mints.
        cmd[1:1] = ["--window-position=-32000,-32000", "--window-size=800,600",
                    "--blink-settings=imagesEnabled=false", "--mute-audio",
                    "--disable-default-apps", "--disable-translate",
                    "--metrics-recording-only",
                    "--disable-background-timer-throttling",
                    "--disable-backgrounding-occluded-windows",
                    "--disable-renderer-backgrounding"]
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        # VPS/container roda como root: o Chrome se recusa a subir sem --no-sandbox.
        cmd.append("--no-sandbox")
    return cmd + ["about:blank"]


def _init_script(state):
    # A aba persistente pode recarregar depois de receber uma sessão mais nova.
    return (
        "try{if(window===window.top && location.origin===%s"
        " && !sessionStorage.getItem('gerid-adapter-state-seeded')){"
        "const S=%s;for(const k in S){localStorage.setItem(k,S[k]);}"
        "sessionStorage.setItem('gerid-adapter-state-seeded','1');}}catch(e){}"
        % (__import__("json").dumps(PORTAL), __import__("json").dumps(state))
    )


def _execute_token(page, key, action):
    try:
        title = page.title() or ""
    except Exception:
        title = ""
    if "login" in title.lower():
        # A URL fica em /tarefas mas o conteúdo é o login do CAS: sessão morta
        # no servidor, e o execute com a nossa key nunca resolve nessa página.
        raise RuntimeError(
            "A página abriu na tela de login: sessão morta no servidor. "
            "Re-credencie (gerid-poc login && gerid-poc authorize && gerid-poc session)."
        )
    return page.evaluate(
        """async ({key, action}) => {
            const g = window.grecaptcha.enterprise;
            const run = new Promise((resolve, reject) => {
                g.ready(() => { g.execute(key, action ? {action} : {}).then(resolve).catch(reject); });
            });
            // Fora do portal (ex.: redirecionado ao login do CAS) o execute nunca resolve.
            const limit = new Promise((_, reject) => setTimeout(
                () => reject(new Error("grecaptcha.execute sem resposta em " + location.host)), 20000));
            return await Promise.race([run, limit]);
        }""",
        {"key": key, "action": action},
    )


def _wait_grecaptcha(page, timeout_ms):
    page.wait_for_function(
        # A página também carrega o api.js comum: esperar o enterprise, senão o
        # execute com a key enterprise cai no grecaptcha comum e nunca resolve.
        "() => !!(window.grecaptcha && window.grecaptcha.enterprise"
        " && window.grecaptcha.enterprise.execute)",
        timeout=timeout_ms,
    )


def mint_cloak(state, action=None, timeout_ms=60_000):
    """Mint headless com o Chromium stealth (padrão: sem janela)."""
    from cloakbrowser import launch

    with _CLOAK_BINARY_LOCK:  # o launch baixa o binário se faltar
        browser = launch(
            headless=True,
            locale="pt-BR",
            timezone="America/Sao_Paulo",
            args=[f"--fingerprint={FINGERPRINT_SEED}"],
        )
    try:
        context = browser.new_context(locale="pt-BR", timezone_id="America/Sao_Paulo")
        context.add_init_script(_init_script(state))
        page = context.new_page()
        page.set_default_timeout(timeout_ms)
        page.goto(TASKS_URL, wait_until="domcontentloaded", timeout=timeout_ms)
        _wait_grecaptcha(page, timeout_ms)
        return _execute_token(page, site_key(), action)
    finally:
        browser.close()


def _wait_cdp(port, timeout_s=60):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=2)
            return
        except Exception:
            time.sleep(0.5)
    raise RuntimeError(f"A porta CDP {port} não respondeu.")


def _free_port():
    """Uma porta TCP livre na hora (cada mint ganha a sua; sem colisão)."""
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _stage_profile(profile_dir):
    """Copia o perfil aquecido para um diretório temporário (sem locks).

    O original nunca é aberto diretamente: execuções concorrentes ou
    interrompidas não disputam trava nem porta, e nada órfão bloqueia o futuro.
    """
    import shutil
    import tempfile

    src = Path(profile_dir or default_cdp_profile())
    if not src.is_dir():
        raise RuntimeError(f"Perfil aquecido não encontrado em {src}. Rode uma vez headed para aquecer.")
    dest = Path(tempfile.mkdtemp(prefix="gerid-mint-"))
    shutil.rmtree(dest)
    # symlinks como links (RunningChromeVersion aponta p/ o .app; Singleton*
    # órfãos nem são copiados): nunca seguir link morto nem o binário inteiro.
    shutil.copytree(src, dest, symlinks=True, ignore=shutil.ignore_patterns("Singleton*"))
    os.chmod(dest, 0o700)
    return dest


def _stage_fresh():
    """Diretório de perfil vazio (o mint headed validado não precisa de histórico)."""
    import tempfile

    dest = Path(tempfile.mkdtemp(prefix="gerid-mint-fresh-"))
    os.chmod(dest, 0o700)
    return dest


def mint_cdp(state, action=None, timeout_ms=60_000, chrome=None, port=None,
           profile_dir=None, headless=False, fresh=False):
    """Mint no Chrome do usuário via CDP (cópia descartável do perfil aquecido)."""
    import shutil

    from playwright.sync_api import sync_playwright

    chrome = chrome_executable(chrome)  # antes de copiar o perfil: sem Chrome, nada a limpar
    staged = _stage_fresh() if fresh else _stage_profile(profile_dir or default_cdp_profile())
    port = port or _free_port()
    process = subprocess.Popen(
        chrome_cmd(chrome, port, staged, headless),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        _wait_cdp(port)
        playwright = sync_playwright().start()
        try:
            browser = playwright.chromium.connect_over_cdp(f"http://127.0.0.1:{port}", timeout=30000)
            context = browser.contexts[0]
            context.add_init_script(_init_script(state))
            page = context.new_page()
            page.set_default_timeout(timeout_ms)
            page.goto(TASKS_URL, wait_until="domcontentloaded", timeout=timeout_ms)
            _wait_grecaptcha(page, timeout_ms)
            return _execute_token(page, site_key(), action)
        finally:
            playwright.stop()
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except Exception:
            process.kill()
        shutil.rmtree(staged, ignore_errors=True)


# Chrome headed seamless PERSISTENTE: sobe uma vez e fica vivo entre mints.
# Reabrir a cada token custava ~2s de launch + perfil novo por chamada; vivo,
# o mint reusa a página de /tarefas e só executa o grecaptcha de novo.
_PERSISTENT = {"process": None, "port": None, "profile": None}
_PERSISTENT_LOCK = threading.Lock()
_PERSISTENT_MINT_LOCK = threading.Lock()


def _cdp_alive(port):
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=2)
        return True
    except Exception:
        return False


def _persistent_port(chrome=None):
    """Porta do Chrome persistente; sobe (ou ressuscita) se preciso. Uma instância por processo."""
    import atexit
    import shutil

    with _PERSISTENT_LOCK:
        process, port = _PERSISTENT["process"], _PERSISTENT["port"]
        if process is not None and process.poll() is None and port and _cdp_alive(port):
            return port
        if process is not None:  # morreu: limpa antes de ressuscitar
            try:
                process.kill()
            except Exception:
                pass
            if _PERSISTENT["profile"]:
                shutil.rmtree(_PERSISTENT["profile"], ignore_errors=True)
        chrome = chrome_executable(chrome)  # sem Chrome: falha antes de criar o perfil temporário
        profile = _stage_fresh()
        port = _free_port()
        process = subprocess.Popen(
            chrome_cmd(chrome, port, profile, headless=False),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        _PERSISTENT.update(process=process, port=port, profile=profile)
        if not _PERSISTENT.get("atexit"):
            _PERSISTENT["atexit"] = True
            atexit.register(_close_persistent)
        _wait_cdp(port)
        return port


def _close_persistent():
    import shutil

    with _PERSISTENT_LOCK:
        process, profile = _PERSISTENT["process"], _PERSISTENT["profile"]
        if process is not None:
            try:
                process.terminate()
                process.wait(timeout=5)
            except Exception:
                try:
                    process.kill()
                except Exception:
                    pass
        if profile:
            shutil.rmtree(profile, ignore_errors=True)
        _PERSISTENT.update(process=None, port=None, profile=None)


def mint_cdp_persistent(state, action=None, timeout_ms=60_000, chrome=None):
    """Mint no Chrome persistente: conecta por CDP, reusa a página de /tarefas."""
    from playwright.sync_api import sync_playwright

    with _PERSISTENT_MINT_LOCK:  # um mint por vez na mesma página
        port = _persistent_port(chrome)
        playwright = sync_playwright().start()
        try:
            browser = playwright.chromium.connect_over_cdp(f"http://127.0.0.1:{port}", timeout=30000)
            context = browser.contexts[0]
            page = next(
                (p for p in context.pages if p.url.split("?", 1)[0] == TASKS_URL), None
            )
            if page is None:  # primeira vez: init script vale no documento que vai nascer
                page = context.new_page()
                page.set_default_timeout(timeout_ms)
                page.add_init_script(_init_script(state))
                page.goto(TASKS_URL, wait_until="domcontentloaded", timeout=timeout_ms)
            else:  # reuso: selo temporal fresco direto no localStorage (mesma origem)
                page.set_default_timeout(timeout_ms)
                page.evaluate(
                    "state => { for (const k in state) localStorage.setItem(k, state[k]); }", state
                )
            _wait_grecaptcha(page, timeout_ms)
            return _execute_token(page, site_key(), action)
        finally:
            playwright.stop()  # só a conexão: o Chrome segue vivo


def mint(state, action=PORTAL_ACTION, timeout_ms=60_000, backend_name=None, headless=False):
    """Minta um `tokenReCAPTCHA` (uso único) com o estado de `portal-session.json`."""
    which = backend_name or backend()
    if which == "http":
        # EXPERIMENTAL: sem navegador (anchor + reload direto no Google; ver `recaptcha_http`).
        from gerid_adapter import recaptcha_http

        try:
            return recaptcha_http.mint(state, action, timeout_ms)
        except Exception as error:
            raise RuntimeError(f"Mint do captcha falhou ({type(error).__name__}): {error}") from None
    if which == "cdp-headed":
        # Fallback headed seamless PERSISTENTE: sobe uma vez (janela fora da tela,
        # perfil fresco, sem imagens) e fica vivo entre mints — sem reabrir por token.
        # A nota varia por token; o chamador tenta mais de uma vez.
        try:
            return mint_cdp_persistent(state, action, timeout_ms)
        except BrowserUnavailable:
            raise  # ambiente: a mensagem já diz como resolver, e o chamador não repete
        except Exception as error:
            raise RuntimeError(f"Mint do captcha falhou ({type(error).__name__}): {error}") from None
    if which not in ("cdp", "cloak"):
        raise ValueError(f"Backend de mint desconhecido: {which!r} (use cloak, cdp, cdp-headed ou http).")
    try:
        if which == "cdp":
            return mint_cdp(state, action, timeout_ms, headless=headless)
        return mint_cloak(state, action, timeout_ms)
    except BrowserUnavailable:
        raise
    except Exception as error:
        raise RuntimeError(f"Mint do captcha falhou ({type(error).__name__}): {error}") from None
