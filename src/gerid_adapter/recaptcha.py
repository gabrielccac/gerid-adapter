"""Oráculo de `tokenReCAPTCHA`: minta o token dentro da página autenticada.

O mint roda na página autenticada do portal. Backends:

- ``cdp-headed``: o Google Chrome do sistema com a janela fora da tela,
  instância mantida aberta entre mints. É o padrão do MCP (com ``cloak`` como
  última reserva; ver ``mcp_server._attempts``). Exige o Chrome instalado.
  No macOS o sistema não deixa janela fora da tela e o binário executado direto
  ativa o app (rouba o foco). No padrão (``discreto``) o Chrome sobe sem janela
  (``--no-startup-window``) e a aba nasce por ``Target.createTarget`` com
  ``background: true``, sem ativar o app. ``INSS_CHROME_MAC`` escolhe o modo (ver ``mac_mode``).
- ``cloak``: o Chromium do cloakbrowser (baixado no primeiro uso). É o padrão
  da CLI ``gerid-poc api`` quando nem ``--browser`` nem ``INSS_BROWSER`` dizem outro.
- ``cdp``: o Chrome do sistema com uma cópia do perfil aquecido.

Uso típico (um token por chamada, válido por ~2 min)::

    state = read_state(state_dir() / "portal-session.json")
    token = mint(state, backend_name="cdp-headed")
    api.notifications(token)
"""

import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.request
import warnings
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
        # Headed passa no captcha; a janela fica fora da tela (seamless; no macOS, que
        # reposiciona janelas fora da tela, quem esconde é o `open -g -j` de _launch_chrome) e o mint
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


# macOS: como o Chrome headed sobe sem roubar o foco (``INSS_CHROME_MAC``).
# - discreto: o mesmo ``Popen`` do binário, mas sem janela inicial (``--no-startup-window``,
#   o que não ativa o app); a janela nasce por CDP (``Target.createTarget`` com
#   ``background: true``) e a oclusão de janelas do macOS fica desligada para os timers.
# - oculto: ``open -n -g -j`` (LaunchServices): não ativa o app e sobe oculto.
# - fundo: ``open -n -g``: não ativa o app; a janela fica atrás das outras, sem foco.
# - normal: executa o binário direto, como antes (o Chrome vem para a frente).
# Medições por modo no CI do macOS: README ("Chrome do captcha no macOS").
MAC_MODES = ("discreto", "oculto", "fundo", "normal")
MAC_MODE_DEFAULT = "discreto"
# No discreto: sem janela inicial e sem a oclusão do macOS (janela coberta não vira "hidden").
_MAC_DISCRETO_FLAGS = ["--no-startup-window", "--disable-features=MacWebContentsOcclusion"]


def mac_mode():
    """Modo do Chrome headed no macOS (``INSS_CHROME_MAC``); valor inválido avisa e usa o padrão."""
    raw = (os.environ.get("INSS_CHROME_MAC") or "").strip()
    if not raw:
        return MAC_MODE_DEFAULT
    value = raw.lower()
    if value in MAC_MODES:
        return value
    warnings.warn(
        f"INSS_CHROME_MAC={raw[:40]!r} não é um modo válido (use discreto, oculto, fundo ou normal); "
        f"usando {MAC_MODE_DEFAULT!r}.",
        RuntimeWarning, stacklevel=2,
    )
    return MAC_MODE_DEFAULT


def _mac_quiet(headless=False):
    """No macOS, o Chrome headed deve subir e trabalhar sem ativar o aplicativo?"""
    return sys.platform == "darwin" and not headless and mac_mode() != "normal"


def _app_bundle(executable):
    """O ``.app`` que contém o executável (``open -a`` pede o pacote, não o binário)."""
    for parent in Path(executable).parents:
        if parent.suffix == ".app":
            return parent
    return None


def _mac_open_cmd(cmd, bundle, mode):
    """``open`` que sobe uma instância NOVA (-n) sem ativá-la (-g) e, no modo oculto, oculta (-j)."""
    flags = ["-n", "-g"] + (["-j"] if mode == "oculto" else [])
    return ["open", *flags, "-a", str(bundle), "--args", *cmd[1:]]


def _mac_discreto_cmd(cmd):
    """A linha de sempre sem a aba inicial e com as flags do modo discreto."""
    body = cmd[1:-1] if cmd[-1] == "about:blank" else cmd[1:]
    return [cmd[0], *_MAC_DISCRETO_FLAGS, *body]


def _user_data_dir(cmd):
    prefix = "--user-data-dir="
    return next(arg[len(prefix):] for arg in cmd if arg.startswith(prefix))


_MAC_OPEN_WAIT = 5  # segundos à espera do `open`; passou disso, segue para a porta CDP


def _launch_chrome(cmd, port, headless=False):
    """Sobe o Chrome da linha ``cmd``. Fora do macOS (ou no modo normal), o mesmo ``Popen`` de sempre.

    No macOS headed: ``discreto`` é o ``Popen`` sem janela inicial (a aba vem de
    ``_mac_open_window``); ``oculto``/``fundo`` sobem pelo ``open`` e a vida da instância
    fica com um ``_ChromeMac`` (mesma interface do ``Popen``).
    """
    if _mac_quiet(headless) and mac_mode() == "discreto":
        return subprocess.Popen(_mac_discreto_cmd(cmd), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if _mac_quiet(headless):
        bundle = _app_bundle(cmd[0])
        if bundle is not None:  # binário solto (INSS_CHROME_PATH fora de um .app): como antes
            open_cmd = _mac_open_cmd(cmd, bundle, mac_mode())
            opener = subprocess.Popen(open_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                code = opener.wait(timeout=_MAC_OPEN_WAIT)
            except subprocess.TimeoutExpired:
                # O `open` às vezes só devolve quando o app termina de subir (medido no CI do
                # macOS: mais de 30 s). Não o matamos nem esperamos: quem diz se subiu é a porta CDP.
                code = None
            if code:
                raise subprocess.CalledProcessError(code, open_cmd)
            return _ChromeMac(port, _user_data_dir(cmd), opener if code is None else None)
    return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


# Só perfis temporários criados aqui (``_stage_fresh``/``_stage_profile``) podem ter
# processos encerrados por PID: nunca o perfil (nem o Chrome) do usuário.
_TEMP_PROFILE_PREFIX = "gerid-mint-"


def _pids_with_profile(user_data_dir):
    """PIDs cujo comando tem exatamente ``--user-data-dir=<perfil>`` (o critério é o perfil, nunca o nome)."""
    if not user_data_dir or not Path(user_data_dir).name.startswith(_TEMP_PROFILE_PREFIX):
        return []
    try:
        listing = subprocess.run(
            ["ps", "-axww", "-o", "pid=,command="],
            capture_output=True, text=True, timeout=10, check=False,
        ).stdout or ""
    except Exception:
        return []
    token = re.compile(re.escape("--user-data-dir=" + user_data_dir) + r"(?:\s|$)")
    pids = []
    for line in listing.splitlines():
        pid, _, command = line.strip().partition(" ")
        if Path(command.split(" ", 1)[0]).name == "open":
            continue  # o `open` que lançou leva a mesma linha, mas não é o Chrome
        if pid.isdigit() and int(pid) != os.getpid() and token.search(command):
            pids.append(int(pid))
    return pids


def _ws_frame(payload):
    """Quadro de texto final, mascarado (obrigatório do cliente)."""
    mask = os.urandom(4)
    size = len(payload)
    if size < 126:
        head = bytes([0x81, 0x80 | size])
    elif size < 1 << 16:
        head = bytes([0x81, 0x80 | 126]) + size.to_bytes(2, "big")
    else:
        head = bytes([0x81, 0x80 | 127]) + size.to_bytes(8, "big")
    return head + mask + bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))


def _ws_read_frame(sock, buffer):
    """Lê um quadro do servidor (sem máscara). Devolve (opcode, payload, resto) ou None se fechou."""
    def need(count):
        nonlocal buffer
        while len(buffer) < count:
            chunk = sock.recv(65536)
            if not chunk:
                return False
            buffer += chunk
        return True

    if not need(2):
        return None
    opcode, size, at = buffer[0] & 0x0F, buffer[1] & 0x7F, 2
    if size == 126:
        if not need(4):
            return None
        size, at = int.from_bytes(buffer[2:4], "big"), 4
    elif size == 127:
        if not need(10):
            return None
        size, at = int.from_bytes(buffer[2:10], "big"), 10
    if not need(at + size):
        return None
    return opcode, buffer[at:at + size], buffer[at + size:]


def _cdp_call(port, method, params=None, timeout=3, wait_reply=True):
    """Um comando CDP no alvo do navegador (WebSocket mínimo, só a biblioteca padrão).

    Devolve o ``result`` da resposta (dict), ``{}`` se ``wait_reply`` é falso e o pedido saiu,
    ou None em qualquer falha. Antes do Playwright: abrir a aba do modo discreto sem ativar o app.
    """
    import base64
    import json
    import socket
    from urllib.parse import urlsplit

    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=2) as reply:
            path = urlsplit(json.load(reply)["webSocketDebuggerUrl"]).path
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
            key = base64.b64encode(os.urandom(16)).decode()
            sock.sendall(
                (f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\n"
                 f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode()
            )
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = sock.recv(1024)
                if not chunk:
                    return None
                head += chunk
            if b" 101 " not in head.split(b"\r\n", 1)[0] + b" ":
                return None
            buffer = head.split(b"\r\n\r\n", 1)[1]
            message = {"id": 1, "method": method}
            if params is not None:
                message["params"] = params
            sock.sendall(_ws_frame(json.dumps(message).encode()))
            if not wait_reply:
                try:
                    sock.recv(1024)  # a resposta ou o fechamento: o Chrome recebeu o pedido
                except OSError:
                    pass
                return {}
            while True:
                frame = _ws_read_frame(sock, buffer)
                if frame is None:
                    return None
                opcode, payload, buffer = frame
                if opcode == 0x8:
                    return None
                if opcode != 0x1:
                    continue
                answer = json.loads(payload)
                if answer.get("id") == 1:
                    return answer.get("result") if "error" not in answer else None
    except Exception:
        return None


def _cdp_browser_close(port, timeout=3):
    """Pede ``Browser.close`` pela porta CDP. True se o pedido saiu."""
    return _cdp_call(port, "Browser.close", timeout=timeout, wait_reply=False) is not None


def _mac_open_window(port, headless=False):
    """Modo discreto: a aba (e a janela) nasce por CDP em segundo plano, sem ativar o app."""
    if _mac_quiet(headless) and mac_mode() == "discreto":
        _cdp_call(port, "Target.createTarget", {"url": "about:blank", "background": True}, timeout=10)


class _ChromeMac:
    """Chrome aberto pelo ``open`` do macOS, com a interface do ``Popen`` que o resto do módulo usa.

    O ``open`` sai na hora e não é o Chrome: a instância é identificada pelo perfil temporário
    único (``--user-data-dir``). Encerrar = ``Browser.close`` por CDP; reserva = sinal aos PIDs
    daquele perfil, e só dele.
    """

    def __init__(self, port, user_data_dir, opener=None):
        self.port = port
        self.user_data_dir = user_data_dir
        self.returncode = None
        self.opener = opener  # o `open` que ainda não devolveu, se houver

    def _reap_opener(self):
        opener, self.opener = self.opener, None
        if opener is not None and opener.poll() is None:
            try:
                opener.kill()
                opener.wait(timeout=2)
            except Exception:
                pass

    def poll(self):
        if _pids_with_profile(self.user_data_dir):
            return None
        self.returncode = 0
        return 0

    def _signal(self, sig):
        for pid in _pids_with_profile(self.user_data_dir):
            try:
                os.kill(pid, sig)
            except OSError:
                pass

    def terminate(self):
        self._reap_opener()
        if not _cdp_browser_close(self.port):
            self._signal(signal.SIGTERM)

    def kill(self):
        self._reap_opener()
        self._signal(getattr(signal, "SIGKILL", signal.SIGTERM))

    def wait(self, timeout=None):
        deadline = None if timeout is None else time.monotonic() + timeout
        while self.poll() is None:
            if deadline is not None and time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired("Google Chrome", timeout)
            time.sleep(0.1)
        return self.returncode


def _new_page(browser, context, headless=False):
    """Aba para o mint. No macOS silencioso, nada que ative a janela.

    Reusa a aba ``about:blank`` com que o Chrome subiu (ou que ``_mac_open_window`` criou);
    se não houver, cria por CDP com
    ``background: true``. Fora do macOS (ou no modo normal), ``context.new_page()`` como antes.
    """
    if not _mac_quiet(headless):
        return context.new_page()
    blank = next((page for page in context.pages if page.url in ("about:blank", "")), None)
    if blank is not None:
        return blank
    session = browser.new_browser_cdp_session()
    try:
        with context.expect_page() as created:
            session.send("Target.createTarget", {"url": "about:blank", "background": True})
        return created.value
    finally:
        session.detach()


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
    try:
        process = _launch_chrome(chrome_cmd(chrome, port, staged, headless), port, headless)
    except BaseException:
        shutil.rmtree(staged, ignore_errors=True)
        raise
    try:
        _wait_cdp(port)
        _mac_open_window(port, headless)
        playwright = sync_playwright().start()
        try:
            browser = playwright.chromium.connect_over_cdp(f"http://127.0.0.1:{port}", timeout=30000)
            context = browser.contexts[0]
            context.add_init_script(_init_script(state))
            page = _new_page(browser, context, headless)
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
                _remove_profile(_PERSISTENT["profile"])
        chrome = chrome_executable(chrome)  # sem Chrome: falha antes de criar o perfil temporário
        profile = _stage_fresh()
        port = _free_port()
        try:
            process = _launch_chrome(chrome_cmd(chrome, port, profile, headless=False), port)
        except BaseException:
            shutil.rmtree(profile, ignore_errors=True)
            raise
        _PERSISTENT.update(process=process, port=port, profile=profile)
        if not _PERSISTENT.get("atexit"):
            _PERSISTENT["atexit"] = True
            atexit.register(_close_persistent)
        _wait_cdp(port)
        _mac_open_window(port)
        return port


def _close_persistent():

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
            _remove_profile(profile)
        _PERSISTENT.update(process=None, port=None, profile=None)


def _remove_profile(profile, timeout_s=5):
    """Apaga o perfil temporário. No macOS, auxiliares do Chrome ainda vivos podem recriar
    arquivos logo depois do ``rmtree`` (medido no CI): espera os processos daquele perfil
    sumirem e tenta de novo até a pasta não existir ou o prazo acabar."""
    import shutil

    deadline = time.monotonic() + timeout_s
    while True:
        if sys.platform == "darwin":
            while _pids_with_profile(str(Path(profile).resolve())) and time.monotonic() < deadline:
                time.sleep(0.1)
        shutil.rmtree(profile, ignore_errors=True)
        if not Path(profile).exists() or time.monotonic() >= deadline:
            return
        time.sleep(0.1)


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
                page = _new_page(browser, context)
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
