"""Chrome do captcha no macOS sem roubar o foco: linha do `open`, vida da instância e encerramento.

Rodam em qualquer sistema: `sys.platform`, `subprocess` e `os.kill` são simulados. O teste com o
Chrome de verdade fica em `test_chrome_macos_real.py` (só no macOS).
"""

import json
import socket
import subprocess
import sys
import tempfile
import threading
import warnings

import pytest

from gerid_adapter import recaptcha


@pytest.fixture
def chrome_app(tmp_path):
    """Executável falso dentro de um pacote `.app`, como no macOS."""
    binary = tmp_path / "Google Chrome.app" / "Contents" / "MacOS" / "Google Chrome"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"x")
    return binary


@pytest.fixture
def launches(monkeypatch):
    """Registra `subprocess.run` e `subprocess.Popen` sem executar nada."""
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(("run", list(cmd), kwargs))
        return subprocess.CompletedProcess(cmd, 0)

    class Opener:
        def wait(self, timeout=None):
            return 0

    def fake_popen(cmd, **kwargs):
        if cmd[0] == "open":  # o `open` do macOS: devolve na hora com sucesso
            calls.append(("open", list(cmd), kwargs))
            return Opener()
        calls.append(("popen", list(cmd), kwargs))
        return "POPEN"

    monkeypatch.setattr(recaptcha.subprocess, "run", fake_run)
    monkeypatch.setattr(recaptcha.subprocess, "Popen", fake_popen)
    return calls


def _cmd(binary, tmp_path, headless=False):
    return recaptcha.chrome_cmd(str(binary), port=9333, profile_dir=tmp_path / "gerid-mint-fresh-x",
                                headless=headless)


@pytest.mark.parametrize("mode, flags", [
    ("oculto", ["-n", "-g", "-j"]),
    ("fundo", ["-n", "-g"]),
])
def test_mac_sobe_pelo_open_sem_ativar(monkeypatch, tmp_path, chrome_app, launches, mode, flags):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setenv("INSS_CHROME_MAC", mode)
    cmd = _cmd(chrome_app, tmp_path)
    handle = recaptcha._launch_chrome(cmd, 9333)
    assert [kind for kind, _, _ in launches] == ["open"]
    _, argv, kwargs = launches[0]
    bundle = str(chrome_app.parents[2])
    assert argv == ["open", *flags, "-a", bundle, "--args", *cmd[1:]]
    assert kwargs["stdout"] is subprocess.DEVNULL and kwargs["stderr"] is subprocess.DEVNULL
    assert isinstance(handle, recaptcha._ChromeMac)
    assert handle.port == 9333
    assert handle.user_data_dir == str((tmp_path / "gerid-mint-fresh-x").resolve())


@pytest.mark.parametrize("mode", [None, "discreto"])  # padrão: discreto
def test_mac_discreto_e_popen_sem_janela_inicial(monkeypatch, tmp_path, chrome_app, launches, mode):
    monkeypatch.setattr(sys, "platform", "darwin")
    if mode is None:
        monkeypatch.delenv("INSS_CHROME_MAC", raising=False)
    else:
        monkeypatch.setenv("INSS_CHROME_MAC", mode)
    cmd = _cmd(chrome_app, tmp_path)
    assert recaptcha._launch_chrome(cmd, 9333) == "POPEN"
    assert launches == [("popen", [cmd[0], "--no-startup-window", "--disable-features=MacWebContentsOcclusion",
                                   *cmd[1:-1]],
                         {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL})]
    assert cmd[-1] == "about:blank"  # só a linha do discreto perde a aba inicial


def test_mac_discreto_abre_a_janela_por_cdp_em_segundo_plano(monkeypatch):
    calls = []
    monkeypatch.setattr(recaptcha, "_cdp_call", lambda port, method, params=None, **kw: calls.append(
        (port, method, params)) or {"targetId": "T"})
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.delenv("INSS_CHROME_MAC", raising=False)
    recaptcha._mac_open_window(9333)
    assert calls == [(9333, "Target.createTarget", {"url": "about:blank", "background": True})]
    calls.clear()
    recaptcha._mac_open_window(9333, headless=True)  # headless: nada
    for mode in ("oculto", "fundo", "normal"):
        monkeypatch.setenv("INSS_CHROME_MAC", mode)
        recaptcha._mac_open_window(9333)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.delenv("INSS_CHROME_MAC", raising=False)
    recaptcha._mac_open_window(9333)
    assert calls == []


def test_mac_modo_normal_e_o_comportamento_antigo(monkeypatch, tmp_path, chrome_app, launches):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setenv("INSS_CHROME_MAC", "normal")
    cmd = _cmd(chrome_app, tmp_path)
    assert recaptcha._launch_chrome(cmd, 9333) == "POPEN"
    assert launches == [("popen", cmd, {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL})]


def test_mac_headless_e_binario_solto_seguem_no_popen(monkeypatch, tmp_path, launches):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.delenv("INSS_CHROME_MAC", raising=False)
    loose = tmp_path / "chrome-solto"
    loose.write_bytes(b"x")
    cmd = _cmd(loose, tmp_path)
    assert recaptcha._launch_chrome(cmd, 9333) == "POPEN"  # sem .app, o `open -a` não serve
    headless = _cmd(loose, tmp_path, headless=True)
    assert recaptcha._launch_chrome(headless, 9333, headless=True) == "POPEN"
    assert [kind for kind, _, _ in launches] == ["popen", "popen"]


@pytest.mark.parametrize("platform", ["win32", "linux"])
@pytest.mark.parametrize("mode", [None, "discreto", "oculto", "fundo", "lixo"])
def test_windows_e_linux_inalterados(monkeypatch, tmp_path, chrome_app, launches, platform, mode):
    monkeypatch.setattr(sys, "platform", platform)
    if mode is None:
        monkeypatch.delenv("INSS_CHROME_MAC", raising=False)
    else:
        monkeypatch.setenv("INSS_CHROME_MAC", mode)
    cmd = _cmd(chrome_app, tmp_path)
    with warnings.catch_warnings():
        warnings.simplefilter("error")  # fora do macOS a variável nem é lida
        handle = recaptcha._launch_chrome(cmd, 9333)
    assert handle == "POPEN"
    assert launches == [("popen", cmd, {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL})]


def test_linha_do_chrome_headed_nao_mudou(tmp_path, chrome_app, monkeypatch):
    """A linha de comando é a mesma de antes em todos os sistemas (só o lançador muda no macOS)."""
    monkeypatch.setattr(recaptcha.os, "geteuid", lambda: 1000, raising=False)
    profile = (tmp_path / "gerid-mint-fresh-x").resolve()
    assert _cmd(chrome_app, tmp_path) == [
        str(chrome_app),
        "--window-position=-32000,-32000", "--window-size=800,600",
        "--blink-settings=imagesEnabled=false", "--mute-audio",
        "--disable-default-apps", "--disable-translate",
        "--metrics-recording-only",
        "--disable-background-timer-throttling",
        "--disable-backgrounding-occluded-windows",
        "--disable-renderer-backgrounding",
        "--remote-debugging-port=9333",
        f"--user-data-dir={profile}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-component-update",
        "--disable-background-networking",
        "--disable-sync",
        "--disable-translate",
        "--disable-default-apps",
        "about:blank",
    ]


def test_modo_invalido_avisa_e_usa_o_padrao(monkeypatch):
    monkeypatch.setenv("INSS_CHROME_MAC", "escondido")
    with pytest.warns(RuntimeWarning, match="INSS_CHROME_MAC='escondido' não é um modo válido") as caught:
        assert recaptcha.mac_mode() == "discreto"
    assert "discreto, oculto, fundo ou normal" in str(caught[0].message)


@pytest.mark.parametrize("value, expected", [
    ("", "discreto"), ("  ", "discreto"), ("OCULTO", "oculto"), (" fundo ", "fundo"), ("Normal", "normal"),
    ("Discreto", "discreto"),
])
def test_modo_valido_sem_aviso(monkeypatch, value, expected):
    monkeypatch.setenv("INSS_CHROME_MAC", value)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert recaptcha.mac_mode() == expected


PROFILE = "/private/var/folders/ab/T/gerid-mint-fresh-abc"
PS_OUTPUT = "\n".join([
    "  101 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome",  # Chrome do usuário
    "  102 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=/Users/x/Library/Application Support/Google/Chrome",
    f"  103 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --remote-debugging-port=9333 --user-data-dir={PROFILE} --no-first-run",
    f"  104 /Applications/Google Chrome.app/Contents/Frameworks/Helper --type=renderer --user-data-dir={PROFILE}",
    f"  105 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir={PROFILE}2",  # outro perfil, mesmo prefixo
    "  106 /usr/bin/python3 -m pytest",
    f"  107 open -n -g -j -a /Applications/Google Chrome.app --args --user-data-dir={PROFILE} about:blank",
])


@pytest.fixture
def ps_and_kill(monkeypatch):
    killed = []
    listing = {"text": PS_OUTPUT}

    def fake_run(cmd, **kwargs):
        assert cmd[0] == "ps"
        return subprocess.CompletedProcess(cmd, 0, stdout=listing["text"])

    monkeypatch.setattr(recaptcha.subprocess, "run", fake_run)
    monkeypatch.setattr(recaptcha.os, "kill", lambda pid, sig: killed.append((pid, sig)))
    return killed, listing


def test_pids_so_do_perfil_temporario(ps_and_kill):
    assert recaptcha._pids_with_profile(PROFILE) == [103, 104]  # o `open` (107) não é o Chrome


def test_perfil_que_nao_e_temporario_nunca_e_alvo(ps_and_kill):
    killed, _ = ps_and_kill
    user = "/Users/x/Library/Application Support/Google/Chrome"
    assert recaptcha._pids_with_profile(user) == []
    recaptcha._ChromeMac(9333, user).kill()
    assert killed == []


def test_encerra_por_cdp_sem_sinal(monkeypatch, ps_and_kill):
    killed, _ = ps_and_kill
    asked = []
    monkeypatch.setattr(recaptcha, "_cdp_browser_close", lambda port: asked.append(port) or True)
    recaptcha._ChromeMac(9333, PROFILE).terminate()
    assert asked == [9333] and killed == []


def test_sem_cdp_a_reserva_e_o_pid_do_perfil(monkeypatch, ps_and_kill):
    import signal

    killed, _ = ps_and_kill
    monkeypatch.setattr(recaptcha, "_cdp_browser_close", lambda port: False)
    handle = recaptcha._ChromeMac(9333, PROFILE)
    handle.terminate()
    assert killed == [(103, signal.SIGTERM), (104, signal.SIGTERM)]
    killed.clear()
    handle.kill()
    assert [pid for pid, _ in killed] == [103, 104]


def test_poll_e_wait_seguem_os_processos_do_perfil(ps_and_kill):
    _, listing = ps_and_kill
    handle = recaptcha._ChromeMac(9333, PROFILE)
    assert handle.poll() is None
    with pytest.raises(subprocess.TimeoutExpired):
        handle.wait(timeout=0.2)
    listing["text"] = "  106 /usr/bin/python3 -m pytest"
    assert handle.poll() == 0 and handle.wait(timeout=1) == 0


def test_browser_close_vai_pelo_websocket_do_cdp():
    """Servidor CDP falso: /json/version e o upgrade do WebSocket; confere o quadro recebido."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(2)
    port = server.getsockname()[1]
    received = {}

    def read_head(conn):
        data = b""
        while b"\r\n\r\n" not in data:
            data += conn.recv(1024)
        return data

    def serve():
        with server:
            conn, _ = server.accept()
            with conn:
                read_head(conn)
                body = json.dumps({"webSocketDebuggerUrl": f"ws://127.0.0.1:{port}/devtools/browser/abc"}).encode()
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                             + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            conn, _ = server.accept()
            with conn:
                head = read_head(conn)
                received["request_line"] = head.split(b"\r\n", 1)[0]
                conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                             b"Connection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n")
                frame = b""
                while len(frame) < 2 or len(frame) < 6 + (frame[1] & 0x7F):
                    frame += conn.recv(1024)
                length, mask = frame[1] & 0x7F, frame[2:6]
                received["masked"] = bool(frame[1] & 0x80)
                received["payload"] = bytes(b ^ mask[i % 4] for i, b in enumerate(frame[6:6 + length]))

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    assert recaptcha._cdp_browser_close(port) is True
    thread.join(5)
    assert received["request_line"] == b"GET /devtools/browser/abc HTTP/1.1"
    assert received["masked"] is True
    assert json.loads(received["payload"]) == {"id": 1, "method": "Browser.close"}


def test_browser_close_sem_porta_devolve_false():
    assert recaptcha._cdp_browser_close(recaptcha._free_port()) is False


def test_persistente_no_mac_sobe_pelo_open_e_limpa_ao_encerrar(monkeypatch, tmp_path, chrome_app, launches):
    """Ciclo de vida: sobe pelo `open`, `atexit` encerra por CDP e apaga o perfil temporário."""
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setenv("INSS_CHROME_MAC", "oculto")
    monkeypatch.setattr(recaptcha, "_wait_cdp", lambda port, timeout_s=60: None)
    monkeypatch.setattr(recaptcha, "_cdp_alive", lambda port: True)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    alive = {"pids": [777]}
    monkeypatch.setattr(recaptcha, "_pids_with_profile", lambda profile: list(alive["pids"]))
    closed = []

    def close(port):
        closed.append(port)
        alive["pids"] = []
        return True

    monkeypatch.setattr(recaptcha, "_cdp_browser_close", close)
    monkeypatch.setattr(recaptcha, "_PERSISTENT", {"process": None, "port": None, "profile": None, "atexit": True})
    port = recaptcha._persistent_port(str(chrome_app))
    profile = recaptcha._PERSISTENT["profile"]
    assert profile.is_dir() and profile.name.startswith("gerid-mint-fresh-")
    assert [kind for kind, _, _ in launches] == ["open"]
    assert recaptcha._persistent_port(str(chrome_app)) == port  # viva: reusa, não sobe outra
    assert len(launches) == 1
    recaptcha._close_persistent()
    assert closed == [port]
    assert not profile.exists()
    assert recaptcha._PERSISTENT["process"] is None


def test_persistente_ressuscita_matando_so_o_perfil_antigo(monkeypatch, tmp_path, chrome_app, launches):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setenv("INSS_CHROME_MAC", "oculto")
    monkeypatch.setattr(recaptcha, "_wait_cdp", lambda port, timeout_s=60: None)
    monkeypatch.setattr(recaptcha, "_cdp_alive", lambda port: False)  # porta morta
    killed = []
    monkeypatch.setattr(recaptcha._ChromeMac, "poll", lambda self: None)
    monkeypatch.setattr(recaptcha._ChromeMac, "kill", lambda self: killed.append(self.user_data_dir))
    old_profile = tmp_path / "gerid-mint-fresh-velho"
    old_profile.mkdir()
    old = recaptcha._ChromeMac(1111, str(old_profile))
    monkeypatch.setattr(recaptcha, "_PERSISTENT",
                        {"process": old, "port": 1111, "profile": old_profile, "atexit": True})
    recaptcha._persistent_port(str(chrome_app))
    new_profile = recaptcha._PERSISTENT["profile"]
    try:
        assert killed == [str(old_profile)]
        assert not old_profile.exists()
        assert new_profile != old_profile
    finally:
        import shutil

        shutil.rmtree(new_profile, ignore_errors=True)


def test_open_falhou_nao_deixa_perfil(monkeypatch, tmp_path, chrome_app):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setenv("INSS_CHROME_MAC", "oculto")
    created = []
    real_stage = recaptcha._stage_fresh

    def stage():
        created.append(real_stage())
        return created[-1]

    class Failed:
        def wait(self, timeout=None):
            return 1

    def failing_run(cmd, **kwargs):
        return Failed()

    monkeypatch.setattr(recaptcha, "_stage_fresh", stage)
    monkeypatch.setattr(recaptcha.subprocess, "Popen", failing_run)
    monkeypatch.setattr(recaptcha, "_PERSISTENT", {"process": None, "port": None, "profile": None, "atexit": True})
    with pytest.raises(subprocess.CalledProcessError):
        recaptcha._persistent_port(str(chrome_app))
    assert created and not created[0].exists()


class FakePage:
    def __init__(self, url):
        self.url = url


class FakeContext:
    def __init__(self, pages):
        self.pages = pages
        self.created = 0

    def new_page(self):
        self.created += 1
        return FakePage("about:blank")

    def expect_page(self):
        context = self

        class Waiter:
            value = None

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.value = FakePage("about:blank")
                context.pages.append(self.value)
                return False

        return Waiter()


class FakeSession:
    def __init__(self):
        self.sent = []
        self.detached = False

    def send(self, method, params=None):
        self.sent.append((method, params))
        return {"targetId": "T"}

    def detach(self):
        self.detached = True


class FakeBrowser:
    def __init__(self):
        self.session = FakeSession()

    def new_browser_cdp_session(self):
        return self.session


def test_mac_reusa_a_aba_em_branco_sem_new_page(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.delenv("INSS_CHROME_MAC", raising=False)
    blank = FakePage("about:blank")
    context = FakeContext([FakePage("chrome://newtab/"), blank])
    browser = FakeBrowser()
    assert recaptcha._new_page(browser, context) is blank
    assert context.created == 0 and browser.session.sent == []


def test_mac_sem_aba_livre_cria_em_segundo_plano(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setenv("INSS_CHROME_MAC", "fundo")
    context = FakeContext([FakePage("https://atendimento.inss.gov.br/tarefas")])
    browser = FakeBrowser()
    page = recaptcha._new_page(browser, context)
    assert page.url == "about:blank" and context.created == 0
    assert browser.session.sent == [("Target.createTarget", {"url": "about:blank", "background": True})]
    assert browser.session.detached


@pytest.mark.parametrize("platform, mode", [("win32", None), ("linux", None), ("darwin", "normal")])
def test_fora_do_mac_silencioso_usa_new_page(monkeypatch, platform, mode):
    monkeypatch.setattr(sys, "platform", platform)
    if mode is None:
        monkeypatch.delenv("INSS_CHROME_MAC", raising=False)
    else:
        monkeypatch.setenv("INSS_CHROME_MAC", mode)
    context = FakeContext([FakePage("about:blank")])
    recaptcha._new_page(FakeBrowser(), context)
    assert context.created == 1


def test_nada_do_modulo_ativa_a_janela():
    """Reuso da página e criação de aba: nada de bring_to_front / activateTarget / bringToFront."""
    import inspect

    source = inspect.getsource(recaptcha)
    for forbidden in ("bring_to_front", "bringToFront", "activateTarget"):
        assert forbidden not in source


def test_open_que_nao_devolve_segue_para_a_porta_cdp(monkeypatch, tmp_path, chrome_app):
    """No CI do macOS o `open` passou de 30 s sem devolver: não é erro; a porta CDP decide."""
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setenv("INSS_CHROME_MAC", "oculto")
    events = []

    class Hanging:
        def wait(self, timeout=None):
            events.append(("wait", timeout))
            if timeout == recaptcha._MAC_OPEN_WAIT:
                raise subprocess.TimeoutExpired("open", timeout)
            return -9

        def poll(self):
            return None

        def kill(self):
            events.append("kill")

    monkeypatch.setattr(recaptcha.subprocess, "Popen", lambda cmd, **kwargs: Hanging())
    monkeypatch.setattr(recaptcha, "_cdp_browser_close", lambda port: True)
    handle = recaptcha._launch_chrome(_cmd(chrome_app, tmp_path), 9333)
    assert isinstance(handle, recaptcha._ChromeMac) and handle.opener is not None
    assert "kill" not in events  # o `open` pendurado não é morto na subida
    handle.terminate()
    assert "kill" in events and handle.opener is None  # só ao encerrar


def test_cdp_call_le_a_resposta_e_ignora_eventos():
    """Servidor CDP falso: responde com um evento antes e a resposta em quadro de 16 bits."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(2)
    port = server.getsockname()[1]
    received = {}

    def read_head(conn):
        data = b""
        while b"\r\n\r\n" not in data:
            data += conn.recv(1024)
        return data

    def frame(payload):
        size = len(payload)
        head = bytes([0x81, size]) if size < 126 else bytes([0x81, 126]) + size.to_bytes(2, "big")
        return head + payload

    def serve():
        with server:
            conn, _ = server.accept()
            with conn:
                read_head(conn)
                body = json.dumps({"webSocketDebuggerUrl": f"ws://127.0.0.1:{port}/devtools/browser/abc"}).encode()
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode()
                             + b"\r\nConnection: close\r\n\r\n" + body)
            conn, _ = server.accept()
            with conn:
                read_head(conn)
                conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                             b"Connection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n")
                data = b""
                while len(data) < 2:
                    data += conn.recv(4096)
                size, at = data[1] & 0x7F, 2
                if size == 126:
                    while len(data) < 4:
                        data += conn.recv(4096)
                    size, at = int.from_bytes(data[2:4], "big"), 4
                while len(data) < at + 4 + size:
                    data += conn.recv(4096)
                mask = data[at:at + 4]
                received["msg"] = json.loads(bytes(b ^ mask[i % 4] for i, b in enumerate(data[at + 4:at + 4 + size])))
                conn.sendall(frame(json.dumps({"method": "Target.targetCreated", "params": {}}).encode()))
                conn.sendall(frame(json.dumps({"id": 1, "result": {"targetId": "T" * 200}}).encode()))

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    params = {"url": "about:blank", "background": True, "x": "y" * 150}  # pedido > 125 bytes
    result = recaptcha._cdp_call(port, "Target.createTarget", params)
    thread.join(5)
    assert received["msg"] == {"id": 1, "method": "Target.createTarget", "params": params}
    assert result == {"targetId": "T" * 200}


def test_cdp_call_sem_porta_devolve_none():
    assert recaptcha._cdp_call(recaptcha._free_port(), "Target.getTargets") is None


def test_persistente_discreto_sobe_abre_a_janela_e_limpa(monkeypatch, tmp_path, chrome_app):
    """Discreto: Popen de verdade (simulado), janela por CDP depois da porta, encerra e apaga o perfil."""
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.delenv("INSS_CHROME_MAC", raising=False)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    order = []
    monkeypatch.setattr(recaptcha, "_wait_cdp", lambda port, timeout_s=60: order.append("porta"))
    monkeypatch.setattr(recaptcha, "_cdp_alive", lambda port: True)
    monkeypatch.setattr(recaptcha, "_cdp_call", lambda port, method, params=None, **kw: order.append(method) or {})

    class Process:
        returncode = None

        def poll(self):
            return self.returncode

        def terminate(self):
            order.append("terminate")
            self.returncode = 0

        def wait(self, timeout=None):
            return self.returncode

    launched = []
    monkeypatch.setattr(recaptcha.subprocess, "Popen", lambda cmd, **kw: launched.append(cmd) or Process())
    monkeypatch.setattr(recaptcha, "_PERSISTENT", {"process": None, "port": None, "profile": None, "atexit": True})
    port = recaptcha._persistent_port(str(chrome_app))
    profile = recaptcha._PERSISTENT["profile"]
    assert "--no-startup-window" in launched[0] and launched[0][-1] != "about:blank"
    assert order == ["porta", "Target.createTarget"]
    assert recaptcha._persistent_port(str(chrome_app)) == port and len(launched) == 1
    recaptcha._close_persistent()
    assert order[-1] == "terminate" and not profile.exists()


def test_perfil_recriado_por_auxiliar_e_apagado_de_novo(monkeypatch, tmp_path):
    """No CI do macOS a pasta voltou a existir depois do rmtree (auxiliar do Chrome ainda vivo)."""
    import shutil

    profile = tmp_path / "gerid-mint-fresh-x"
    profile.mkdir()
    real_rmtree = shutil.rmtree
    calls = []

    def rmtree(path, ignore_errors=False):
        real_rmtree(path, ignore_errors=ignore_errors)
        calls.append(path)
        if len(calls) == 1:  # o auxiliar grava de novo logo depois
            (profile / "Default").mkdir(parents=True)

    monkeypatch.setattr(shutil, "rmtree", rmtree)
    monkeypatch.setattr(recaptcha, "_pids_with_profile", lambda path: [])
    recaptcha._remove_profile(profile)
    assert not profile.exists() and len(calls) == 2
