"""Login e diagnóstico pelo assinador de GERID_SIGNER, sem GERID real e sem hardware.

- ponta a ponta: `auth.login` faz o handshake mTLS (TLS 1.2, troca RSA) contra um servidor TLS local
  com certificado de `geridinss.dataprev.gov.br` emitido por uma AC de teste (o cliente verifica de
  verdade), chegando lá pelo GERID_TUNNEL; a chave vem de um A1 (.pfx) gerado aqui;
- escolha por GERID_SIGNER em cada valor, padrão idêntico ao de sempre (pkcs11), PinError que nunca
  cai para outro assinador e nenhum segredo nos eventos/mensagens.
"""

import datetime
import os
import socket
import sys
import threading
import types

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from cryptography.x509.verification import Store
from tlslite import HandshakeSettings, TLSConnection
from tlslite.utils.keyfactory import parsePEMKey

from gerid_adapter import auth, http, poc
from gerid_adapter import pin as pin_mod
from gerid_adapter import token as token_mod
from gerid_adapter.auth import FalhaSessao, Motivo
from gerid_adapter.signers import PinError, windows
from gerid_adapter.signers import select as select_mod
from gerid_adapter.signers.pfx import PfxSigner
from gerid_adapter.signers.windows import WindowsStoreSigner
from tests.test_signer_windows import SMARTCARD, FakeApi
from tests.test_signers import LEAF, PFX_PASSWORD, make_pfx
from tests.test_token_select import AC, ROOT

TGC = "TGT-segredo-do-cas"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in ("GERID_SIGNER", "GERID_PFX_PATH", "GERID_TUNNEL", "GERID_TUNNEL_443", token_mod.CPF_ENV,
                 token_mod.SERIAL_ENV, auth.DEBUG_PAGES_ENV):
        monkeypatch.delenv(name, raising=False)


# --- servidor "GERID" local ------------------------------------------------------


def _server_identity():
    """AC de teste + certificado de servidor para o nome real do GERID (a verificação roda de verdade)."""
    now = datetime.datetime.now(datetime.UTC)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AC do GERID de teste")])
    ca = (
        x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, http.GERID_HOST)]))
        .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(http.GERID_HOST)]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    pem = key.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption()).decode()
    return ca, leaf, parsePEMKey(pem, private=True)


@pytest.fixture(scope="module")
def identity():
    return _server_identity()


@pytest.fixture
def gerid(identity, monkeypatch):
    """Sobe o "GERID" local (TLS 1.2, troca RSA, pede certificado do cliente) e aponta o túnel para ele.

    `trusted=False` faz o cliente não confiar na AC do servidor."""
    ca, leaf, key = identity
    state = {"requests": [], "client_chain": None, "threads": []}

    def start(trusted=True):
        monkeypatch.setattr(http, "_roots", lambda: Store([ca] if trusted else [ROOT.cert]))
        listener = socket.create_server(("127.0.0.1", 0))
        port = listener.getsockname()[1]

        def run():
            sock, _ = listener.accept()
            listener.close()
            conn = TLSConnection(sock)
            settings = HandshakeSettings()
            settings.minVersion = settings.maxVersion = (3, 3)
            settings.keyExchangeNames = ["rsa"]  # como o GERID: TLS_RSA_WITH_AES_256_GCM_SHA384
            try:
                conn.handshakeServer(certChain=http.to_tlslite_chain([leaf]), privateKey=key, settings=settings,
                                     reqCert=True)
                state["client_chain"] = conn.session.clientCertChain
                request = bytearray()
                while b"\r\n\r\n" not in request:
                    data = conn.read()
                    if not data:
                        break
                    request += data
                state["requests"].append(bytes(request))
                conn.write(f"HTTP/1.1 302 Found\r\nLocation: https://{http.GERID_HOST}/x\r\n"
                           f"Set-Cookie: TGC={TGC}; Path=/cas\r\nContent-Length: 0\r\n\r\n".encode())
                conn.close()
            except Exception:
                sock.close()

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        state["threads"].append(thread)
        monkeypatch.setenv("GERID_TUNNEL", f"127.0.0.1:{port}")
        return state

    order = []
    monkeypatch.setattr(auth.netprobe, "tcp_probe", lambda *a, **k: order.append("8443") or (True, "0.01s"))
    state = {"order": order, "start": start, **state}
    yield state
    for thread in state["threads"]:
        thread.join(timeout=10)


@pytest.fixture
def vault(monkeypatch):
    """Cofre falso: registra quais identificadores foram lidos."""
    store, reads = {}, []

    def get_pin(pin_id):
        reads.append(pin_id)
        if pin_id not in store:
            raise LookupError(f"PIN do token {pin_id} não está no cofre. Grave com: uv run gerid-poc pin-set")
        return store[pin_id]

    monkeypatch.setattr(pin_mod, "get_pin", get_pin)
    return store, reads


def _no_secret(text, *secrets):
    for secret in secrets:
        assert secret not in text


# --- A1 (pfx) ponta a ponta --------------------------------------------------------


@pytest.fixture
def pfx(tmp_path, monkeypatch):
    path = make_pfx(tmp_path)
    monkeypatch.setenv("GERID_SIGNER", "pfx")
    monkeypatch.setenv("GERID_PFX_PATH", str(path))
    return path, PfxSigner(path).pin_id()


def test_login_pfx_handshake_mtls_de_ponta_a_ponta(gerid, vault, pfx, tmp_path):
    path, pin_id = pfx
    store, reads = vault
    store[pin_id] = PFX_PASSWORD
    gerid["start"]()
    events = []
    result = auth.login(tmp_path / "estado", on_event=events.append)
    assert result.tgc and result.assinador == "pfx" and result.assinaturas == 1
    assert reads == [pin_id]  # a senha veio do cofre, pelo identificador do assinador
    received = gerid["client_chain"]
    assert received is not None and received.x509List[0].bytes == bytearray(LEAF.public_bytes(Encoding.DER))
    assert gerid["requests"][0].startswith(b"GET /cas/login HTTP/1.1")
    assert (tmp_path / "estado" / "cookies.json").exists()
    if os.name != "nt":
        assert (tmp_path / "estado").stat().st_mode & 0o777 == 0o700
        assert (tmp_path / "estado" / "cookies.json").stat().st_mode & 0o777 == 0o600
    assert events[0].mensagem.startswith("Túnel ok")  # GERID_TUNNEL aponta para o servidor local
    assert [e.tipo for e in events][1:4] == ["detalhe", "token", "detalhe"]
    assert events[1].mensagem == "assinador: pfx (GERID_SIGNER)"
    assert events[3].mensagem == "arquivo A1 aberto (senha lida do cofre)"
    _no_secret(repr(events) + repr(result), PFX_PASSWORD, TGC)


def test_login_pfx_senha_recusada_uma_tentativa_sem_handshake(gerid, vault, pfx, tmp_path, monkeypatch):
    path, pin_id = pfx
    store, _ = vault
    store[pin_id] = "senha-errada"
    calls = []
    real = pkcs12.load_key_and_certificates
    monkeypatch.setattr(pkcs12, "load_key_and_certificates", lambda *a, **k: calls.append(1) or real(*a, **k))
    monkeypatch.setattr(auth, "CasHttp", lambda *a, **k: pytest.fail("handshake depois de senha recusada"))
    with pytest.raises(FalhaSessao) as caught:
        auth.login(tmp_path)
    assert caught.value.motivo is Motivo.PIN_RECUSADO and len(calls) == 1
    _no_secret(str(caught.value) + repr(caught.value.detalhes), "senha-errada", PFX_PASSWORD)


def test_login_pfx_sem_senha_no_cofre_nao_abre_o_arquivo(gerid, vault, pfx, tmp_path, monkeypatch):
    monkeypatch.setattr(pkcs12, "load_key_and_certificates", lambda *a, **k: pytest.fail("abriu sem senha"))
    with pytest.raises(FalhaSessao) as caught:
        auth.login(tmp_path)
    assert caught.value.motivo is Motivo.PIN_AUSENTE


def test_login_pfx_servidor_nao_confiavel_nao_recebe_dados(gerid, vault, pfx, tmp_path):
    path, pin_id = pfx
    vault[0][pin_id] = PFX_PASSWORD
    gerid["start"](trusted=False)
    with pytest.raises(FalhaSessao) as caught:
        auth.login(tmp_path)
    assert caught.value.motivo is Motivo.MTLS
    for thread in gerid["threads"]:
        thread.join(timeout=10)
    assert gerid["requests"] in ([], [b""])  # nenhum byte de HTTP antes de verificar o servidor
    assert not (tmp_path / "cookies.json").exists()


def test_login_sonda_a_8443_antes_de_abrir_o_assinador(vault, pfx, tmp_path, monkeypatch):
    monkeypatch.setattr(auth.netprobe, "tcp_probe", lambda *a, **k: (False, "TimeoutError após 4.0s"))
    monkeypatch.setattr(select_mod, "open_signer", lambda *a, **k: pytest.fail("abriu o assinador sem rota"))
    with pytest.raises(FalhaSessao) as caught:
        auth.login(tmp_path)
    assert caught.value.motivo is Motivo.REDE_8443 and vault[1] == []


# --- Windows (CNG) com a API nativa falsa: roda em qualquer sistema ----------------


class Made(list):
    """Assinadores Windows criados pelo open_signer; `api_kwargs` configura a próxima FakeApi."""

    api_kwargs = {}
    certs = [(LEAF, SMARTCARD)]


@pytest.fixture
def windows_store(monkeypatch):
    made = Made()

    def factory(interactive=False):
        api = FakeApi(made.certs, ca=[(AC.cert, None), (ROOT.cert, None)], **made.api_kwargs)
        made.append(WindowsStoreSigner(api=api, interactive=interactive))
        return made[-1]

    monkeypatch.setattr(windows, "WindowsStoreSigner", factory)
    monkeypatch.setenv("GERID_SIGNER", "windows")
    return made


def _signs(signer):
    return [c for c in signer._api.calls if isinstance(c, tuple) and c[0] == "sign"]


def test_login_windows_sem_pin_do_cofre_e_com_janela_do_driver(gerid, vault, windows_store, tmp_path):
    gerid["start"]()
    events = []
    result = auth.login(tmp_path, on_event=events.append)
    signer = windows_store[0]
    assert result.tgc and result.assinador == "windows" and signer.interactive
    assert vault[1] == []  # nada lido do cofre
    assert not any(isinstance(c, tuple) and c[0] == "set_pin" for c in signer._api.calls)  # nenhum PIN inventado
    assert len(_signs(signer)) == 1
    assert gerid["client_chain"].x509List[0].bytes == bytearray(LEAF.public_bytes(Encoding.DER))
    _no_secret(repr(events), TGC)


def test_login_windows_pin_recusado_na_janela_nao_repete(gerid, vault, windows_store, tmp_path):
    windows_store.api_kwargs = {"sign_status": windows.SCARD_W_WRONG_CHV}
    gerid["start"]()
    with pytest.raises(FalhaSessao) as caught:
        auth.login(tmp_path)
    assert caught.value.motivo is Motivo.PIN_RECUSADO
    assert len(windows_store) == 1 and len(_signs(windows_store[0])) == 1
    assert "janela do driver" in str(caught.value)


def test_windows_interativo_explica_janela_cancelada():
    api = FakeApi([(LEAF, SMARTCARD)], sign_status=windows.SCARD_W_CANCELLED_BY_USER)
    signer = WindowsStoreSigner(api=api, interactive=True)
    ident, _ = signer.end_entity()
    with pytest.raises(RuntimeError, match="janela de PIN do driver foi cancelada"):
        signer.sign_pkcs1(signer.private_key(ident), b"\x00" * 32, hash_alg="sha256")


@pytest.mark.skipif(sys.platform != "win32", reason="CNG só existe no Windows")
def test_windows_real_interativo_tira_as_flags_de_silencio():
    assert windows._Win32(silent=False).silent is False
    assert windows._Win32().silent is True


# --- padrão = PKCS#11 de sempre ------------------------------------------------------


class FakeToken:
    kind = "pkcs11"

    def __init__(self, login_error=None):
        self.label, self.serial, self.logins, self.closed = "TOKEN", "123", 0, False
        self.login_error = login_error

    def end_entity(self):
        return b"\x01", [LEAF]

    def unsafe_pin_state(self):
        return []

    def pin_id(self, leaf=None):
        return self.serial

    def unlock(self, pin):
        self.logins += 1
        if self.login_error:
            raise self.login_error

    def private_key(self, ident):
        return "handle"

    def close(self):
        self.closed = True


def test_padrao_e_pkcs11_com_o_mesmo_pin_e_as_mesmas_mensagens(vault, monkeypatch, tmp_path):
    token = FakeToken()
    monkeypatch.setattr(token_mod, "Token", lambda module=None: token)
    monkeypatch.setattr(auth.netprobe, "tcp_probe", lambda *a, **k: (True, "0.01s"))
    vault[0]["123"] = "1234"

    class Cas:
        def __init__(self, client_chain=None, client_key=None):
            self.key = client_key

        def get(self, url):
            self.key.signatures += 1
            return http.Response(url, 302, [("Location", "/x"), ("Set-Cookie", "TGC=TGT-1; Path=/")], b"",
                                 "HTTP/1.1 302 Found")

    monkeypatch.setattr(auth, "CasHttp", Cas)
    events = []
    result = auth.login(tmp_path, on_event=events.append)
    assert vault[1] == ["123"] and pin_mod.account("123") == "pin:123"  # mesma entrada do cofre de sempre
    assert result.assinador == "pkcs11" and token.logins == 1 and token.closed
    assert [(e.tipo, e.mensagem) for e in events if e.tipo in ("aviso", "detalhe")][:2] == [
        ("detalhe", "login no token: OK (PIN lido do cofre)"),
        ("aviso", f"\nHandshake COM certificado de cliente com {auth.HOST}:{auth.PORT}"),
    ]
    assert not any("assinador" in e.mensagem for e in events)


def test_padrao_sem_token_mantem_a_mensagem(monkeypatch, tmp_path):
    monkeypatch.setattr(token_mod, "Token", lambda module=None: (_ for _ in ()).throw(RuntimeError("Nenhum token conectado.")))
    monkeypatch.setattr(auth.netprobe, "tcp_probe", lambda *a, **k: (True, "0.01s"))
    with pytest.raises(FalhaSessao) as caught:
        auth.login(tmp_path)
    assert caught.value.motivo is Motivo.SEM_TOKEN and str(caught.value) == "Token A3 indisponível: Nenhum token conectado."


def test_auto_com_pin_recusado_nao_cai_para_o_windows(vault, monkeypatch, tmp_path):
    token = FakeToken(login_error=PinError("O token recusou o PIN (CKR_PIN_INCORRECT)."))
    monkeypatch.setenv("GERID_SIGNER", "auto")
    monkeypatch.setattr(select_mod, "sys", types.SimpleNamespace(platform="win32"))  # só o select "vê" Windows
    monkeypatch.setattr(token_mod, "Token", lambda module=None: token)
    monkeypatch.setattr(windows, "WindowsStoreSigner", lambda *a, **k: pytest.fail("caiu para outro assinador"))
    monkeypatch.setattr(auth.netprobe, "tcp_probe", lambda *a, **k: (True, "0.01s"))
    monkeypatch.setattr(auth, "CasHttp", lambda *a, **k: pytest.fail("handshake depois de PIN recusado"))
    vault[0]["123"] = "0000"
    with pytest.raises(FalhaSessao) as caught:
        auth.login(tmp_path)
    assert caught.value.motivo is Motivo.PIN_RECUSADO and token.logins == 1 and token.closed
    assert "0000" not in str(caught.value)


def test_auto_sem_token_pkcs11_usa_o_windows(gerid, vault, windows_store, monkeypatch, tmp_path):
    monkeypatch.setenv("GERID_SIGNER", "auto")
    monkeypatch.setattr(select_mod, "sys", types.SimpleNamespace(platform="win32"))  # só o select "vê" Windows
    monkeypatch.setattr(token_mod, "Token", lambda module=None: (_ for _ in ()).throw(RuntimeError("Nenhum token conectado.")))
    gerid["start"]()
    result = auth.login(tmp_path)
    assert result.assinador == "windows" and windows_store[0].interactive and vault[1] == []


# --- diagnóstico: qual assinador e o estado dele ------------------------------------


@pytest.fixture
def quiet(monkeypatch):
    monkeypatch.setattr(auth, "_browser_state", lambda: auth.Verificacao(auth.Estado.OK, "ok (/chrome)"))
    monkeypatch.setattr(pin_mod, "get_totp_secret", lambda: "JBSWY3DPEHPK3PXP")


def test_diagnose_padrao_pkcs11(quiet, vault, monkeypatch):
    monkeypatch.setattr(token_mod, "Token", lambda module=None: FakeToken())
    vault[0]["123"] = "1234"
    state = auth.diagnose()
    assert state.assinador == "pkcs11"
    assert state.como_dict()["token"] == "TOKEN (série 123)" and state.pin.detalhe == "ok (no cofre)"


def test_diagnose_pfx(quiet, vault, pfx, monkeypatch):
    monkeypatch.setattr(pkcs12, "load_key_and_certificates", lambda *a, **k: pytest.fail("abriu o A1 no diagnóstico"))
    state = auth.diagnose()
    assert state.assinador == "pfx" and state.token.estado is auth.Estado.OK
    assert state.pin.estado is auth.Estado.AUSENTE and "pin-set" in state.pin.detalhe
    vault[0][pfx[1]] = PFX_PASSWORD
    state = auth.diagnose()
    assert state.pin.estado is auth.Estado.OK and PFX_PASSWORD not in repr(state)


def test_diagnose_windows(quiet, vault, windows_store):
    state = auth.diagnose()
    assert state.assinador == "windows" and state.token.estado is auth.Estado.OK
    assert "FULANO DE TAL" in state.token.detalhe and SMARTCARD in state.token.detalhe
    assert state.pin.estado is auth.Estado.OK and vault[1] == []
    assert not windows_store[0].interactive and windows_store[0]._api.calls == []  # nem pegou a chave


def test_diagnose_windows_sem_certificado_bloqueia(quiet, vault, windows_store):
    windows_store.certs = []
    state = auth.diagnose()
    assert state.token.estado is auth.Estado.AUSENTE and state.token.bloqueia


def test_diagnose_auto_e_invalido(quiet, vault, windows_store, monkeypatch):
    monkeypatch.setenv("GERID_SIGNER", "auto")
    monkeypatch.setattr(select_mod, "sys", types.SimpleNamespace(platform="win32"))  # só o select "vê" Windows
    monkeypatch.setattr(token_mod, "Token", lambda module=None: (_ for _ in ()).throw(RuntimeError("Nenhum token conectado.")))
    assert auth.diagnose().assinador == "auto: windows"
    monkeypatch.setenv("GERID_SIGNER", "chaveiro")
    state = auth.diagnose()
    assert state.token.estado is auth.Estado.AUSENTE and "inválido" in state.token.detalhe
    assert state.como_dict()["assinador"] == "chaveiro"


def test_mcp_diagnose_acrescenta_o_assinador(quiet, vault, pfx, monkeypatch):
    from gerid_adapter import mcp_server as mcp

    monkeypatch.setattr("gerid_adapter.net.gerid_status", lambda: {
        "tcp_443": "ok", "tcp_8443": "ok", "egress_ip": "1.2.3.4", "veredito": "rede ok"})
    result = mcp.do_diagnose()
    assert result["assinador"] == "pfx"
    assert {"problemas", "token", "pin", "totp", "rede_443", "rede_8443", "egress_ip", "veredito_rede"} <= set(result)


def test_cli_diagnose_diz_o_assinador(quiet, vault, pfx, monkeypatch, capsys):
    import argparse

    monkeypatch.setattr("gerid_adapter.net.gerid_status", lambda: {
        "tcp_443": "ok", "tcp_8443": "ok", "egress_ip": "1.2.3.4", "veredito": "rede ok"})
    vault[0][pfx[1]] = PFX_PASSWORD
    assert poc.cmd_diagnose(argparse.Namespace()) == 0
    out = capsys.readouterr().out
    assert "Assinador (pfx, GERID_SIGNER): Arquivo A1 titular.pfx" in out and "Senha do A1: ok" in out
    assert PFX_PASSWORD not in out


# --- CLI: check e pin-set -------------------------------------------------------------


def test_cli_check_pfx(vault, pfx, monkeypatch, capsys):
    import argparse

    vault[0][pfx[1]] = PFX_PASSWORD
    class Offline:
        def get(self, url):
            raise OSError("offline")

    monkeypatch.setattr(poc, "CasHttp", Offline)
    poc.cmd_check(argparse.Namespace(module=None))
    out = capsys.readouterr().out
    assert "Assinador: pfx (GERID_SIGNER)" in out and "FULANO DE TAL" in out and "senha do A1 no cofre: sim" in out
    assert PFX_PASSWORD not in out


def test_cli_pin_set_pfx_confere_a_senha_e_grava_no_id_do_assinador(pfx, monkeypatch, capsys):
    import argparse

    saved = {}
    monkeypatch.setattr(pin_mod.keyring, "set_password", lambda service, account, value: saved.update({account: value}))
    answers = iter([PFX_PASSWORD, PFX_PASSWORD])
    monkeypatch.setattr(pin_mod.getpass, "getpass", lambda prompt: next(answers))
    poc.cmd_pin_set(argparse.Namespace(module=None))
    assert saved == {pin_mod.account(pfx[1]): PFX_PASSWORD}
    assert PFX_PASSWORD not in capsys.readouterr().out

    saved.clear()
    answers = iter(["errada", "errada"])
    with pytest.raises(SystemExit, match="recusou a senha"):
        poc.cmd_pin_set(argparse.Namespace(module=None))
    assert saved == {}


def test_cli_pin_set_windows_nao_grava_nada(windows_store, monkeypatch, capsys):
    import argparse

    monkeypatch.setattr(pin_mod.keyring, "set_password", lambda *a: pytest.fail("gravou PIN para o windows"))
    assert poc.cmd_pin_set(argparse.Namespace(module=None)) == 1
    assert "não guarda PIN no cofre" in capsys.readouterr().out
