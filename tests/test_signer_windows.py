"""Assinador do repositório do Windows.

Duas partes:
- a lógica (seleção, PIN em uma tentativa, recusa de janela, liberação de handles) com a API nativa
  trocada por uma falsa: roda em qualquer sistema e cobre o caminho do PIN de smartcard, que sem
  hardware não dá para exercitar de verdade;
- no Windows, um certificado autoassinado com chave RSA de software criado em CurrentUser\\My
  (provedor "Microsoft Software Key Storage Provider"), usado pelas chamadas ctypes reais e num
  handshake mTLS local; o certificado e a chave são removidos no fim, mesmo em falha.
"""

import hashlib
import os
import subprocess
import sys
import warnings

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import Encoding

from gerid_adapter import token
from gerid_adapter.signers import PinError
from gerid_adapter.signers import windows
from gerid_adapter.signers.base import digest_info, sha1_thumbprint
from gerid_adapter.signers.pfx import sign_digest_info
from gerid_adapter.signers.windows import WindowsStoreSigner
from gerid_adapter.tlskey import SignerRSAKey
from tests.test_handshake import mutual_tls
from tests.test_token_select import AC, ROOT, RSA_KEY, leaf

PIN = "135790"
MESSAGE = b"CertificateVerify"
SMARTCARD = "Microsoft Smart Card Key Storage Provider"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv(token.CPF_ENV, raising=False)
    monkeypatch.delenv(token.SERIAL_ENV, raising=False)


def verify(cert, signature, message=MESSAGE):
    cert.public_key().verify(bytes(signature), message, padding.PKCS1v15(), hashes.SHA256())


# --- API nativa falsa -----------------------------------------------------------------


class FakeApi:
    """Faz o papel de _Win32: um repositório My com certificados e um CA com a intermediária."""

    def __init__(self, my, ca=(), set_pin_status=0, sign_status=0):
        self.stores = {"My": list(my), "CA": list(ca)}
        self.set_pin_status, self.sign_status = set_pin_status, sign_status
        self.calls = []
        self.open, self.keys = set(), set()

    def open_store(self, name):
        self.open.add(name)
        return name

    def close_store(self, store):
        self.open.discard(store)

    def certificates(self, store):
        return [(c.public_bytes(Encoding.DER), provider) for c, provider in self.stores[store]]

    def acquire_key(self, store, thumbprint):
        self.calls.append("acquire")
        handle = 100 + len(self.keys)
        self.keys.add(handle)
        return handle, True

    def free_key(self, handle):
        self.keys.discard(handle)

    def set_pin(self, handle, pin):
        self.calls.append(("set_pin", pin))
        return self.set_pin_status

    def sign(self, handle, data, alg_id):
        self.calls.append(("sign", alg_id))
        if self.sign_status:
            return self.sign_status, None
        return 0, sign_digest_info(RSA_KEY, data, alg_id and alg_id.lower())


LEAF = leaf(cn="FULANO DE TAL:12345678901", cpf="12345678901")
ORPHAN = leaf(cn="SEM CHAVE:12345678901", cpf="12345678901", days_left=900)


def fake_signer(provider=SMARTCARD, **kwargs):
    api = FakeApi([(LEAF, provider), (ORPHAN, None)], ca=[(AC.cert, None), (ROOT.cert, None)], **kwargs)
    return WindowsStoreSigner(api=api), api


def test_escolhe_so_certificado_com_chave_e_monta_cadeia_com_o_repositorio_ca():
    signer, _ = fake_signer()
    ident, chain = signer.end_entity()
    assert ident == sha1_thumbprint(LEAF.public_bytes(Encoding.DER))
    assert chain == [LEAF, AC.cert]
    rows = {r["cn"]: r["motivo"] for r in signer.certificate_candidates()}
    assert "sem chave privada" in rows["SEM CHAVE:12345678901"]
    assert signer.provider(ident) == SMARTCARD and signer.pin_required
    assert signer.pin_id(LEAF).startswith("cert-sha256:") and signer.serial is None


def test_pin_vai_para_a_chave_antes_de_assinar():
    signer, api = fake_signer()
    ident, _ = signer.end_entity()
    signer.unlock(PIN)
    key = signer.private_key(ident)
    verify(LEAF, signer.sign_pkcs1(key, digest_info("sha256", hashlib.sha256(MESSAGE).digest())))
    assert api.calls == ["acquire", ("set_pin", PIN), ("sign", None)]


def test_hash_alg_usa_o_identificador_cng():
    signer, api = fake_signer()
    ident, _ = signer.end_entity()
    signer.unlock(PIN)
    key = SignerRSAKey(signer, signer.private_key(ident), LEAF.public_key().public_numbers())
    verify(LEAF, key.sign(bytearray(hashlib.sha256(MESSAGE).digest()), "pkcs1", "sha256"))
    assert api.calls[-1] == ("sign", "SHA256")


@pytest.mark.parametrize("where", ["set_pin", "sign"])
@pytest.mark.parametrize("code", [windows.SCARD_W_WRONG_CHV, windows.NTE_INCORRECT_PASSWORD, windows.SCARD_W_CHV_BLOCKED])
def test_pin_recusado_vira_pin_error_e_nao_se_repete(where, code):
    signer, api = fake_signer(**{f"{where}_status": code})
    ident, _ = signer.end_entity()
    signer.unlock(PIN)
    with pytest.raises(PinError) as error:
        key = signer.private_key(ident)
        signer.sign_pkcs1(key, digest_info("sha256", hashlib.sha256(MESSAGE).digest()))
    calls = len(api.calls)
    for retry in (lambda: signer.unlock(PIN), lambda: signer.private_key(ident), lambda: signer.sign_pkcs1(ident, b"x")):
        with pytest.raises(PinError):
            retry()
    assert len(api.calls) == calls  # nada mais chega ao dispositivo
    assert PIN not in str(error.value) and PIN not in repr(signer)


@pytest.mark.parametrize("code", [windows.NTE_SILENT_CONTEXT, windows.NTE_UI_REQUIRED])
def test_sem_pin_e_chave_que_pede_janela_falha_com_mensagem(code):
    signer, _ = fake_signer(sign_status=code)
    ident, _ = signer.end_entity()
    key = signer.private_key(ident)
    with pytest.raises(RuntimeError, match="pede interação.*Informe o PIN"):
        signer.sign_pkcs1(key, digest_info("sha256", hashlib.sha256(MESSAGE).digest()))


def test_chave_de_software_nao_recebe_pin():
    signer, api = fake_signer(provider="Microsoft Software Key Storage Provider")
    ident, _ = signer.end_entity()
    assert not signer.pin_required
    signer.unlock(PIN)
    signer.sign_pkcs1(signer.private_key(ident), digest_info("sha256", hashlib.sha256(MESSAGE).digest()))
    assert not any(isinstance(c, tuple) and c[0] == "set_pin" for c in api.calls)


def test_outro_erro_nao_e_pin_error():
    signer, _ = fake_signer(sign_status=windows.SCARD_E_NO_SMARTCARD)
    ident, _ = signer.end_entity()
    with pytest.raises(RuntimeError, match="SCARD_E_NO_SMARTCARD") as error:
        signer.sign_pkcs1(signer.private_key(ident), b"\x00")
    assert not isinstance(error.value, PinError)


def test_close_libera_chaves_e_repositorios():
    signer, api = fake_signer()
    ident, _ = signer.end_entity()
    signer.private_key(ident)
    assert api.keys and api.open == {"My", "CA"}
    signer.close()
    assert not api.keys and not api.open


def test_classificacao_dos_codigos():
    assert windows.classify(windows.SCARD_W_WRONG_CHV) == "pin"
    assert windows.classify(windows.NTE_SILENT_CONTEXT - 2**32) == "interaction"  # SECURITY_STATUS com sinal
    assert windows.classify(0x80090016) == "other"


def test_fora_do_windows_instanciar_da_erro_claro(monkeypatch):
    monkeypatch.setattr(windows.sys, "platform", "linux")
    with pytest.raises(RuntimeError, match="só funciona no Windows"):
        WindowsStoreSigner()


# --- Windows de verdade ------------------------------------------------------------

# O provedor Cert: e New-SelfSignedCertificate vêm destes módulos; importá-los explicitamente evita
# depender do autoload (que falha no runner do GitHub quando o PSModulePath é o do PowerShell 7).
POWERSHELL_PRELUDE = "$ErrorActionPreference = 'Stop'; Import-Module Microsoft.PowerShell.Security; Import-Module PKI\n"
POWERSHELL_CREATE = POWERSHELL_PRELUDE + r"""
$c = New-SelfSignedCertificate -Subject 'CN=GERID TESTE AUTOMATIZADO:12345678901' `
  -CertStoreLocation Cert:\CurrentUser\My -Provider 'Microsoft Software Key Storage Provider' `
  -KeyAlgorithm RSA -KeyLength 2048 -KeyUsage DigitalSignature -KeyExportPolicy NonExportable `
  -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.2') -NotAfter (Get-Date).AddDays(2)
Write-Output $c.Thumbprint
Write-Output $c.SerialNumber
"""
POWERSHELL_DELETE = POWERSHELL_PRELUDE + r"""
$p = 'Cert:\CurrentUser\My\{thumb}'
if (Test-Path $p) {{ Remove-Item -Path $p -DeleteKey }}
"""


def _powershell(script):
    # Sem o PSModulePath herdado (o do PowerShell 7 esconde os módulos do Windows PowerShell 5.1).
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    return subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, timeout=120, env=env,
    )


def _skip(reason):
    # O CI roda `pytest -q` sem -rs: o aviso faz o motivo aparecer no resumo mesmo assim.
    warnings.warn(f"Testes reais do assinador Windows pulados: {reason}", stacklevel=2)
    pytest.skip(reason)


@pytest.fixture(scope="module")
def store_cert():
    """(thumbprint, série) de um certificado com chave RSA de software em CurrentUser\\My; removido no fim."""
    try:
        made = _powershell(POWERSHELL_CREATE)
    except (OSError, subprocess.TimeoutExpired) as error:
        _skip(f"PowerShell indisponível para criar o certificado de teste: {error}")
    lines = made.stdout.split()
    if made.returncode != 0 or len(lines) < 2:  # stdout também, para diagnóstico
        made.stderr = (made.stderr or "") + " | stdout: " + (made.stdout or "")
        _skip(f"Não deu para criar o certificado de teste em CurrentUser\\My: {made.stderr.strip()[:300]}")
    thumb, serial = lines[-2], lines[-1]
    try:
        yield thumb, serial
    finally:
        removed = _powershell(POWERSHELL_DELETE.format(thumb=thumb))
        assert removed.returncode == 0, f"certificado de teste {thumb} não foi removido: {removed.stderr}"


win_only = pytest.mark.skipif(sys.platform != "win32", reason="repositório de certificados + CNG só existem no Windows")


@pytest.fixture
def real_signer(store_cert, monkeypatch):
    thumb, serial = store_cert
    monkeypatch.setenv(token.SERIAL_ENV, serial)  # a máquina pode ter outros certificados (reais) em My
    signer = WindowsStoreSigner()
    yield signer, bytes.fromhex(thumb)
    signer.close()


@win_only
def test_windows_enumera_seleciona_e_assina_digestinfo(real_signer):
    signer, thumb = real_signer
    ident, chain = signer.end_entity()
    assert ident == thumb and len(chain) == 1
    assert signer.provider(ident) == "Microsoft Software Key Storage Provider"
    key = signer.private_key(ident)
    verify(chain[0], signer.sign_pkcs1(key, digest_info("sha256", hashlib.sha256(MESSAGE).digest())))
    verify(chain[0], signer.sign_pkcs1(key, hashlib.sha256(MESSAGE).digest(), hash_alg="sha256"))


@win_only
def test_windows_pin_em_chave_de_software_e_ignorado(real_signer):
    signer, _ = real_signer
    ident, chain = signer.end_entity()
    signer.unlock(PIN)
    verify(chain[0], signer.sign_pkcs1(signer.private_key(ident), hashlib.sha256(MESSAGE).digest(), hash_alg="sha256"))


@win_only
def test_windows_handshake_mtls(real_signer):
    signer, _ = real_signer
    ident, chain = signer.end_entity()
    key = SignerRSAKey(signer, signer.private_key(ident), chain[0].public_key().public_numbers())
    received = mutual_tls(chain, key)
    assert key.signatures == 1
    assert received.x509List[0].bytes == bytearray(chain[0].public_bytes(Encoding.DER))


@win_only
def test_windows_close_libera_handles(real_signer):
    signer, _ = real_signer
    ident, _ = signer.end_entity()
    signer.private_key(ident)
    signer.close()
    assert signer._keys == {} and signer._store is None and signer._ca_store is None
    signer.close()  # idempotente
