"""Contrato comum dos assinadores, contra as implementações testáveis sem hardware:
PKCS#11 (token.Token com um PyKCS11 simulado) e A1 (PKCS#12 gerado aqui em memória)."""

import hashlib
import types

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, Encoding, pkcs12
from tlslite.utils.rsakey import RSAKey

from gerid_adapter import token
from gerid_adapter.signers import PinError, Signer, open_signer
from gerid_adapter.signers import select as select_mod
from gerid_adapter.signers.base import DIGEST_INFO_PREFIXES, digest_info, split_digest_info
from gerid_adapter.signers.pfx import PfxSigner, sign_digest_info
from gerid_adapter.tlskey import Pkcs11RSAKey, SignerRSAKey
from tests.test_handshake import mutual_tls
from tests.test_token_select import AC, ROOT, RSA_KEY, leaf

PIN = "271828"
WRONG = "000000"
LEAF = leaf(cn="FULANO DE TAL:12345678901", cpf="12345678901")
MESSAGE = b"CertificateVerify do TLS 1.2"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in (token.CPF_ENV, token.SERIAL_ENV, "GERID_SIGNER", "GERID_PFX_PATH"):
        monkeypatch.delenv(name, raising=False)


# --- PKCS#11 simulado ---------------------------------------------------------


class P11Session:
    """Sessão PKCS#11 de um token com PIN: chaves privadas só aparecem depois do login."""

    def __init__(self, objects):
        self.objects = objects  # (classe, CKA_ID, DER ou None)
        self.logged = False
        self.login_calls = 0

    def findObjects(self, template):  # noqa: N802
        wanted = dict(template)
        found = []
        for index, (klass, ident, _) in enumerate(self.objects):
            if klass != wanted[token.PyKCS11.CKA_CLASS]:
                continue
            if token.PyKCS11.CKA_ID in wanted and bytes(wanted[token.PyKCS11.CKA_ID]) != ident:
                continue
            if klass == token.PyKCS11.CKO_PRIVATE_KEY and not self.logged:
                continue
            found.append(index)
        return found

    def getAttributeValue(self, index, attrs):  # noqa: N802
        _, ident, der = self.objects[index]
        values = {token.PyKCS11.CKA_ID: list(ident), token.PyKCS11.CKA_VALUE: list(der or b"")}
        return [values[a] for a in attrs]

    def login(self, pin, user):
        self.login_calls += 1
        if pin != PIN:
            raise token.PyKCS11.PyKCS11Error(token.PyKCS11.CKR_PIN_INCORRECT)
        self.logged = True

    def sign(self, key, data, mechanism):
        assert self.logged and mechanism.to_native().mechanism == token.PyKCS11.CKM_RSA_PKCS
        return list(sign_digest_info(RSA_KEY, bytes(data)))

    def logout(self):
        self.logged = False

    def closeSession(self):  # noqa: N802
        pass


class P11Lib:
    def __init__(self, session, flags=()):
        self.session, self.flags = session, flags

    def getTokenInfo(self, slot):  # noqa: N802
        return types.SimpleNamespace(label="TOKEN TESTE  ", serialNumber="SN0042  ", flags2text=lambda: list(self.flags))

    def openSession(self, slot, flags):  # noqa: N802
        return self.session


def _der(cert):
    return cert.public_bytes(Encoding.DER)


def make_token(monkeypatch, flags=()):
    CERT, PRIV = token.PyKCS11.CKO_CERTIFICATE, token.PyKCS11.CKO_PRIVATE_KEY
    session = P11Session(
        [(CERT, b"\x01", _der(LEAF)), (CERT, b"ac", _der(AC.cert)), (CERT, b"raiz", _der(ROOT.cert)), (PRIV, b"\x01", None)]
    )
    lib = P11Lib(session, flags)
    monkeypatch.setattr(token, "detect", lambda module=None: ("fake-pkcs11.so", lib, 0))
    return token.Token(None)


# --- A1 ------------------------------------------------------------------------

PFX_PASSWORD = "senha-do-a1"


def make_pfx(tmp_path, password=PFX_PASSWORD):
    data = pkcs12.serialize_key_and_certificates(
        b"titular", RSA_KEY, LEAF, [AC.cert, ROOT.cert], BestAvailableEncryption(password.encode())
    )
    path = tmp_path / "titular.pfx"
    path.write_bytes(data)
    return path


# --- contrato ------------------------------------------------------------------


@pytest.fixture(params=["pkcs11", "pfx"])
def signer(request, monkeypatch, tmp_path):
    if request.param == "pkcs11":
        made = make_token(monkeypatch)
        made.device_attempts = lambda: made.session.login_calls
    else:
        made = PfxSigner(make_pfx(tmp_path))
        calls = []
        real = pkcs12.load_key_and_certificates

        def counting(*args, **kwargs):
            calls.append(1)
            return real(*args, **kwargs)

        monkeypatch.setattr(pkcs12, "load_key_and_certificates", counting)
        made.device_attempts = lambda: len(calls)
    yield made
    made.close()


def unlocked_key(signer):
    signer.unlock(PIN if signer.kind == "pkcs11" else PFX_PASSWORD)
    ident, chain = signer.end_entity()
    return signer.private_key(ident), chain


def verify(signature, message=MESSAGE):
    LEAF.public_key().verify(bytes(signature), message, padding.PKCS1v15(), hashes.SHA256())


def test_e_um_signer(signer):
    assert isinstance(signer, Signer)
    assert signer.kind in ("pkcs11", "pfx") and signer.label


def test_cadeia_sem_a_raiz_e_assinatura_de_digestinfo(signer):
    key, chain = unlocked_key(signer)
    assert chain == [LEAF, AC.cert]
    verify(signer.sign_pkcs1(key, digest_info("sha256", hashlib.sha256(MESSAGE).digest())))


def test_hash_cru_com_hash_alg(signer):
    key, _ = unlocked_key(signer)
    verify(signer.sign_pkcs1(key, hashlib.sha256(MESSAGE).digest(), hash_alg="sha256"))


@pytest.mark.parametrize("hash_alg", [None, "sha256"])
def test_chave_do_tlslite_assina_pelo_assinador(signer, hash_alg):
    key, chain = unlocked_key(signer)
    rsa_key = SignerRSAKey(signer, key, chain[0].public_key().public_numbers())
    digest = bytearray(hashlib.sha256(MESSAGE).digest())
    data = digest if hash_alg else RSAKey.addPKCS1Prefix(digest, "sha256")
    signature = rsa_key.sign(data, "pkcs1", hash_alg)
    verify(signature)
    assert rsa_key.signatures == 1 and rsa_key.token is signer


def test_pin_errado_e_uma_tentativa_so(signer):
    with pytest.raises(PinError) as first:
        signer.unlock(WRONG)
    attempts = signer.device_attempts()
    assert attempts == 1
    with pytest.raises(PinError):
        signer.unlock(PIN if signer.kind == "pkcs11" else PFX_PASSWORD)
    assert signer.device_attempts() == attempts  # o segundo unlock nem chega ao dispositivo
    for text in (str(first.value), repr(first.value), repr(signer)):
        assert WRONG not in text and PIN not in text and PFX_PASSWORD not in text


def test_serie_pedida_que_nao_existe_e_erro(signer, monkeypatch):
    signer.unlock(PIN if signer.kind == "pkcs11" else PFX_PASSWORD)
    monkeypatch.setenv(token.SERIAL_ENV, "0xDEADBEEF")
    with pytest.raises(RuntimeError, match="GERID_CERT_SERIAL"):
        signer.end_entity()
    monkeypatch.setenv(token.SERIAL_ENV, format(LEAF.serial_number, "X"))
    assert signer.end_entity()[1][0] == LEAF


def test_candidatos_so_com_dados_publicos(signer):
    signer.unlock(PIN if signer.kind == "pkcs11" else PFX_PASSWORD)
    rows = signer.certificate_candidates()
    assert [r["motivo"] for r in rows] == [None]
    assert set(rows[0]) == {"cn", "valido_de", "valido_ate", "serie", "motivo"}


def test_pin_id(signer):
    signer.unlock(PIN if signer.kind == "pkcs11" else PFX_PASSWORD)
    leaf_cert = signer.end_entity()[1][0]
    if signer.kind == "pkcs11":
        assert signer.pin_id(leaf_cert) == "SN0042"
    else:
        assert signer.pin_id(leaf_cert).startswith("pfx-sha256:")


# --- PKCS#11: o que o Token já fazia continua igual -----------------------------------


def test_token_interface_antiga(monkeypatch):
    tok = make_token(monkeypatch)
    assert (tok.label, tok.serial, tok.module) == ("TOKEN TESTE", "SN0042", "fake-pkcs11.so")
    ident, chain = tok.end_entity()  # sem login
    assert tok.session.login_calls == 0
    tok.login(PIN)
    key = Pkcs11RSAKey(tok, tok.private_key(ident), chain[0].public_key().public_numbers())
    verify(key.sign(RSAKey.addPKCS1Prefix(bytearray(hashlib.sha256(MESSAGE).digest()), "sha256")))
    tok.close()
    assert tok.session.logged is False


def test_token_com_tentativa_errada_anterior_nao_tenta(monkeypatch):
    tok = make_token(monkeypatch, flags=["CKF_USER_PIN_COUNT_LOW"])
    with pytest.raises(PinError, match="tentativa de PIN errada"):
        tok.unlock(PIN)
    assert tok.session.login_calls == 0


def test_pin_error_continua_importavel_de_token():
    assert token.PinError is PinError


# --- A1 ------------------------------------------------------------------------


def test_pfx_sem_senha_nao_lista(tmp_path):
    signer = PfxSigner(make_pfx(tmp_path))
    with pytest.raises(RuntimeError, match="senha"):
        signer.end_entity()


def test_pfx_senha_no_construtor_e_repr_sem_segredo(tmp_path):
    signer = PfxSigner(make_pfx(tmp_path), PFX_PASSWORD)
    assert signer.end_entity()[1] == [LEAF, AC.cert]
    assert PFX_PASSWORD not in repr(signer) and "PRIVATE" not in repr(signer)


def test_pfx_arquivo_ausente(tmp_path):
    with pytest.raises(RuntimeError, match="Não consegui ler"):
        PfxSigner(tmp_path / "nao-existe.pfx")


def test_handshake_mtls_com_assinador_a1(tmp_path):
    signer = PfxSigner(make_pfx(tmp_path), PFX_PASSWORD)
    ident, chain = signer.end_entity()
    key = SignerRSAKey(signer, signer.private_key(ident), chain[0].public_key().public_numbers())
    received = mutual_tls(chain, key)
    assert key.signatures == 1
    assert received.x509List[0].bytes == bytearray(_der(LEAF))


# --- DigestInfo ------------------------------------------------------------------


def test_prefixos_iguais_aos_do_tlslite():
    for name, prefix in DIGEST_INFO_PREFIXES.items():
        assert prefix == bytes(RSAKey._pkcs1Prefixes[name])
    digest = hashlib.sha384(b"x").digest()
    assert split_digest_info(digest_info("sha384", digest)) == ("sha384", digest)
    with pytest.raises(ValueError):
        split_digest_info(b"\x00" * 32)


# --- open_signer -----------------------------------------------------------------


class Marker:
    def __init__(self, *args, **kwargs):
        self.args = args


def test_open_signer_padrao_e_pkcs11(monkeypatch):
    monkeypatch.setattr(token, "Token", Marker)
    assert open_signer(module="lib.so").args == ("lib.so",)
    monkeypatch.setenv("GERID_SIGNER", "PKCS11")
    assert isinstance(open_signer(), Marker)


def test_open_signer_invalido():
    with pytest.raises(ValueError, match="inválido"):
        open_signer("chaveiro")


def test_open_signer_pfx(tmp_path, monkeypatch):
    with pytest.raises(RuntimeError, match="GERID_PFX_PATH"):
        open_signer("pfx")
    monkeypatch.setenv("GERID_PFX_PATH", str(make_pfx(tmp_path)))
    signer = open_signer("pfx", password=PFX_PASSWORD)
    assert isinstance(signer, PfxSigner) and signer.end_entity()[1][0] == LEAF


def _no_token(module=None):
    raise RuntimeError("Nenhum token conectado. Bibliotecas que não abriram: x.")


def test_auto_no_windows_cai_para_o_repositorio(monkeypatch):
    from gerid_adapter.signers import windows

    monkeypatch.setattr(token, "Token", _no_token)
    monkeypatch.setattr(windows, "WindowsStoreSigner", Marker)
    monkeypatch.setattr(select_mod.sys, "platform", "win32")
    assert isinstance(open_signer("auto"), Marker)


def test_auto_fora_do_windows_mantem_o_erro_do_pkcs11(monkeypatch):
    monkeypatch.setattr(token, "Token", _no_token)
    monkeypatch.setattr(select_mod.sys, "platform", "linux")
    with pytest.raises(RuntimeError, match="Nenhum token conectado"):
        open_signer("auto")


def test_auto_com_dois_tokens_nao_cai_para_o_repositorio(monkeypatch):
    def two(module=None):
        raise RuntimeError("Mais de um token conectado (2); deixe só um.")

    monkeypatch.setattr(token, "Token", two)
    monkeypatch.setattr(select_mod.sys, "platform", "win32")
    with pytest.raises(RuntimeError, match="Mais de um token"):
        open_signer("auto")


def test_auto_achando_token_usa_pkcs11(monkeypatch):
    monkeypatch.setattr(token, "Token", Marker)
    monkeypatch.setattr(select_mod.sys, "platform", "win32")
    assert isinstance(open_signer("auto"), Marker)
