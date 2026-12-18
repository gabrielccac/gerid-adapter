"""Escolha do certificado de titular e montagem da cadeia, com certificados gerados aqui (sem hardware)."""

from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from gerid_adapter import token

NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)
RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
EC_KEY = ec.generate_private_key(ec.SECP256R1())


def _name(cn, ou=None):
    attrs = [x509.NameAttribute(NameOID.COUNTRY_NAME, "BR"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ICP-Brasil")]
    if ou:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou))
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
    return x509.Name(attrs)


def _octet(text):
    data = text.encode("ascii")
    return bytes([0x04, len(data)]) + data


class CA:
    def __init__(self, cn, issuer=None, key=None, ski=True, aki=True):
        self.key = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.name = _name(cn)
        parent = issuer or self
        builder = (
            x509.CertificateBuilder()
            .subject_name(self.name)
            .issuer_name(parent.name)
            .public_key(self.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - timedelta(days=3650))
            .not_valid_after(NOW + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        )
        if ski:
            builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), critical=False)
        if aki:
            builder = builder.add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(parent.key.public_key()), critical=False
            )
        self.cert = builder.sign(parent.key, hashes.SHA256())


ROOT = CA("AC Raiz")
AC = CA("AC Intermediaria", issuer=ROOT)


def leaf(
    cn="FULANO DE TAL:12345678901",
    cpf=None,
    cnpj=None,
    days_left=365,
    starts=-30,
    key=RSA_KEY,
    eku=(ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.EMAIL_PROTECTION),
    digital_signature=True,
    serial=None,
    issuer=AC,
    ou=None,
):
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn, ou))
        .issuer_name(issuer.name)
        .public_key(key.public_key())
        .serial_number(serial or x509.random_serial_number())
        .not_valid_before(NOW + timedelta(days=starts))
        .not_valid_after(NOW + timedelta(days=days_left))
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()), critical=False)
    )
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage(list(eku)), critical=False)
    if digital_signature is not None:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=digital_signature,
                content_commitment=True,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    others = []
    if cpf:
        others.append(x509.OtherName(token.OID_PF_DADOS, _octet("01011980" + cpf + "0" * 11 + "0" * 15)))
    if cnpj:
        others.append(x509.OtherName(token.OID_PJ_CNPJ, _octet(cnpj)))
    if others:
        builder = builder.add_extension(x509.SubjectAlternativeName(others), critical=False)
    return builder.sign(issuer.key, hashes.SHA256())


def select(*leaves, extra=(ROOT.cert, AC.cert), env=None, **kwargs):
    certs = [(bytes([i + 1]), cert) for i, cert in enumerate(leaves)] + [(b"ac", c) for c in extra]
    return token.select_certificate(certs, now=NOW, env=env or {}, **kwargs)


def chosen(selection):
    assert selection.error is None, selection.error
    return selection.chosen[1]


def test_um_unico_titular_valido_e_escolhido():
    cert = leaf()
    assert chosen(select(cert)) is cert


def test_certificados_de_ac_nao_sao_candidatos():
    selection = select()
    assert selection.chosen is None
    assert "só certificados de AC" in selection.error


def test_vencido_e_descartado_ao_lado_do_renovado():
    old, new = leaf(days_left=-10), leaf(days_left=700)
    selection = select(old, new)
    assert chosen(selection) is new
    assert selection.rows[0].motivo.startswith("vencido em")


def test_todos_vencidos_cita_o_vencimento_mais_recente():
    selection = select(leaf(days_left=-100, starts=-400), leaf(days_left=-10))
    expected = (NOW - timedelta(days=10)).strftime("%d/%m/%Y")
    assert selection.chosen is None
    assert f"o mais recente venceu em {expected}" in selection.error


def test_ainda_nao_valido_e_descartado():
    future, ok = leaf(starts=5), leaf()
    selection = select(future, ok)
    assert chosen(selection) is ok
    assert selection.rows[0].motivo.startswith("só vale a partir de")


def test_sem_client_auth_e_descartado():
    sign_only, auth = leaf(eku=[ExtendedKeyUsageOID.EMAIL_PROTECTION], days_left=900), leaf()
    selection = select(sign_only, auth)
    assert chosen(selection) is auth
    assert "clientAuth" in selection.rows[0].motivo


def test_key_usage_sem_digital_signature_e_descartado():
    bad, ok = leaf(digital_signature=False, days_left=900), leaf()
    selection = select(bad, ok)
    assert chosen(selection) is ok
    assert "digitalSignature" in selection.rows[0].motivo


def test_sem_extensoes_de_uso_nao_descarta():
    cert = leaf(eku=None, digital_signature=None)
    assert chosen(select(cert)) is cert


def test_chave_nao_rsa_e_descartada():
    ecc, ok = leaf(key=EC_KEY, days_left=900), leaf()
    selection = select(ecc, ok)
    assert chosen(selection) is ok
    assert "não é RSA" in selection.rows[0].motivo


def test_so_chave_ec_da_erro_claro():
    selection = select(leaf(key=EC_KEY))
    assert selection.chosen is None
    assert "não é RSA" in selection.error


def test_chave_privada_visivel_descarta_o_certificado_sem_par():
    orphan, paired = leaf(days_left=900), leaf()
    selection = select(orphan, paired, private_ids={b"\x02"})
    assert chosen(selection) is paired
    assert "sem chave privada" in selection.rows[0].motivo


def test_chave_publica_casando_outro_candidato_descarta_o_sem_par():
    orphan, paired = leaf(days_left=900), leaf()
    selection = select(orphan, paired, public_ids={b"\x02"})
    assert chosen(selection) is paired
    assert "sem par de chaves" in selection.rows[0].motivo


def test_sem_evidencia_de_chave_nao_descarta():
    # Nenhuma chave visível (token sem login) ou chaves que não casam com ninguém: ninguém sai por isso.
    cert = leaf()
    assert chosen(select(cert)) is cert
    assert chosen(select(cert, public_ids={b"\x09"})) is cert


def test_e_cpf_preferido_a_e_cnpj():
    pj = leaf(cn="EMPRESA LTDA:12345678000199", cnpj="12345678000199", days_left=900)
    pf = leaf(cn="FULANO DE TAL:12345678901", cpf="12345678901")
    selection = select(pj, pf)
    assert chosen(selection) is pf
    assert "e-CNPJ preterido" in selection.rows[0].motivo


def test_mesmo_titular_fica_com_a_validade_mais_longa():
    assinatura = leaf(cpf="12345678901", days_left=400, ou="Assinatura")
    autenticacao = leaf(cpf="12345678901", days_left=800, ou="Autenticacao")
    selection = select(assinatura, autenticacao)
    assert chosen(selection) is autenticacao
    assert selection.rows[0].motivo.startswith("preterido")


def test_titulares_diferentes_sem_preferencia_e_erro_listando_candidatos():
    a = leaf(cn="FULANO:11111111111", cpf="11111111111", serial=0xABC)
    b = leaf(cn="BELTRANO:22222222222", cpf="22222222222", serial=0xDEF, days_left=900)
    selection = select(a, b)
    assert selection.chosen is None
    assert "titulares diferentes" in selection.error
    assert "FULANO:11111111111" in selection.error and "série ABC" in selection.error
    assert "série DEF" in selection.error and "GERID_CERT_CPF" in selection.error


def test_preferencia_por_cpf_no_other_name():
    a = leaf(cn="FULANO", cpf="11111111111", days_left=900)
    b = leaf(cn="BELTRANO", cpf="22222222222")
    assert chosen(select(a, b, env={"GERID_CERT_CPF": "222.222.222-22"})) is b


def test_preferencia_por_cpf_no_cn_quando_nao_ha_other_name():
    a = leaf(cn="FULANO:11111111111", days_left=900)
    b = leaf(cn="BELTRANO:22222222222")
    assert chosen(select(a, b, env={"GERID_CERT_CPF": "22222222222"})) is b


def test_preferencia_por_cpf_que_nao_existe_no_token_e_erro():
    selection = select(leaf(cpf="11111111111"), env={"GERID_CERT_CPF": "99999999999"})
    assert selection.chosen is None
    assert "corresponde a GERID_CERT_CPF" in selection.error


def test_cpf_mal_formado_e_erro():
    selection = select(leaf(), env={"GERID_CERT_CPF": "123"})
    assert "11 dígitos" in selection.error


@pytest.mark.parametrize("value", ["0x1A2B3C", "1a2b3c", "1A:2B:3C", str(0x1A2B3C)])
def test_preferencia_por_serie_hex_ou_decimal(value):
    a = leaf(cn="FULANO:11111111111", serial=0x1A2B3C)
    b = leaf(cn="BELTRANO:22222222222", serial=0x999999, days_left=900)
    assert chosen(select(a, b, env={"GERID_CERT_SERIAL": value})) is a


def test_mesmo_titular_e_mesma_validade_e_ambiguo():
    a, b = leaf(cpf="12345678901", serial=1), leaf(cpf="12345678901", serial=2)
    selection = select(a, b)
    assert selection.chosen is None
    assert "GERID_CERT_SERIAL" in selection.error


def test_listagem_publica_tem_so_cn_validade_serie_e_motivo():
    old, new = leaf(days_left=-1, serial=0x10), leaf(serial=0x20)
    rows = [r.public() for r in select(old, new).rows]
    assert set(rows[0]) == {"cn", "valido_de", "valido_ate", "serie", "motivo"}
    assert rows[0]["serie"] == "10" and rows[0]["motivo"].startswith("vencido")
    assert rows[1]["serie"] == "20" and rows[1]["motivo"] is None


def test_cpf_do_other_name():
    assert token.cert_cpf(leaf(cn="SEM NUMERO", cpf="98765432100")) == "98765432100"
    assert token.cert_cnpj(leaf(cn="EMPRESA", cnpj="12345678000199")) == "12345678000199"


# --- cadeia ---------------------------------------------------------------


def test_cadeia_sobe_ate_a_raiz_sem_incluir_a_raiz():
    cert = leaf()
    assert token.build_chain(cert, [cert, ROOT.cert, AC.cert]) == [cert, AC.cert]


def test_duas_acs_com_o_mesmo_subject_desempatam_por_aki_ski():
    other = CA("AC Intermediaria", issuer=ROOT)  # mesmo subject, outra chave
    cert = leaf()
    for order in ([other.cert, AC.cert], [AC.cert, other.cert]):
        assert token.build_chain(cert, [cert, ROOT.cert, *order]) == [cert, AC.cert]


def test_mesmo_subject_sem_aki_desempata_pela_assinatura():
    other = CA("AC Intermediaria", issuer=ROOT, ski=False)
    plain = CA("AC Intermediaria", issuer=ROOT, ski=False, key=AC.key)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name("SEM AKI"))
        .issuer_name(plain.name)
        .public_key(RSA_KEY.public_key())
        .serial_number(1)
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=1))
    )
    cert = builder.sign(AC.key, hashes.SHA256())
    for order in ([other.cert, plain.cert], [plain.cert, other.cert]):
        assert token.build_chain(cert, [cert, ROOT.cert, *order]) == [cert, plain.cert]


def test_laco_entre_acs_nao_trava():
    key_a = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_b = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def ca(subject, issuer, key, signer):
        return (
            x509.CertificateBuilder()
            .subject_name(_name(subject))
            .issuer_name(_name(issuer))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - timedelta(days=1))
            .not_valid_after(NOW + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(signer, hashes.SHA256())
        )

    a, b = ca("A", "B", key_a, key_b), ca("B", "A", key_b, key_a)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name("FOLHA"))
        .issuer_name(_name("A"))
        .public_key(RSA_KEY.public_key())
        .serial_number(1)
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=1))
        .sign(key_a, hashes.SHA256())
    )
    assert token.build_chain(cert, [cert, a, b]) == [cert, a, b]


def test_emissor_ausente_para_na_folha():
    cert = leaf()
    assert token.build_chain(cert, [cert]) == [cert]


# --- Token com um PyKCS11 simulado ----------------------------------------


class FakeSession:
    """Sessão PKCS#11 sem login: certificados e chaves públicas visíveis; privadas, só se `logged`."""

    def __init__(self, objects, private_visible=False):
        self.objects = objects  # lista de (classe, CKA_ID, DER ou None)
        self.private_visible = private_visible
        self.calls = []

    def findObjects(self, template):  # noqa: N802
        wanted = dict(template)
        self.calls.append(wanted[token.PyKCS11.CKA_CLASS])
        found = []
        for index, (klass, _ident, _) in enumerate(self.objects):
            if klass != wanted[token.PyKCS11.CKA_CLASS]:
                continue
            if klass == token.PyKCS11.CKO_PRIVATE_KEY and not self.private_visible:
                continue
            found.append(index)
        return found

    def getAttributeValue(self, index, attrs):  # noqa: N802
        _, ident, der = self.objects[index]
        values = {token.PyKCS11.CKA_ID: list(ident), token.PyKCS11.CKA_VALUE: list(der or b"")}
        return [values[a] for a in attrs]

    def login(self, *args):  # pragma: no cover - a seleção nunca pode chegar aqui
        raise AssertionError("a seleção não pode fazer login")


def fake_token(objects, private_visible=False):
    tok = object.__new__(token.Token)
    tok.session = FakeSession(objects, private_visible)
    tok.logged_in = False
    return tok


def _der(cert):
    from cryptography.hazmat.primitives.serialization import Encoding

    return cert.public_bytes(Encoding.DER)


@pytest.fixture
def frozen_now(monkeypatch):
    real = token.select_certificate
    monkeypatch.setattr(token, "select_certificate", lambda *a, **k: real(*a, now=NOW, env={}, **k))


def test_token_end_entity_escolhe_sem_login_e_devolve_cadeia(frozen_now):
    CERT, PUB, PRIV = token.PyKCS11.CKO_CERTIFICATE, token.PyKCS11.CKO_PUBLIC_KEY, token.PyKCS11.CKO_PRIVATE_KEY
    old, new = leaf(days_left=-5), leaf(days_left=500)
    tok = fake_token(
        [
            (CERT, b"\x01", _der(old)),
            (CERT, b"\x02", _der(new)),
            (CERT, b"ac", _der(AC.cert)),
            (CERT, b"raiz", _der(ROOT.cert)),
            (PUB, b"\x02", None),
            (PRIV, b"\x02", None),
        ]
    )
    ident, chain = tok.end_entity()
    assert ident == b"\x02"
    assert chain == [new, AC.cert]
    rows = tok.certificate_candidates()
    assert [r["motivo"] is None for r in rows] == [False, True]


def test_token_com_chaves_privadas_visiveis_descarta_o_sem_par(frozen_now):
    CERT, PRIV = token.PyKCS11.CKO_CERTIFICATE, token.PyKCS11.CKO_PRIVATE_KEY
    orphan, paired = leaf(days_left=900), leaf()
    tok = fake_token([(CERT, b"\x01", _der(orphan)), (CERT, b"\x02", _der(paired)), (PRIV, b"\x02", None)], True)
    assert tok.end_entity()[0] == b"\x02"


def test_token_sem_candidato_levanta_erro_claro(frozen_now):
    tok = fake_token([(token.PyKCS11.CKO_CERTIFICATE, b"\x01", _der(leaf(days_left=-3)))])
    with pytest.raises(RuntimeError, match="estão vencidos"):
        tok.end_entity()
