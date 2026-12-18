"""Acesso ao token A3 via PKCS#11: certificados (sem login) e chave privada (com login)."""

import os
import sys
from dataclasses import dataclass
from datetime import datetime, timezone

import PyKCS11
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa

from gerid_adapter.signers.base import PinError, Signer, digest_info

DEFAULT_MODULES = {
    "darwin": "/Applications/tokenadmin.app/Contents/Frameworks/libaetpkss.dylib",
    "win32": "aetpkss1.dll",
    "linux": "/usr/lib/libaetpkss.so",
}

# Bibliotecas PKCS#11 testadas em ordem quando nada é fixado: usa-se a que enxergar um token plugado.
# Os fabricantes vêm primeiro (ordem histórica); o OpenSC, genérico, por último como reserva.
# Fontes dos acréscimos:
#   OpenSC Windows/macOS: wiki do OpenSC (Windows Quick Start, macOS Quick Start);
#   OpenSC Debian/Ubuntu: packages.debian.org (lista de arquivos de opensc-pkcs11);
#   OpenSC Arch: archlinux.org (lista de arquivos de opensc); Fedora/RHEL: spec do opensc (%{_libdir}) e
#   Red Hat Bugzilla 1673139; SafeNet em /usr/lib64: guia de integração Thales "SAC RHEL PAM".
CANDIDATE_MODULES = {
    "win32": [
        "aetpkss1.dll",  # SafeSign (G&D / Valid)
        "eTPKCS11.dll",  # SafeNet / Aladdin eToken
        "eps2003csp11.dll",  # Feitian ePass2003
        "WDPKCS.dll",  # Watchdata
        "ngp11v211.dll",  # GD StarSign
        r"C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll",  # OpenSC
    ],
    "darwin": [
        DEFAULT_MODULES["darwin"],
        "/usr/local/lib/libeTPkcs11.dylib",
        "/usr/local/lib/libcastle.1.0.0.dylib",
        "/Library/OpenSC/lib/opensc-pkcs11.so",  # OpenSC
    ],
    "linux": [
        DEFAULT_MODULES["linux"],
        "/usr/lib/libeToken.so",
        "/usr/lib/libcastle.so.1.0.0",
        "/usr/lib64/libeTPkcs11.so",  # SafeNet (RHEL/Fedora)
        "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",  # OpenSC Debian/Ubuntu
        "/usr/lib64/opensc-pkcs11.so",  # OpenSC Fedora/RHEL
        "/usr/lib/opensc-pkcs11.so",  # OpenSC Arch
    ],
}

# Mantém as bibliotecas carregadas vivas: descarregar uma DLL PKCS#11 no meio do processo pode travar.
_LOADED = {}


def configured_modules(module=None):
    """Módulo explícito, ou a lista de GERID_PKCS11_MODULE (separada por ';'), ou os candidatos da plataforma."""
    if module:
        return [module]
    env = os.environ.get("GERID_PKCS11_MODULE", "").strip()
    if env:
        return [m.strip() for m in env.split(";") if m.strip()]
    return list(CANDIDATE_MODULES.get(sys.platform, [DEFAULT_MODULES.get(sys.platform)]))


def _load(module):
    lib = _LOADED.get(module)
    if lib is None:
        lib = PyKCS11.PyKCS11Lib()
        lib.load(module)
        _LOADED[module] = lib
    return lib


def detect(module=None):
    """Acha o token plugado testando cada biblioteca. Devolve (módulo, lib, slot). Só lê; não faz login."""
    found, failures, missing, seen = [], [], [], set()
    for mod in configured_modules(module):
        if os.path.isabs(mod) and not os.path.exists(mod):  # caminho fixo ausente: nem tenta carregar
            missing.append(mod)
            continue
        try:
            lib = _load(mod)
            slots = lib.getSlotList(tokenPresent=True)
        except Exception as error:  # biblioteca não instalada ou que não abre: tenta a próxima
            failures.append(f"{mod}: {error}")
            continue
        for slot in slots:
            try:
                serial = lib.getTokenInfo(slot).serialNumber.strip()
            except Exception as error:
                failures.append(f"{mod}: {error}")
                continue
            if serial in seen:  # o mesmo token visto por duas bibliotecas
                continue
            seen.add(serial)
            found.append((mod, lib, slot))
    if not found:
        detail = f" Bibliotecas que não abriram: {'; '.join(failures)}." if failures else ""
        if missing:
            detail += f" Não existem nesta máquina: {'; '.join(missing)}."
        raise RuntimeError("Nenhum token conectado." + detail)
    if len(found) > 1:
        raise RuntimeError(f"Mais de um token conectado ({len(found)}); deixe só um.")
    return found[0]

# ICP-Brasil (DOC-ICP-04): otherNames do subjectAltName.
OID_PF_DADOS = x509.ObjectIdentifier("2.16.76.1.3.1")  # e-CPF: nascimento (DDMMAAAA) + CPF + ...
OID_PJ_CNPJ = x509.ObjectIdentifier("2.16.76.1.3.3")  # e-CNPJ: CNPJ da empresa

CPF_ENV = "GERID_CERT_CPF"
SERIAL_ENV = "GERID_CERT_SERIAL"


def _is_ca(cert):
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def _der_text(value):
    """Conteúdo textual de um valor DER simples (OCTET STRING, PrintableString, UTF8String...)."""
    data = bytes(value)
    for _ in range(3):  # tolera um [0] EXPLICIT em volta
        if len(data) < 2 or data[0] not in (0x04, 0x0C, 0x13, 0x16, 0x1A, 0xA0):
            break
        length, offset = data[1], 2
        if length & 0x80:
            size = length & 0x7F
            length, offset = int.from_bytes(data[2 : 2 + size], "big"), 2 + size
        data = data[offset : offset + length]
    return data.decode("latin-1")


def _other_name(cert, oid):
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except (x509.ExtensionNotFound, ValueError):
        return None
    for name in san.get_values_for_type(x509.OtherName):
        if name.type_id == oid:
            return _der_text(name.value)
    return None


def _cn(cert):
    values = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return str(values[0].value) if values else cert.subject.rfc4514_string()


def _cn_number(cert, size):
    """Número após o último ':' do CN no padrão ICP-Brasil ("NOME:12345678901")."""
    tail = _cn(cert).rpartition(":")[2].strip()
    return tail if tail.isdigit() and len(tail) == size else None


def cert_cpf(cert):
    """CPF do titular: otherName 2.16.76.1.3.1 (posições 9 a 19) ou, como reserva, o fim do CN."""
    dados = _other_name(cert, OID_PF_DADOS)
    if dados and len(dados) >= 19 and dados[8:19].isdigit():
        return dados[8:19]
    return _cn_number(cert, 11)


def cert_cnpj(cert):
    dados = _other_name(cert, OID_PJ_CNPJ)
    if dados and len(dados) >= 14 and dados[:14].isdigit():
        return dados[:14]
    return _cn_number(cert, 14)


def _holder(cert):
    """Quem é o titular: ("PJ", cnpj), ("PF", cpf) ou, sem o padrão ICP-Brasil, o subject inteiro."""
    cnpj = cert_cnpj(cert)
    if cnpj:
        return ("PJ", cnpj)
    cpf = cert_cpf(cert)
    if cpf:
        return ("PF", cpf)
    return ("?", cert.subject.rfc4514_string())


def _usage_problem(cert):
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if x509.ExtendedKeyUsageOID.CLIENT_AUTH not in eku:  # pyright: ignore[reportPrivateImportUsage] (exportado em tempo de execução)
            return "não serve para autenticação de cliente (ExtendedKeyUsage sem clientAuth)"
    except x509.ExtensionNotFound:
        pass
    try:
        if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature:
            return "não serve para autenticação de cliente (KeyUsage sem digitalSignature)"
    except x509.ExtensionNotFound:
        pass
    return None


def _parse_serial(text):
    """Valores possíveis de GERID_CERT_SERIAL: hexadecimal (com ou sem 0x e ':') e/ou decimal."""
    clean = text.strip().replace(":", "").replace(" ", "").lower()
    if clean.startswith("0x"):
        return {int(clean[2:], 16)}
    values = set()
    if clean.isdigit():
        values.add(int(clean, 10))
    try:
        values.add(int(clean, 16))
    except ValueError:
        pass
    if not values:
        raise ValueError(clean)
    return values


def _day(moment):
    return moment.strftime("%d/%m/%Y")


@dataclass
class CertCandidate:
    """Um certificado de titular do token e, se descartado, o motivo."""

    ident: bytes
    cert: x509.Certificate
    motivo: str | None = None

    @property
    def serial(self):
        return format(self.cert.serial_number, "X")

    def describe(self):
        c = self.cert
        return f"{_cn(c)} (válido de {_day(c.not_valid_before_utc)} a {_day(c.not_valid_after_utc)}, série {self.serial})"

    def public(self):
        """Só CN, validade, série e motivo: o que o diagnóstico pode mostrar."""
        return {
            "cn": _cn(self.cert),
            "valido_de": self.cert.not_valid_before_utc.isoformat(),
            "valido_ate": self.cert.not_valid_after_utc.isoformat(),
            "serie": self.serial,
            "motivo": self.motivo,
        }


@dataclass
class Selection:
    chosen: tuple | None  # (CKA_ID, certificado)
    rows: list
    error: str | None = None


def _listing(rows):
    return "; ".join(r.describe() + (f" — {r.motivo}" if r.motivo else "") for r in rows)


def select_certificate(certs, private_ids=(), public_ids=(), now=None, env=None):
    """Escolhe, de forma determinística e sem login, o certificado de titular para o mTLS.

    Regras, em ordem: não é de AC; está na validade; serve para clientAuth; tem chave privada no token
    (só quando há como saber sem login); chave RSA; GERID_CERT_CPF / GERID_CERT_SERIAL; e-CPF antes de
    e-CNPJ; mesmo titular → validade mais longa. Ambiguidade real vira erro, nunca "o primeiro"."""
    now = now or datetime.now(timezone.utc)
    env = os.environ if env is None else env
    private_ids, public_ids = set(private_ids), set(public_ids)
    rows = [CertCandidate(ident, cert) for ident, cert in certs if not _is_ca(cert)]

    def pending():
        return [r for r in rows if r.motivo is None]

    def fail(message):
        return Selection(None, rows, message)

    if not rows:
        return fail("Nenhum certificado de titular no token (só certificados de AC).")

    for r in rows:
        if r.cert.not_valid_after_utc < now:
            r.motivo = f"vencido em {_day(r.cert.not_valid_after_utc)}"
        elif r.cert.not_valid_before_utc > now:
            r.motivo = f"só vale a partir de {_day(r.cert.not_valid_before_utc)}"
    if not pending():
        expired = [r for r in rows if r.cert.not_valid_after_utc < now]
        if expired:
            last = max(r.cert.not_valid_after_utc for r in expired)
            return fail(f"Todos os certificados de titular do token estão vencidos; o mais recente venceu em {_day(last)}.")
        return fail(f"Nenhum certificado de titular do token está na validade: {_listing(rows)}.")

    for r in pending():
        r.motivo = _usage_problem(r.cert)

    # Chave privada: sem login ela costuma ser invisível. Só descarta com evidência: chaves privadas
    # visíveis e nenhuma com o CKA_ID, ou chaves públicas visíveis casando com outro candidato e não com este.
    if private_ids:
        for r in pending():
            if r.ident not in private_ids:
                r.motivo = "sem chave privada com o mesmo CKA_ID no token"
    elif any(r.ident in public_ids for r in pending()):
        for r in pending():
            if r.ident not in public_ids:
                r.motivo = "sem par de chaves no token (nenhuma chave com o mesmo CKA_ID)"

    for r in pending():
        if not isinstance(r.cert.public_key(), rsa.RSAPublicKey):
            r.motivo = "chave não é RSA (o login usa CKM_RSA_PKCS)"

    if not pending():
        return fail(f"Nenhum certificado de titular do token serve para o login: {_listing(rows)}.")

    cpf_pref = "".join(ch for ch in env.get(CPF_ENV, "") if ch.isdigit())
    if env.get(CPF_ENV, "").strip() and len(cpf_pref) != 11:
        return fail(f"{CPF_ENV} precisa ter 11 dígitos.")
    serial_text = env.get(SERIAL_ENV, "").strip()
    if cpf_pref:
        for r in pending():
            if cert_cpf(r.cert) != cpf_pref:
                r.motivo = f"CPF diferente do de {CPF_ENV}"
    if serial_text:
        try:
            serials = _parse_serial(serial_text)
        except ValueError:
            return fail(f"{SERIAL_ENV} inválido: use o número de série em hexadecimal ou decimal.")
        for r in pending():
            if r.cert.serial_number not in serials:
                r.motivo = f"série diferente da de {SERIAL_ENV}"
    if not pending():
        names = " e ".join(n for n, v in ((CPF_ENV, cpf_pref), (SERIAL_ENV, serial_text)) if v)
        return fail(f"Nenhum certificado do token corresponde a {names}: {_listing(rows)}.")

    holders = {id(r): _holder(r.cert) for r in rows}
    if any(holders[id(r)][0] == "PF" for r in pending()):
        for r in pending():
            if holders[id(r)][0] == "PJ":
                r.motivo = "e-CNPJ preterido: há e-CPF válido no token"

    candidates = pending()
    if len({holders[id(r)] for r in candidates}) > 1:
        return fail(
            f"O token tem certificados de titulares diferentes: {_listing(candidates)}. "
            f"Defina {CPF_ENV} (CPF do titular, 11 dígitos) ou {SERIAL_ENV} (série do certificado)."
        )
    latest = max(r.cert.not_valid_after_utc for r in candidates)
    best = [r for r in candidates if r.cert.not_valid_after_utc == latest]
    if len(best) > 1:
        return fail(
            f"Mais de um certificado do mesmo titular com a mesma validade: {_listing(best)}. "
            f"Defina {SERIAL_ENV} com a série do certificado a usar."
        )
    for r in candidates:
        if r is not best[0]:
            r.motivo = f"preterido: o de série {best[0].serial} vale até mais tarde"
    return Selection((best[0].ident, best[0].cert), rows)


def _key_identifier(cert, ext_class):
    try:
        value = cert.extensions.get_extension_for_class(ext_class).value
    except (x509.ExtensionNotFound, ValueError):
        return None
    return value.key_identifier if ext_class is x509.AuthorityKeyIdentifier else value.digest


def _signed_by(cert, issuer):
    try:
        cert.verify_directly_issued_by(issuer)
        return True
    except Exception:
        return False


def find_issuer(cert, certs):
    """Emissor de `cert` entre `certs`: pelo subject; AKI/SKI e a assinatura desempatam."""
    own = cert.fingerprint(hashes.SHA256())
    found = [c for c in certs if c.subject == cert.issuer and c.fingerprint(hashes.SHA256()) != own]
    aki = _key_identifier(cert, x509.AuthorityKeyIdentifier)
    if aki:
        found = [c for c in found if _key_identifier(c, x509.SubjectKeyIdentifier) in (None, aki)]
    if len(found) > 1:
        found = [c for c in found if _signed_by(cert, c)] or found
    if not found:
        return None
    return max(found, key=lambda c: (c.not_valid_after_utc, c.fingerprint(hashes.SHA256())))


def build_chain(leaf, certs):
    """Folha + intermediárias até a raiz, sem a raiz (autoassinada não vai no handshake)."""
    chain, current = [leaf], leaf
    seen = {leaf.fingerprint(hashes.SHA256())}
    while current.issuer != current.subject:
        issuer = find_issuer(current, certs)
        if issuer is None:
            break
        fingerprint = issuer.fingerprint(hashes.SHA256())
        if fingerprint in seen:  # laço (A emite B, B emite A)
            break
        seen.add(fingerprint)
        if issuer.issuer == issuer.subject:
            break
        chain.append(issuer)
        current = issuer
    return chain


# Qualquer um destes estados impede o login automático: errar de novo pode bloquear o token.
UNSAFE_PIN_FLAGS = {
    "CKF_USER_PIN_COUNT_LOW": "já houve tentativa de PIN errada",
    "CKF_USER_PIN_FINAL_TRY": "resta só uma tentativa de PIN",
    "CKF_USER_PIN_LOCKED": "PIN bloqueado",
    "CKF_USER_PIN_TO_BE_CHANGED": "o PIN precisa ser trocado",
}


__all__ = ["PinError", "Token", "build_chain", "detect", "select_certificate"]  # PinError vive em signers.base


class Token(Signer):
    """Assinador PKCS#11 (token A3). Mesma interface de signers.base.Signer; unlock(pin) == login(pin)."""

    kind = "pkcs11"
    pin_required = True

    def __init__(self, module=None):
        self.module, self.lib, self.slot = detect(module)
        info = self.lib.getTokenInfo(self.slot)
        self.label = info.label.strip()
        self.serial = info.serialNumber.strip()
        self.session = self.lib.openSession(self.slot, PyKCS11.CKF_SERIAL_SESSION)
        self.logged_in = False
        self._pin_refused = None

    def unsafe_pin_state(self):
        flags = self.lib.getTokenInfo(self.slot).flags2text()
        return [text for flag, text in UNSAFE_PIN_FLAGS.items() if flag in flags]

    def certificates(self):
        """Lista (CKA_ID, certificado) de todos os certificados do token, sem login."""
        result = []
        for obj in self.session.findObjects([(PyKCS11.CKA_CLASS, PyKCS11.CKO_CERTIFICATE)]):
            value, ident = self.session.getAttributeValue(obj, [PyKCS11.CKA_VALUE, PyKCS11.CKA_ID])
            result.append((bytes(ident), x509.load_der_x509_certificate(bytes(value))))
        return result

    def _key_ids(self, key_class):
        """CKA_ID dos objetos de chave visíveis agora (sem login, em geral só as públicas)."""
        try:
            objs = self.session.findObjects([(PyKCS11.CKA_CLASS, key_class)])
            return {bytes(self.session.getAttributeValue(obj, [PyKCS11.CKA_ID])[0]) for obj in objs}
        except Exception:  # o token pode recusar a busca sem login: isso não é evidência de nada
            return set()

    def _selection(self):
        certs = self.certificates()
        return certs, select_certificate(
            certs,
            private_ids=self._key_ids(PyKCS11.CKO_PRIVATE_KEY),
            public_ids=self._key_ids(PyKCS11.CKO_PUBLIC_KEY),
        )

    def certificate_candidates(self):
        """Certificados de titular do token e o motivo de cada um ter sido descartado (None = escolhido).

        Só CN, validade e série; nenhum login."""
        _, selection = self._selection()
        return [row.public() for row in selection.rows]

    def end_entity(self):
        """O certificado do titular escolhido (ver select_certificate) e a cadeia até a raiz, sem a raiz."""
        certs, selection = self._selection()
        if selection.chosen is None:
            raise RuntimeError(selection.error)
        ident, leaf = selection.chosen
        return ident, build_chain(leaf, [cert for _, cert in certs])

    def login(self, pin):
        """Um único C_Login. PIN errado vira PinError e não é repetido."""
        if getattr(self, "_pin_refused", None):
            raise PinError(self._pin_refused)
        problems = self.unsafe_pin_state()
        if problems:
            raise PinError("Login automático cancelado: " + "; ".join(problems) + ".")
        try:
            self.session.login(pin, PyKCS11.CKU_USER)
        except PyKCS11.PyKCS11Error as error:
            if error.value == PyKCS11.CKR_USER_ALREADY_LOGGED_IN:
                self.logged_in = True
                return
            if error.value in (PyKCS11.CKR_PIN_INCORRECT, PyKCS11.CKR_PIN_LOCKED, PyKCS11.CKR_PIN_LEN_RANGE):
                self._pin_refused = (
                    f"O token recusou o PIN ({PyKCS11.CKR[error.value]}). Não vou tentar de novo: "
                    "confira o PIN gravado no cofre antes da próxima execução."
                )
                raise PinError(self._pin_refused) from None
            raise RuntimeError(
                f"O token A3 recusou a operação ({PyKCS11.CKR.get(error.value, error.value)}). "
                "Confira o token plugado e tente de novo; se persistir, desplugue e replugue."
            ) from None
        self.logged_in = True

    def unlock(self, pin):
        """Interface de signers.base.Signer: o mesmo que login(pin)."""
        self.login(pin)

    def private_key(self, ident):
        if not self.logged_in:
            raise RuntimeError("Faça login antes de usar a chave privada.")
        keys = self.session.findObjects(
            [(PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY), (PyKCS11.CKA_ID, list(ident))]
        )
        if len(keys) != 1:
            raise RuntimeError(f"Esperava uma chave privada com o CKA_ID do certificado, achei {len(keys)}.")
        return keys[0]

    def sign_pkcs1(self, key, data, hash_alg=None):
        """RSA PKCS#1 v1.5 sobre dados já no formato DigestInfo (CKM_RSA_PKCS); com hash_alg, monta o DigestInfo."""
        if hash_alg is not None:
            data = digest_info(hash_alg, data)
        return bytes(self.session.sign(key, bytes(data), PyKCS11.Mechanism(PyKCS11.CKM_RSA_PKCS, None)))

    def close(self):
        try:
            if self.logged_in:
                self.session.logout()
        finally:
            self.session.closeSession()
