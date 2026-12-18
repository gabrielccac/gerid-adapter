"""Acesso ao token A3 via PKCS#11: certificados (sem login) e chave privada (com login)."""

import os
import sys

import PyKCS11
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

DEFAULT_MODULES = {
    "darwin": "/Applications/tokenadmin.app/Contents/Frameworks/libaetpkss.dylib",
    "win32": "aetpkss1.dll",
    "linux": "/usr/lib/libaetpkss.so",
}

# Bibliotecas PKCS#11 testadas em ordem quando nada é fixado: usa-se a que enxergar um token plugado.
CANDIDATE_MODULES = {
    "win32": [
        "aetpkss1.dll",  # SafeSign (G&D / Valid)
        "eTPKCS11.dll",  # SafeNet / Aladdin eToken
        "eps2003csp11.dll",  # Feitian ePass2003
        "WDPKCS.dll",  # Watchdata
        "ngp11v211.dll",  # GD StarSign
    ],
    "darwin": [DEFAULT_MODULES["darwin"], "/usr/local/lib/libeTPkcs11.dylib", "/usr/local/lib/libcastle.1.0.0.dylib"],
    "linux": [DEFAULT_MODULES["linux"], "/usr/lib/libeToken.so", "/usr/lib/libcastle.so.1.0.0"],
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
    found, failures, seen = [], [], set()
    for mod in configured_modules(module):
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
        raise RuntimeError("Nenhum token conectado." + detail)
    if len(found) > 1:
        raise RuntimeError(f"Mais de um token conectado ({len(found)}); deixe só um.")
    return found[0]

# Qualquer um destes estados impede o login automático: errar de novo pode bloquear o token.
UNSAFE_PIN_FLAGS = {
    "CKF_USER_PIN_COUNT_LOW": "já houve tentativa de PIN errada",
    "CKF_USER_PIN_FINAL_TRY": "resta só uma tentativa de PIN",
    "CKF_USER_PIN_LOCKED": "PIN bloqueado",
    "CKF_USER_PIN_TO_BE_CHANGED": "o PIN precisa ser trocado",
}


class PinError(RuntimeError):
    """Erro de PIN: nunca deve ser repetido automaticamente."""


class Token:
    def __init__(self, module=None):
        self.module, self.lib, self.slot = detect(module)
        info = self.lib.getTokenInfo(self.slot)
        self.label = info.label.strip()
        self.serial = info.serialNumber.strip()
        self.session = self.lib.openSession(self.slot, PyKCS11.CKF_SERIAL_SESSION)
        self.logged_in = False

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

    def end_entity(self):
        """O certificado do titular (o único que não é de AC) e a cadeia até a raiz, sem a raiz."""
        certs = self.certificates()
        leaves = []
        for ident, cert in certs:
            try:
                ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            except x509.ExtensionNotFound:
                ca = False
            if not ca:
                leaves.append((ident, cert))
        if len(leaves) != 1:
            raise RuntimeError(f"Esperava um certificado de titular no token, achei {len(leaves)}.")
        ident, leaf = leaves[0]
        by_subject = {cert.subject: cert for _, cert in certs}
        chain, current = [leaf], leaf
        while current.issuer != current.subject and current.issuer in by_subject:
            current = by_subject[current.issuer]
            if current.issuer != current.subject:  # a raiz não vai no handshake
                chain.append(current)
        if not isinstance(leaf.public_key(), rsa.RSAPublicKey):
            raise RuntimeError("A chave do certificado não é RSA.")
        return ident, chain

    def login(self, pin):
        """Um único C_Login. PIN errado vira PinError e não é repetido."""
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
                raise PinError(
                    f"O token recusou o PIN ({PyKCS11.CKR[error.value]}). Não vou tentar de novo: "
                    "confira o PIN gravado no cofre antes da próxima execução."
                ) from None
            raise RuntimeError(
                f"O token A3 recusou a operação ({PyKCS11.CKR.get(error.value, error.value)}). "
                "Confira o token plugado e tente de novo; se persistir, desplugue e replugue."
            ) from None
        self.logged_in = True

    def private_key(self, ident):
        if not self.logged_in:
            raise RuntimeError("Faça login antes de usar a chave privada.")
        keys = self.session.findObjects(
            [(PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY), (PyKCS11.CKA_ID, list(ident))]
        )
        if len(keys) != 1:
            raise RuntimeError(f"Esperava uma chave privada com o CKA_ID do certificado, achei {len(keys)}.")
        return keys[0]

    def sign_pkcs1(self, key, data):
        """RSA PKCS#1 v1.5 sobre dados já no formato DigestInfo (CKM_RSA_PKCS)."""
        return bytes(self.session.sign(key, bytes(data), PyKCS11.Mechanism(PyKCS11.CKM_RSA_PKCS, None)))

    def close(self):
        try:
            if self.logged_in:
                self.session.logout()
        finally:
            self.session.closeSession()
