"""Certificado A1: arquivo PKCS#12 (.pfx/.p12) aberto com a senha e assinado em memória.

ATENÇÃO: um A1 em disco é menos seguro que um A3. A chave privada fica num arquivo que pode ser
copiado e atacado por força bruta da senha, e durante o uso fica na memória deste processo. Prefira
token/cartão (A3). A senha vem sempre do chamador (por exemplo, do cofre do sistema): nunca de
variável de ambiente em texto, de log ou de arquivo.
"""

import hashlib
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.hazmat.primitives.serialization import Encoding, pkcs12

from gerid_adapter.signers.base import HASHES, PinGuard, Signer, sha1_thumbprint, split_digest_info


def sign_digest_info(private_key, data, hash_alg=None):
    """PKCS#1 v1.5 com uma chave do `cryptography`: DigestInfo pronto, ou hash cru com hash_alg."""
    name, digest = (hash_alg.lower(), bytes(data)) if hash_alg else split_digest_info(data)
    algorithm = HASHES[name]()
    return private_key.sign(digest, padding.PKCS1v15(), utils.Prehashed(algorithm))


class PfxSigner(Signer):
    """Assinador A1. ``unlock(senha)`` abre o arquivo; só depois os certificados ficam visíveis."""

    kind = "pfx"
    pin_required = True
    lists_without_unlock = False
    signs_raw_hash = True

    def __init__(self, path, password=None):
        self.path = Path(path).expanduser()
        try:
            self._data = self.path.read_bytes()
        except OSError as error:
            raise RuntimeError(f"Não consegui ler o arquivo A1 {self.path}: {error.strerror or error}.") from None
        self.label = f"Arquivo A1 {self.path.name}"
        self._guard = PinGuard()
        self._key = None
        self._certs = []
        if password is not None:
            self.unlock(password)

    def pin_id(self, leaf=None):
        """A senha é pedida antes de se ver o certificado: identifica-se pelo SHA-256 do arquivo."""
        return f"pfx-sha256:{hashlib.sha256(self._data).hexdigest().upper()}"

    def unlock(self, pin):
        self._guard.check()
        secret = pin.encode("utf-8") if isinstance(pin, str) else pin
        try:
            key, cert, extra = pkcs12.load_key_and_certificates(self._data, secret or None)
        except (ValueError, TypeError):
            raise self._guard.fail(f"{self.label}: senha recusada (ou arquivo PKCS#12 corrompido).") from None
        finally:
            secret = None
        if key is None or cert is None:
            raise RuntimeError(f"{self.label}: o arquivo não tem chave privada e certificado.")
        self._key, self._key_ident = key, sha1_thumbprint(cert.public_bytes(Encoding.DER))
        self._certs = [cert, *extra]

    def certificates(self):
        if self._key is None:
            raise RuntimeError(f"{self.label}: informe a senha (unlock) antes de ler os certificados.")
        return [(sha1_thumbprint(c.public_bytes(Encoding.DER)), c) for c in self._certs]

    def key_evidence(self):
        return ({self._key_ident} if self._key is not None else set()), ()

    def private_key(self, ident):
        self._guard.check()
        if self._key is None:
            raise RuntimeError("Faça unlock antes de usar a chave privada.")
        if bytes(ident) != self._key_ident:
            raise RuntimeError(f"{self.label}: o certificado escolhido não é o da chave privada do arquivo.")
        if not isinstance(self._key, rsa.RSAPrivateKey):
            raise RuntimeError(f"{self.label}: a chave não é RSA (o login usa RSA PKCS#1 v1.5).")
        return self._key_ident

    def sign_pkcs1(self, key, data, hash_alg=None):
        if key != self._key_ident or self._key is None:
            raise RuntimeError("Identificador de chave desconhecido.")
        return sign_digest_info(self._key, data, hash_alg)

    def close(self):
        self._key = None
        self._certs = []
