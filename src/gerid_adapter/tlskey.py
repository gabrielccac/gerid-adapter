"""Chave RSA do tlslite-ng cuja operação privada acontece fora do processo (token, CNG, arquivo A1)."""

from tlslite.utils.rsakey import RSAKey


class SignerRSAKey(RSAKey):
    """RSAKey do tlslite que delega a assinatura a um assinador (ver gerid_adapter.signers.base.Signer)."""

    def __init__(self, signer, key_handle, public_numbers):
        # RSAKey.__init__ é abstrato (levanta NotImplementedError); os atributos são definidos aqui.
        self.n = public_numbers.n
        self.e = public_numbers.e
        self.key_type = "rsa"
        self._key_hash = None
        self.signer = signer
        self.key_handle = key_handle
        self.signatures = 0

    @property
    def token(self):  # nome antigo do atributo
        return self.signer

    def __repr__(self):
        return f"<{type(self).__name__} {self.n.bit_length()} bits via {self.signer!r}>"

    def hasPrivateKey(self):
        return True

    def sign(self, bytes, padding="pkcs1", hashAlg=None, saltLen=None):
        # No TLS 1.2 o tlslite já entrega o DigestInfo pronto (hashAlg=None); o assinador aplica o padding.
        if padding.lower() != "pkcs1":
            raise ValueError(f"Esquema RSA não suportado por esta chave: {padding}")
        self.signatures += 1
        if hashAlg is not None:
            if getattr(self.signer, "signs_raw_hash", False):
                return bytearray(self.signer.sign_pkcs1(self.key_handle, bytes, hash_alg=hashAlg.lower()))
            bytes = self.addPKCS1Prefix(bytes, hashAlg)
        return bytearray(self.signer.sign_pkcs1(self.key_handle, bytes))

    def _rawPublicKeyOp(self, ciphertext):
        return pow(ciphertext, self.e, self.n)

    def _rawPrivateKeyOp(self, message):
        raise NotImplementedError("A chave privada fica no assinador; use sign().")

    def acceptsPassword(self):
        return False

    def write(self, password=None):
        raise NotImplementedError("A chave privada não sai do assinador.")


Pkcs11RSAKey = SignerRSAKey  # nome antigo, ainda usado por poc.py
