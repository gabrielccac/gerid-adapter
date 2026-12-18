"""Contrato mínimo de um "assinador": de onde vêm o certificado do titular e a assinatura RSA do mTLS.

O login no GERID só precisa de quatro coisas de quem guarda a chave:

1. qual certificado usar e a cadeia a mandar (``end_entity``), escolhidos com as mesmas regras de
   ``token.select_certificate`` (inclusive GERID_CERT_CPF / GERID_CERT_SERIAL) e ``token.build_chain``;
2. destravar a chave com o PIN/senha (``unlock``), numa única tentativa;
3. a chave em si (``private_key``), um identificador opaco;
4. uma assinatura RSA PKCS#1 v1.5 sobre o DigestInfo que o tlslite já monta no TLS 1.2 (``sign_pkcs1``).

Implementações: ``token.Token`` (PKCS#11), ``signers.windows.WindowsStoreSigner`` (repositório do
Windows + CNG) e ``signers.pfx.PfxSigner`` (arquivo A1). Nenhuma delas guarda PIN/senha em repr,
mensagem de erro ou log.
"""

import hashlib

from cryptography.hazmat.primitives import hashes
from tlslite.utils.rsakey import RSAKey

KINDS = ("pkcs11", "windows", "pfx")


class PinError(RuntimeError):
    """Erro de PIN/senha: nunca deve ser repetido automaticamente."""


# Prefixos DER do DigestInfo (RFC 8017, 9.2, nota 1), os mesmos que o tlslite usa.
DIGEST_INFO_PREFIXES = {name: bytes(RSAKey.addPKCS1Prefix(bytearray(), name)) for name in ("sha1", "sha224", "sha256", "sha384", "sha512")}
HASHES = {"sha1": hashes.SHA1, "sha224": hashes.SHA224, "sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}


def split_digest_info(data):
    """DigestInfo → (nome do hash, hash). ValueError se não for um DigestInfo conhecido."""
    data = bytes(data)
    for name, prefix in DIGEST_INFO_PREFIXES.items():
        if data.startswith(prefix) and len(data) == len(prefix) + HASHES[name].digest_size:
            return name, data[len(prefix) :]
    raise ValueError("Os dados a assinar não são um DigestInfo de SHA-1/SHA-2 conhecido.")


def digest_info(hash_name, digest):
    """Hash cru → DigestInfo (o que o PKCS#1 v1.5 assina)."""
    return DIGEST_INFO_PREFIXES[hash_name.lower()] + bytes(digest)


def cert_fingerprint(cert):
    """SHA-256 do certificado em hexadecimal maiúsculo: identifica o certificado sem expor nada secreto."""
    return cert.fingerprint(hashes.SHA256()).hex().upper()


def sha1_thumbprint(der):
    """A "impressão digital" que o Windows mostra (SHA-1 do DER); usada como identificador da chave."""
    return hashlib.sha1(bytes(der)).digest()


class Signer:
    """Base dos assinadores. Subclasses definem ``certificates``, ``unlock``, ``private_key`` e ``sign_pkcs1``.

    Atributos públicos (só identificação, nada secreto):
      kind   -- "pkcs11", "windows" ou "pfx";
      label  -- nome para exibir (rótulo do token, repositório, arquivo);
      serial -- número de série do dispositivo, quando existe (token PKCS#11); senão None.
    """

    kind = "?"
    label = ""
    serial = None
    # True quando sign_pkcs1 aceita hash_alg com o hash cru (sem DigestInfo); senão SignerRSAKey monta o DigestInfo.
    signs_raw_hash = False

    def __repr__(self):
        return f"<{type(self).__name__} {self.kind} {self.label!r}>"

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def describe(self):
        return self.label + (f" (série {self.serial})" if self.serial else "")

    # --- certificados (sem PIN) ------------------------------------------------

    def certificates(self):
        """Lista (identificador da chave, certificado x509) de tudo que o assinador enxerga."""
        raise NotImplementedError

    def key_evidence(self):
        """(ids com chave privada visível, ids com chave pública visível), para select_certificate."""
        return (), ()

    def chain_pool(self, certs):
        """Certificados de onde montar a cadeia (por padrão, os mesmos da seleção)."""
        return [cert for _, cert in certs]

    def _selection(self):
        from gerid_adapter import token  # tardio: token.py importa este módulo

        certs = self.certificates()
        private_ids, public_ids = self.key_evidence()
        return certs, token.select_certificate(certs, private_ids=private_ids, public_ids=public_ids)

    def certificate_candidates(self):
        """Certificados de titular e o motivo do descarte de cada um (None = escolhido). Só dados públicos."""
        _, selection = self._selection()
        return [row.public() for row in selection.rows]

    def end_entity(self):
        """(identificador da chave, [folha, intermediárias...]) sem a raiz; RuntimeError se não houver escolha."""
        from gerid_adapter import token

        certs, selection = self._selection()
        if selection.chosen is None:
            raise RuntimeError(f"{self.label}: {selection.error}")
        ident, leaf = selection.chosen
        return ident, token.build_chain(leaf, self.chain_pool(certs))

    # --- PIN ---------------------------------------------------------------------

    pin_required = True
    # False quando os certificados só aparecem depois de unlock (arquivo A1 cifrado com a senha).
    lists_without_unlock = True

    def unsafe_pin_state(self):
        """Motivos para não tentar o PIN agora (tentativa errada anterior, bloqueio...). [] = pode tentar."""
        return []

    def pin_id(self, leaf=None):
        """Chave para guardar o PIN no cofre (pin.get_pin(...)): a série do dispositivo ou, sem ela,
        a impressão digital SHA-256 do certificado escolhido."""
        if self.serial:
            return self.serial
        if leaf is None:
            raise RuntimeError("Sem número de série: informe o certificado escolhido (end_entity) para identificar o PIN.")
        return f"cert-sha256:{cert_fingerprint(leaf)}"

    def unlock(self, pin):
        """Uma única tentativa. PIN recusado vira PinError e o assinador não tenta de novo."""
        raise NotImplementedError

    # --- chave -------------------------------------------------------------------

    def private_key(self, ident):
        """Identificador opaco da chave a passar para sign_pkcs1 (depois de unlock, se precisar)."""
        raise NotImplementedError

    def sign_pkcs1(self, key, data, hash_alg=None):
        """RSA PKCS#1 v1.5. Sem hash_alg, ``data`` é o DigestInfo pronto; com hash_alg, é o hash cru."""
        raise NotImplementedError

    def close(self):
        pass


class PinGuard:
    """Uma tentativa só: depois de um PinError, toda chamada seguinte falha sem tocar no dispositivo."""

    def __init__(self):
        self._failed = None

    def check(self):
        if self._failed:
            raise PinError(self._failed)

    def fail(self, message):
        """Marca a falha e devolve o PinError para o chamador levantar (``raise guard.fail(...) from None``)."""
        self._failed = f"{message} Não vou tentar de novo nesta execução."
        return PinError(message)
