"""Assinadores: de onde vem a chave do mTLS (token PKCS#11, repositório do Windows, arquivo A1).

``open_signer()`` escolhe pela variável GERID_SIGNER. Os módulos concretos são carregados só quando
pedidos, para que ``gerid_adapter.token`` possa importar ``signers.base`` sem ciclo.
"""

from gerid_adapter.signers.base import KINDS, PinError, Signer

__all__ = ["KINDS", "PfxSigner", "PinError", "Signer", "WindowsStoreSigner", "open_signer"]


def __getattr__(name):
    if name == "open_signer":
        from gerid_adapter.signers.select import open_signer

        return open_signer
    if name == "PfxSigner":
        from gerid_adapter.signers.pfx import PfxSigner

        return PfxSigner
    if name == "WindowsStoreSigner":
        from gerid_adapter.signers.windows import WindowsStoreSigner

        return WindowsStoreSigner
    raise AttributeError(name)
