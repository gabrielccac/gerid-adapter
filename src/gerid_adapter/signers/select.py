"""Escolha do assinador pela variável GERID_SIGNER.

    pkcs11   (padrão) token A3 por PKCS#11, como sempre foi (GERID_PKCS11_MODULE / --module);
    windows  repositório CurrentUser\\My + CNG (qualquer token/cartão com driver no Windows, ou A1 importado);
    pfx      arquivo A1 em GERID_PFX_PATH, com a senha passada por quem chama (nunca por variável);
    auto     PKCS#11 primeiro; no Windows, se nenhum token for achado por PKCS#11, o repositório do sistema.

Ainda NÃO ligado ao login (poc.py continua usando token.Token diretamente).
"""

import os
import sys

from gerid_adapter.signers.base import KINDS

SIGNER_ENV = "GERID_SIGNER"
PFX_PATH_ENV = "GERID_PFX_PATH"
NO_TOKEN = "Nenhum token conectado."


def signer_kind(kind=None, env=None):
    env = os.environ if env is None else env
    value = (kind or env.get(SIGNER_ENV, "") or "pkcs11").strip().lower()
    if value not in (*KINDS, "auto"):
        raise ValueError(f"{SIGNER_ENV}={value!r} inválido: use {', '.join((*KINDS, 'auto'))}.")
    return value


def open_signer(kind=None, module=None, *, password=None, env=None):
    """Abre o assinador pedido (argumento `kind`, senão GERID_SIGNER, senão "pkcs11").

    `module` é a biblioteca PKCS#11 (como Token(module)); `password` só serve ao "pfx" (senha do
    arquivo, vinda do cofre ou do terminal: nunca de variável de ambiente)."""
    env = os.environ if env is None else env
    kind = signer_kind(kind, env)
    if kind == "pkcs11":
        from gerid_adapter.token import Token

        return Token(module)
    if kind == "windows":
        from gerid_adapter.signers.windows import WindowsStoreSigner

        return WindowsStoreSigner()
    if kind == "pfx":
        from gerid_adapter.signers.pfx import PfxSigner

        path = env.get(PFX_PATH_ENV, "").strip()
        if not path:
            raise RuntimeError(f"{SIGNER_ENV}=pfx precisa de {PFX_PATH_ENV} com o caminho do arquivo .pfx/.p12.")
        return PfxSigner(path, password)
    # auto
    from gerid_adapter.token import Token

    try:
        return Token(module)
    except RuntimeError as error:
        if sys.platform != "win32" or not str(error).startswith(NO_TOKEN):
            raise
        pkcs11_error = error
    from gerid_adapter.signers.windows import WindowsStoreSigner

    try:
        return WindowsStoreSigner()
    except Exception as error:
        raise RuntimeError(f"{pkcs11_error} Repositório do Windows também falhou: {error}") from None
