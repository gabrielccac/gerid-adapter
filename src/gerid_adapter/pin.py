"""PIN do token no cofre do sistema (Chaveiro no macOS, Gerenciador de Credenciais
no Windows, Secret Service no Linux), nunca em arquivo."""

import getpass

import keyring

SERVICE = "gerid-adapter"


def account(serial):
    return f"pin:{serial}"


def _read(service, account_name):
    try:
        return keyring.get_password(service, account_name)
    except Exception as error:
        raise LookupError(
            f"Cofre do sistema inacessível ({type(error).__name__}): {error}. "
            "No macOS, autorize o acesso ao Chaveiro; no Linux, confira o Secret Service."
        ) from None


def get_pin(serial):
    pin = _read(SERVICE, account(serial))
    if not pin:
        raise LookupError(
            f"PIN do token {serial} não está no cofre. Grave com: uv run gerid-poc pin-set"
        )
    return pin


def set_pin_interactive(serial, prompt=None, check=None):
    """Pede o PIN no terminal (sem eco) duas vezes e grava no cofre.

    `prompt` troca o texto do pedido (ex.: senha do arquivo A1); `check(segredo)` valida antes de
    gravar e levanta para recusar (o segredo nunca entra na mensagem)."""
    if prompt is None:
        first = getpass.getpass(f"PIN do token {serial}: ")
        if first != getpass.getpass("Repita o PIN: "):
            raise SystemExit("Os PINs não conferem; nada foi gravado.")
        if not first.isdigit():
            print("Aviso: o PIN tem caracteres não numéricos; confira se está certo.")
    else:
        first = getpass.getpass(f"{prompt}: ")
        if first != getpass.getpass("Repita: "):
            raise SystemExit("Os valores não conferem; nada foi gravado.")
    if check is not None:
        check(first)
    keyring.set_password(SERVICE, account(serial), first)
    first = None
    print(f"{'PIN' if prompt is None else 'Segredo'} gravado no cofre do sistema ({SERVICE} / {account(serial)}).")


def set_pin(serial, pin):
    keyring.set_password(SERVICE, account(serial), pin)


def delete_pin(serial):
    keyring.delete_password(SERVICE, account(serial))


TOTP_ACCOUNT = "totp:gerid"


def get_totp_secret():
    secret = _read(SERVICE, TOTP_ACCOUNT)
    if not secret:
        raise LookupError("Segredo TOTP do GERID não está no cofre. Grave com: uv run gerid-poc totp-set")
    return secret


def set_totp_secret(secret):
    keyring.set_password(SERVICE, TOTP_ACCOUNT, secret)
