"""Pasta de estado do GERID: uma fonte da verdade para todos os módulos.

Ali ficam cookies (TGC), oauth-fragment.txt, ifs_auth.jwt, gerid_token.jwt,
portal-session.json, as páginas capturadas e o perfil do Chrome do captcha.

Ordem: pasta passada explicitamente (``--dir`` da CLI, parâmetro) →
``GERID_STATE_DIR`` → ``<repositório>/.local`` (padrão histórico, mantido para
não orfanar sessões já instaladas em clientes).

A variável é lida a cada chamada (nunca congelada no import): quem define
``GERID_STATE_DIR`` depois do import continua lendo e gravando no mesmo lugar.
"""

import os
from pathlib import Path

DEFAULT_STATE_DIR = Path(__file__).resolve().parents[2] / ".local"  # fora do git; só o seu usuário lê
STATE_ENV = "GERID_STATE_DIR"


def state_dir(override=None):
    """Pasta de estado efetiva: ``override`` → ``GERID_STATE_DIR`` → ``<repo>/.local``."""
    chosen = override or os.environ.get(STATE_ENV)
    return Path(chosen).expanduser() if chosen else DEFAULT_STATE_DIR
