"""Chamadas à API interna do portal INSS com o token do GERID (somente leitura).

Reaproveita o transporte HTTP do `http.py`. O token é o `ifs_auth`/`gerid_token`
emitido depois do login por certificado; ele fica amarrado (claims `auth-ip` e
`auth-user-agent`) ao IP e ao User-Agent do momento do login, então reusamos o
próprio `auth-user-agent` do token para não ser recusado.

As rotas com captcha (`/notificacao` e `/tarefa/consulta`) recebem o
`tokenReCAPTCHA` como argumento: ele é de uso único e precisa ser mintado na
página autenticada (ver `recaptcha.py`) imediatamente antes da chamada.

Ritmo: o portal bloqueia (HTTP 406) por volta de 2 chamadas/s. Toda chamada ao
portal passa por um limitador único do processo (`RITMO`), com intervalo mínimo
entre requisições (`GERID_API_MIN_INTERVAL`, padrão 0,6 s). Um 406 vira
`PortalBloqueado` e nunca é repetido.

Conexão: as instâncias de `PortalApi` sem transporte próprio compartilham um
`TlsHttp` com keep-alive por User-Agent (`GERID_KEEPALIVE=0` desliga), fechado
no encerramento do processo.
"""

import atexit
import base64
import json
import os
import re
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote, urlencode
from zoneinfo import ZoneInfo

from gerid_adapter.http import TlsHttp, impersonated_post_json
from gerid_adapter.paths import state_dir

PORTAL = "https://atendimento.inss.gov.br"
REFERER = PORTAL + "/"
SAO_PAULO = ZoneInfo("America/Sao_Paulo")
SAME_ORIGIN = {
    "Origin": PORTAL,
    "Sec-Fetch-Site": "same-origin",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Dest": "empty",
}
DIGITS = re.compile(r"^\d+$")


def __getattr__(name):
    # Compatibilidade: os caminhos padrão seguem a pasta de estado efetiva (ver `paths.state_dir`).
    if name == "DEFAULT_TOKEN_PATH":
        return state_dir() / "ifs_auth.jwt"
    if name == "DEFAULT_STATE_PATH":
        return state_dir() / "portal-session.json"
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


class ApiError(RuntimeError):
    """Resposta não-2xx (ou corpo inválido) da API do portal."""


class PortalBloqueado(ApiError):
    """406: o portal bloqueou por excesso de chamadas. Nunca é repetido automaticamente."""

    status = 406


BLOQUEIO = ("O portal bloqueou por excesso de chamadas (HTTP 406); aguarde alguns minutos "
            "antes de tentar de novo.")


def checar_bloqueio(response, rota):
    """Levanta `PortalBloqueado` (mensagem clara, sem corpo nem segredos) se o portal respondeu 406."""
    if response.status == 406:
        error = PortalBloqueado(f"{rota}: {BLOQUEIO}")
        error.status = 406
        raise error


INTERVALO_ENV = "GERID_API_MIN_INTERVAL"
INTERVALO_PADRAO = 0.6  # segundos entre requisições ao portal (o bloqueio vem por volta de 2/s)


def intervalo_configurado():
    """Intervalo mínimo entre requisições ao portal, de `GERID_API_MIN_INTERVAL` (segundos)."""
    raw = os.environ.get(INTERVALO_ENV, "").strip().replace(",", ".")
    if not raw:
        return INTERVALO_PADRAO
    try:
        value = float(raw)
    except ValueError:
        return INTERVALO_PADRAO
    return value if value >= 0 else INTERVALO_PADRAO


class Ritmo:
    """Intervalo mínimo entre requisições, compartilhado entre threads.

    Cada chamada reserva a próxima vez sob a trava e dorme fora dela: N threads
    simultâneas saem espaçadas de `intervalo`, sem segurar a trava enquanto dormem.
    `relogio` e `dormir` são injetáveis (testes sem espera de verdade).
    """

    def __init__(self, intervalo=None, relogio=time.monotonic, dormir=time.sleep):
        self.intervalo = intervalo  # None: lê GERID_API_MIN_INTERVAL a cada chamada
        self.relogio = relogio
        self.dormir = dormir
        self._lock = threading.Lock()
        self._proxima = None

    def aguardar(self):
        """Espera a vez desta requisição; devolve o instante (do `relogio`) em que ela pode sair."""
        intervalo = intervalo_configurado() if self.intervalo is None else self.intervalo
        with self._lock:
            agora = self.relogio()
            vez = agora if self._proxima is None else max(agora, self._proxima)
            self._proxima = vez + intervalo
        if vez > agora:
            self.dormir(vez - agora)
        return vez


RITMO = Ritmo()  # único do processo: toda chamada ao portal passa por aqui

KEEPALIVE_ENV = "GERID_KEEPALIVE"
_TRANSPORTES = {}
_TRANSPORTES_LOCK = threading.Lock()


def keep_alive_ligado():
    return os.environ.get(KEEPALIVE_ENV, "1").strip().lower() not in ("0", "false", "nao", "não", "no", "off")


def transporte_portal(user_agent):
    """Transporte compartilhado da API do portal (um por User-Agent), com keep-alive se ligado."""
    with _TRANSPORTES_LOCK:
        transport = _TRANSPORTES.get(user_agent)
        if transport is None:
            transport = _TRANSPORTES[user_agent] = TlsHttp(user_agent=user_agent, keep_alive=keep_alive_ligado())
        return transport


@atexit.register
def fechar_transportes():
    """Fecha as conexões ociosas dos transportes compartilhados (encerramento do processo)."""
    with _TRANSPORTES_LOCK:
        transports = list(_TRANSPORTES.values())
        _TRANSPORTES.clear()
    for transport in transports:
        transport.close()


class CaptchaChallenge(ApiError):
    """428: o portal exigiu o desafio de imagem (nota do token v3 ficou baixa).

    `images` guarda {id: PNG em Base64} do `imagemCaptcha`; a solução volta no
    reenvio como `?tokenDesafio=<texto>` com `tokenReCAPTCHA=<id>` no corpo.
    """

    images = {}


def _error(message, status=None, corpo=None):
    error = ApiError(message)
    error.status = status  # pyright: ignore[reportAttributeAccessIssue] (status dinâmico da exceção)
    if corpo is not None:
        error.corpo = corpo  # pyright: ignore[reportAttributeAccessIssue] (corpo dinâmico da exceção)
    return error


def recusa_de_captcha(error):
    """O erro é o portal recusando o captcha (vale mintar outro token e tentar de novo)?

    428 é o desafio de imagem. 400 só conta quando a resposta fala do captcha ("Erro de
    validação do reCAPTCHA"): os outros 400 são validação do pedido (ex.: "O intervalo entre
    as datas não pode ultrapassar 6 meses") e repetir com outro token não muda nada.
    """
    status = getattr(error, "status", None)
    if status == 428:
        return True
    if status != 400:
        return False
    corpo = getattr(error, "corpo", None)
    return "captcha" in (str(error) if corpo is None else corpo).lower()


def jwt_claims(token):
    """Claims do JWT. Não verifica a assinatura: só lê os valores públicos."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Token do GERID não é um JWT.")
    segment = parts[1]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def load_token(path=None):
    path = Path(path or state_dir() / "ifs_auth.jwt")
    if not path.is_file():
        raise FileNotFoundError(f"Token do GERID não encontrado em {path}. Rode antes: uv run gerid-poc authorize")
    return path.read_text(encoding="utf-8").strip()


def seconds_left(token):
    """Segundos até o `exp` do token (negativo se já expirou)."""
    return int(jwt_claims(token).get("exp", 0) - __import__("time").time())


def _search_date(value, fallback):
    """Data no formato que a busca espera (`YYYY-MM-DDT03:00:00.000Z`)."""
    if not value:
        return fallback.strftime("%Y-%m-%dT03:00:00.000Z")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        return f"{value}T03:00:00.000Z"
    raise ValueError(f"Data de busca inválida: {value!r} (use AAAA-MM-DD).")


def _digits(value, name):
    if not isinstance(value, str) or not DIGITS.fullmatch(value):
        raise ValueError(f"{name} deve conter apenas dígitos.")
    return value


class PortalApi:
    def __init__(self, token, transport=None, poster=None, ritmo=None):
        self.token = token
        self.claims = jwt_claims(token)
        # O token é amarrado ao User-Agent do login; reusar o mesmo evita recusa.
        user_agent = self.claims.get("auth-user-agent") or "gerid-adapter"
        self.transport = transport or transporte_portal(user_agent)
        # As rotas com captcha barram outros fingerprints TLS (403/EOF):
        # usam TLS impersonando o Chrome.
        self.poster = poster or impersonated_post_json
        self.ritmo = ritmo or RITMO

    def _headers(self):
        return {"Authorization": f"Bearer {self.token}", "Referer": REFERER}

    def _get(self, path, query=None):
        url = PORTAL + path + (f"?{urlencode(query)}" if query else "")
        self.ritmo.aguardar()
        response = self.transport.get(url, headers=self._headers())
        checar_bloqueio(response, f"GET {path}")
        if response.status == 204:
            return None
        if not 200 <= response.status < 300:
            body = response.body[:400].decode("utf-8", "replace")
            raise _error(f"GET {path} falhou ({response.status}): {body}", response.status)
        return response

    def alive(self):
        """Prova de vida: o token vale NO SERVIDOR (exp local pode mentir).

        Rota 3 com protocolo inexistente: 204 ou erro de negócio = viva;
        401 = morta; falha de rede = morta (a cascata de refresh dirá o porquê).
        """
        try:
            self.ritmo.aguardar()
            response = self.transport.get(
                PORTAL + "/apis/requerimentosPortalApi/requerimento/ec/tarefa/00000000000",
                headers=self._headers(),
            )
        except Exception:
            return False
        return response.status != 401

    def get_task(self, protocolo):
        """Detalhes de uma tarefa, ou None se não existir (o portal responde 204)."""
        _digits(protocolo, "protocolo")
        response = self._get(f"/apis/requerimentosPortalApi/requerimento/ec/tarefa/{protocolo}")
        return None if response is None else json.loads(response.body)

    def attachment(self, protocolo, anexo_id):
        """Anexo bruto em Base64 e o nome sugerido pelo Content-Disposition (ou None)."""
        _digits(protocolo, "protocolo")
        _digits(anexo_id, "anexoId")
        response = self._get(f"/apis/arquivosPortalApi/tarefa/{protocolo}/anexo/{anexo_id}")
        if response is None:
            return None
        return {
            "filename": response.header("content-disposition"),
            "base64": response.body.decode("ascii", "replace").strip(),
        }

    def _post_json(self, path, payload):
        headers = {**self._headers(), **SAME_ORIGIN, "Referer": PORTAL + "/tarefas"}
        self.ritmo.aguardar()
        response = self.poster(PORTAL + path, payload, headers)
        checar_bloqueio(response, f"POST {path.split('?', 1)[0]}")
        if response.status == 428:
            try:
                data = json.loads(response.body or b"null") or {}
            except ValueError:
                data = {}
            images = data.get("imagemCaptcha") if isinstance(data, dict) else None
            if isinstance(images, dict) and images:
                error = CaptchaChallenge(f"POST {path} pediu desafio de imagem (428)")
                error.status = 428  # pyright: ignore[reportAttributeAccessIssue] (status dinâmico da exceção)
                error.images = dict(images)
                raise error
        if not 200 <= response.status < 300:
            body = response.body[:200].decode("utf-8", "replace")
            raise _error(f"POST {path} falhou ({response.status}): {body}", response.status, corpo=body)
        return json.loads(response.body or b"null")

    def notifications(self, recaptcha_token, first=0):
        """Notificações da conta PAT. O token captcha é de uso único (ver `recaptcha`)."""
        if not isinstance(first, int) or isinstance(first, bool) or first < 0:
            raise ValueError("first deve ser um inteiro a partir de 0.")
        return self._post_json(
            f"/apis/requerimentosPortalApi/requerimento/ec/notificacao?first={first}",
            {"tokenReCAPTCHA": recaptcha_token},
        )

    def search_tasks(self, recaptcha_token, page=1, page_size=20, **filters):
        """Busca paginada de tarefas. O token captcha é de uso único (ver `recaptcha`)."""
        return self._search(recaptcha_token, page, page_size, **filters)

    def search_tasks_challenge(self, captcha_id, solution, page=1, page_size=20, **filters):
        """Reenvia a busca resolvendo o desafio de imagem (428).

        Contrato observado na UI do portal: a solução vai na query
        (`&tokenDesafio=<texto>`) e o id do desafio no corpo, no campo
        `tokenReCAPTCHA`. Uma solução errada devolve outro 428 com imagem nova.
        """
        return self._search(captcha_id, page, page_size, token_desafio=solution, **filters)

    def _search(self, token, page, page_size, token_desafio=None, **filters):
        if isinstance(page, bool) or not isinstance(page, int) or page < 1:
            raise ValueError("page deve ser um inteiro a partir de 1.")
        if isinstance(page_size, bool) or not isinstance(page_size, int) or not 1 <= page_size <= 100:
            raise ValueError("page_size deve estar entre 1 e 100.")
        now = datetime.now(SAO_PAULO)
        extra = f"&tokenDesafio={quote(str(token_desafio))}" if token_desafio else ""
        return self._post_json(
            "/apis/requerimentosPortalApi/requerimento/ec/tarefa/consulta"
            f"?first={(page - 1) * page_size}&pageSize={page_size}{extra}",
            {
                "cpf": filters.get("cpf") or "",
                "nome": filters.get("nome") or "",
                "protocolo": filters.get("protocolo") or "",
                "status": filters.get("status") or "",
                "tokenReCAPTCHA": token,
                "dataAtualizacaoInicial": _search_date(filters.get("dataAtualizacaoInicial"), now - timedelta(days=180)),
                "dataAtualizacaoFinal": _search_date(filters.get("dataAtualizacaoFinal"), now),
                "situacaoTarefa": filters.get("situacaoTarefa") or "",
            },
        )

    def process(self, protocolo):
        """Relatório consolidado do processo. CPF e nome saem do próprio token."""
        _digits(protocolo, "protocolo")
        raw_cpf = re.sub(r"\D", "", str(self.claims.get("cpf") or self.claims.get("user_name") or ""))
        cpf = raw_cpf.zfill(11)
        nome = str(self.claims.get("nome") or "").strip()
        if not raw_cpf or not re.fullmatch(r"\d{11}", cpf) or not nome:
            raise ApiError("O token do GERID não contém CPF e nome utilizáveis.")
        response = self._get(
            "/apis/consolidadorECApi/pap/metadados",
            {"protocolo": protocolo, "sistema": "PAT", "cpf": cpf, "nome": nome, "async": "false"},
        )
        if response is None:
            return None
        payload = json.loads(response.body)
        return {
            "protocolo": payload.get("protocolo", int(protocolo)),
            "permitidoEmissaoSemConfirmacao": payload.get("permitidoEmissaoSemConfirmacao"),
            "relatorio": payload.get("relatorio"),
        }
