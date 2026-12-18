"""Rotas de cadastro de requerimentos do portal do INSS e a leitura das respostas.

Só traduz chamadas e respostas: não decide nada sobre o caso. As falhas viram `ErroPortal`
(transporte ou contrato) ou `Pendencias` (o portal apontou algo que a pessoa precisa revisar).
"""

import json
from functools import partial
from urllib.parse import urlencode

from gerid_adapter.api import ApiError, PortalApi
from gerid_adapter.http import impersonated_post_json

BASE = "/apis/requerimentosPortalApi/requerimento"
CADASTRO = BASE + "/cadastro"


class Pendencias(ValueError):
    """O caso precisa de revisão humana; `resultado` é o JSON devolvido pelas CLIs."""

    def __init__(self, itens, **dados):
        super().__init__("Preparação incompleta.")
        self.resultado = {"estado": "revisar", "pendencias": itens, **dados}


class ErroPortal(RuntimeError):
    def __init__(self, etapa, status=None):
        super().__init__(etapa)
        self.etapa, self.status = etapa, status


class PortalCadastro(PortalApi):
    """Cliente das rotas de cadastro (consulta, validação, criação, procurador e comprovante)."""

    def __init__(self, token, *, token_servidor=None, transport=None, poster=None):
        super().__init__(token, transport=transport, poster=poster or partial(
            impersonated_post_json, timeout=90, allow_redirects=False))
        self.token_servidor = token_servidor

    def _headers(self):
        headers = super()._headers()
        if self.token_servidor:
            headers["tokenServidor"] = self.token_servidor
        return headers

    def ler(self, etapa, caminho, query=None, *, pdf=False):
        try:
            resposta = self._get(caminho, query)
            if resposta is None:
                return None
            return resposta.body if pdf else json.loads(resposta.body)
        except (ApiError, RuntimeError, OSError, ValueError) as exc:
            raise ErroPortal(etapa, getattr(exc, "status", None)) from None

    def enviar(self, etapa, caminho, dados, query=None):
        rota = caminho + ("?" + urlencode(query) if query else "")
        try:
            return self._post_json(rota, dados)
        except (ApiError, RuntimeError, OSError, ValueError) as exc:
            raise ErroPortal(etapa, getattr(exc, "status", None)) from None

    def recuperar(self, dados):
        resposta = self.enviar("recuperar", CADASTRO + "/requerimento/recuperar",
                               dados, {"simples": "false"})
        return resposta or {}

    def tarefa(self, protocolo):
        return self.ler("tarefa", BASE + f"/ec/tarefa/{protocolo}")

    def comprovante(self, protocolo, cpf):
        return self.ler("comprovante", "/apis/consolidadorECApi/comprovante-interessado",
                        {"protocolo": protocolo, "cpf": int(cpf), "sistema": "PAT"}, pdf=True)


def aviso_ou_erro(resposta, etapa):
    """Erros do portal viram pendência; devolve os avisos."""
    if not isinstance(resposta, dict):
        raise ErroPortal(etapa)
    messages = resposta.get("messages", resposta)
    if not isinstance(messages, dict):
        raise ErroPortal(etapa)
    if messages.get("errors"):
        raise Pendencias([f"O GERID apontou erros em {etapa}."], erros_gerid=messages["errors"])
    return list(messages.get("warnings") or [])


def candidato(resposta):
    """Protocolo numérico de uma resposta de criação ou de recuperação, se houver."""
    answer = resposta.get("answer")
    if not isinstance(answer, dict):
        return None
    protocolo = str(answer.get("protocoloRequerimento") or answer.get("protocolo") or "")
    return protocolo if protocolo.isascii() and protocolo.isdigit() else None


def checar_validacao(resposta):
    """Barra validações que exigem tratamento fora do fluxo; devolve divergências como avisos."""
    answer = resposta.get("answer")
    if not isinstance(answer, dict):
        raise ErroPortal("validacao")
    biometria = answer.get("validacaoBiometria") or {}
    if (any(answer.get(k) for k in ("numeroProtocoloTarefaIncompativel", "numeroProtocoloAgendamentoIncompativel",
                                   "numeroProtocoloTarefaRecurso", "numeroProtocoloTarefaRdbi",
                                   "servicoParaRedirecionar", "deveCriarRecurso"))
            or biometria.get("validacaoRequerQuestionario") or biometria.get("validacaoDispensaEmAnalise")
            or biometria.get("validacaoAtiva") and not biometria.get("biometriaEncontrada")
            and not biometria.get("validacaoLiberadaAutomaticamente")):
        raise Pendencias(["A validação do GERID exige um tratamento fora deste fluxo."],
                         avisos_gerid=resposta.get("messages", {}).get("warnings") or [])
    avisos = list(answer.get("divergencias") or [])
    if answer.get("concessaoAutomaticaBloqueada"):
        avisos.append("O GERID informou bloqueio da concessão automática.")
    return avisos
