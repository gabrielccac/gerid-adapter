"""Seleção genérica dos campos adicionais pela regra de exibição do portal."""

import re
from datetime import datetime

from gerid_adapter.requerimentos.portal import Pendencias


def chave(campo):
    """Como o campo é referido nas respostas: a sigla, se houver, senão o id."""
    return campo.get("sigla") or str(campo["id"])


def visiveis(campos, valores):
    """Regra de exibição do portal: um campo aparece se uma resposta escolhida aponta para ele
    (`idServicoCampoAdicionalRel`), ou se ninguém aponta para ele e ele é visível ao usuário."""
    apontam = {}
    for origem in campos:
        for opcao in origem.get("valores") or []:
            if opcao.get("idServicoCampoAdicionalRel"):
                apontam.setdefault(opcao["idServicoCampoAdicionalRel"], []).append((origem, opcao["valor"]))

    def mostra(campo, vistos):
        if campo["id"] in vistos:
            return False
        if campo["id"] in apontam:
            return any(valores.get(origem["id"]) == valor and mostra(origem, vistos | {campo["id"]})
                       for origem, valor in apontam[campo["id"]])
        return bool(campo.get("visivelUsuario"))
    return {c["id"] for c in campos if mostra(c, frozenset())}


def normalizar(campo, valor):
    mascara = campo.get("tipoMascara")
    if mascara == "CPF":
        digitos = re.sub(r"\D", "", valor)
        return digitos if len(digitos) == 11 else None
    if mascara == "DATA":
        try:
            datetime.strptime(valor, "%d/%m/%Y")
        except ValueError:
            return None
    return valor


def selecionar_campos(definicoes, respostas):
    """Aplica as respostas, abre os campos dependentes e lista o que falta, com as opções."""
    campos = [c for c in definicoes if c.get("ativo", True)]
    por_chave = {}
    for c in campos:
        for k in {chave(c), str(c["id"])}:
            por_chave.setdefault(k, []).append(c)
    erros, valores = [], {}
    for k, valor in respostas.items():
        alvo = por_chave.get(k)
        if not alvo:
            erros.append({"campo": k, "erro": "não existe neste serviço"})
        elif len(alvo) > 1:
            erros.append({"campo": k, "erro": "sigla repetida; use o id do campo",
                          "ids": [c["id"] for c in alvo]})
        else:
            valores[alvo[0]["id"]] = valor
    for c in campos:  # valores que o GERID já pré-preenche (CPF do procurador, NIT)
        if c["id"] not in valores and c.get("valor"):
            valores[c["id"]] = c["valor"]
    abertos = visiveis(campos, valores)
    pendentes, saida = [], []
    for c in campos:
        aberto = c["id"] in abertos
        opcoes = [v["valor"] for v in (c.get("valores") or []) if "valor" in v]
        valor = valores.get(c["id"], "")
        respondido = chave(c) in respostas or str(c["id"]) in respostas
        if respondido and not aberto:
            erros.append({"campo": chave(c), "erro": "o campo não aparece com as outras respostas"})
            valor = c.get("valor") or ""
        if aberto:
            if valor and opcoes:  # o GERID guarda opções com espaço sobrando ("C) Não "): envia a dele
                valor = next((o for o in opcoes if o.strip() == valor.strip()), valor)
            if valor and opcoes and valor not in opcoes:
                erros.append({"campo": chave(c), "erro": "opção inválida", "opcoes": opcoes})
            elif valor and normalizar(c, valor) is None:
                erros.append({"campo": chave(c), "erro": f"formato inválido ({c.get('mascara')})"})
            elif not valor and c.get("tipoExigencia") == "OBRIGATORIO":
                pendentes.append({"campo": chave(c), "pergunta": (c.get("nome") or "").strip(),
                                  "opcoes": opcoes, "formato": c.get("mascara")})
            if valor:
                valor = normalizar(c, valor) or valor
                valores[c["id"]] = valor
        saida.append({"id": c["id"], "valor": valor if (aberto or valor == c.get("valor")) else "",
                      "visivelUsuario": aberto})
    if erros or pendentes:
        raise Pendencias(["Responda as perguntas do formulário."] if pendentes else ["Confira as respostas."],
                         perguntas=pendentes, erros_respostas=erros)
    resumo = {(c.get("nome") or chave(c)).strip(): valores[c["id"]]
              for c in campos if c["id"] in abertos and valores.get(c["id"])}
    return saida, resumo
