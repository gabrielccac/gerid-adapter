"""Documentos do caso: leitura local, conferência com o catálogo do serviço e manifesto."""

import base64
import hashlib
from pathlib import Path

from gerid_adapter.requerimentos.portal import Pendencias

MIB = 1024 * 1024
MARCAS = {
    "pdf": b"%PDF-", "jpg": b"\xff\xd8\xff", "jpeg": b"\xff\xd8\xff",
    "png": b"\x89PNG\r\n\x1a\n", "bmp": b"BM",
}
MAX_TOTAL = 50 * MIB


def arquivos_locais(caso, pasta):
    """Lê os anexos da pasta do caso. Devolve ([(definicao, nome, bytes)], erros)."""
    arquivos, erros, vistos, total = [], [], set(), 0
    for anexo in caso.anexos:
        origem = Path(anexo.arquivo)
        path = (pasta / origem).resolve()
        nome, ext = path.name, path.suffix.lstrip(".").lower()
        if (origem.is_absolute() or not path.is_relative_to(pasta) or not nome
                or any(ord(c) < 32 for c in nome) or len(nome) > 90 or nome.casefold() in vistos):
            erros.append("Use anexos com nomes únicos, dentro da pasta do caso.")
            continue
        if ext not in MARCAS:
            erros.append(f"Formato de anexo não suportado: {nome}.")
            continue
        try:
            if not path.is_file():
                raise OSError
            with path.open("rb") as file:
                raw = file.read(5 * MIB + 1)
        except OSError:
            erros.append(f"Anexo indisponível: {nome}.")
            continue
        if not raw.startswith(MARCAS[ext]) or len(raw) > 5 * MIB or total + len(raw) > MAX_TOTAL:
            erros.append(f"Anexo inválido ou acima do limite de tamanho: {nome}.")
            continue
        vistos.add(nome.casefold())
        total += len(raw)
        arquivos.append((anexo.definicao, nome, raw))
    return arquivos, erros


def manifesto(arquivos):
    """O que a revisão humana aprova de cada documento (entra no fingerprint do caso)."""
    return [
        {"definicao": tipo, "nome": nome, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
        for tipo, nome, raw in arquivos
    ]


def anexos_gerid(arquivos, catalogo):
    """Confere os arquivos com o catálogo de anexos do serviço e monta os anexos do envio."""
    config = catalogo["configuracao"]
    defs = {d["id"]: d for d in catalogo["definicoes"] if d.get("ativo", True)}
    presentes, anexos, faltam = set(), [], []
    for tipo, nome, raw in arquivos:
        definicao = defs.get(tipo)
        if (not definicao or Path(nome).suffix[1:].lower() not in
                {ext.lower().lstrip(".") for ext in definicao.get("extensoes") or []}
                or len(raw) > config["tamanhoMaximo"] * MIB):
            faltam.append(f"Confira a definição, formato e tamanho de {nome}.")
            continue
        presentes.add(tipo)
        anexos.append({"nomeArquivo": nome, "conteudoAnexo": base64.b64encode(raw).decode(),
                       "cpfCriador": 0, "tamanhoAnexo": len(raw), "idDefinicaoAnexo": tipo,
                       "descricao": definicao["nome"]})
    for tipo, definicao in defs.items():
        if definicao.get("obrigatorio") and tipo not in presentes:
            faltam.append(f"Anexo obrigatório {tipo}: {definicao['nome']}.")
    if sum(a["tamanhoAnexo"] for a in anexos) > config["tamanhoMaximoTotal"] * MIB:
        faltam.append("Os anexos superam o limite total do GERID.")
    if faltam:
        raise Pendencias(faltam, definicoes_anexo=[
            {"id": d["id"], "nome": d["nome"], "extensoes": d.get("extensoes")} for d in defs.values()
        ])
    return anexos
