"""Servidor MCP do GERID: notificações, tarefas, detalhes e documentos via Claude.

Ferramentas de leitura devolvem JSON; as de documento baixam o PDF e devolvem
o caminho local (pasta de downloads, `GERID_DOWNLOAD_DIR`, 0600) e `savedAs` com os metadados.
Nenhum token ou segredo aparece nas respostas: só dados do portal.

Uso (Claude Desktop / Code), via `uv`::

    uv run --directory /caminho/gerid-adapter gerid-mcp

A sessão é renovada sozinha quando preciso (ver `gerid-poc ensure`) e fica na
pasta de estado (`GERID_STATE_DIR`, padrão `.local/` do repositório; ver `paths`).
As rotas com captcha mintam um token por chamada: Chrome do sistema com a janela
fora da tela (cdp-headed) e o cloak de reserva (ver `recaptcha`).
"""

import argparse
import asyncio
import base64
import html
import json
import os
import re
import sys
import threading
import time
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import unquote

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import CallToolResult, TextContent, ToolAnnotations
from pydantic import Field

from gerid_adapter import auth, docs, mcp_requerimentos
from gerid_adapter import recaptcha as recaptcha_mod
from gerid_adapter.api import ApiError, CaptchaChallenge, PortalApi, recusa_de_captcha
from gerid_adapter.paths import state_dir
from gerid_adapter.session import js_now, read_state

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)  # pyright: ignore[reportCallIssue] (alias camelCase do pydantic)
# Não muda nada no INSS, mas pode usar o token A3/PIN e gravar a sessão na pasta de estado.
SESSION = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=True)  # pyright: ignore[reportCallIssue] (alias camelCase do pydantic)
LOCAL_WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True)  # pyright: ignore[reportCallIssue] (alias camelCase do pydantic)
Digits = Annotated[str, Field(pattern=r"^\d+$")]
MaxChars = Annotated[int, Field(ge=1000, le=200_000, description="Tamanho da janela do texto extraído")]
# Pasta dos downloads. É um contrato só de arquivos: quem quiser usar um documento baixado (outro MCP,
# outro sistema) lê desta pasta pelo nome em `savedAs`. O padrão é a pasta compartilhada de documentos
# que os conectores do Jurisync já usam; GERID_DOWNLOAD_DIR escolhe outra.
def _download_dir():
    return Path(os.environ.get("GERID_DOWNLOAD_DIR") or Path.home() / ".local" / "share" / "jurisync" / "documents")


MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024

server = MCPServer("gerid-adapter", version="1.0.0")


def sanitize(value):
    """Tira URLs e segredos do texto que chega ao modelo (sem comer prosa como "token A3")."""
    text = re.sub(r"https?://\S+", "[url]", str(value or ""), flags=re.I)
    text = re.sub(r"Bearer\s+[^\s,;]+", "[redacted]", text)
    text = re.sub(r"(?:access[_-]?token|secret|password|passwd|pwd)\s*=\s*[^\s,;]+", "[redacted]", text, flags=re.I)
    text = re.sub(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", "[redacted-jwt]", text)
    return re.sub(r"\s+", " ", text).strip()[:2000]


def _state_dir():
    """Pasta de estado da cascata inteira (GERID_STATE_DIR ou o padrão; ver `paths.state_dir`)."""
    return state_dir()


def _load_token():
    from gerid_adapter.api import load_token

    return load_token(_state_dir() / "ifs_auth.jwt")


def _portal():
    return PortalApi(_load_token())


def _session_state(state_dir):
    return read_state(state_dir / "portal-session.json")


def _mint(state_dir, backend=None):
    name = backend or _attempts()[0]
    if name == "http":
        # Experimental, sem navegador: não precisa do portal-session.json (só o UA do ifs_auth).
        try:
            token = (Path(state_dir) / "ifs_auth.jwt").read_text(encoding="utf-8").strip()
        except OSError:
            token = None
        return recaptcha_mod.mint({"ifs_auth": token} if token else {}, backend_name="http")
    # A SPA redireciona ao CAS quando ifs_ts + ifs_ei vence. Para a API vale o ifs_auth.
    state = _session_state(state_dir)
    state["ifs_ts"] = state["ifs_iat"] = js_now()
    return recaptcha_mod.mint(state, backend_name=name, headless=(name != "cdp-headed"))


def do_ensure(state_dir=None, verificar=False, forcar=False, recusado=None):
    """Garante sessão válida (renova sozinho o que expirou). O núcleo não escreve no stdout.

    Padrão (antes de cada ferramenta): confia no prazo do ifs_auth, sem prova de vida.
    ``verificar=True`` (ferramenta `gerid_ensure_session`): prova de vida no servidor.
    ``forcar``/``recusado``: a API recusou o token (401); ver `auth.ensure`.
    """
    state_dir = Path(state_dir or _state_dir())
    options = {key: value for key, value in (("verificar", verificar), ("forcar", forcar), ("recusado", recusado))
               if value}
    try:
        result = auth.ensure(state_dir, **options)
    except auth.FalhaSessao as error:
        problems = do_diagnose()
        details = "; ".join(f"{item['item']}: {item['estado']}" for item in problems["problemas"])
        hint = ("Conecte o token A3 e confira os segredos no cofre"
                if error.motivo not in (auth.Motivo.TOTP_RECUSADO, auth.Motivo.TROCA_FALHOU, auth.Motivo.REDE)
                else "Não repeti nada que exija o TOTP ou o PIN; tente de novo em instantes")
        raise RuntimeError(
            f"renovação da sessão falhou [{error.motivo}] ({error}"
            + (f"; {details}" if details else "") + f"). {hint}"
        ) from error
    return {"ok": True, "refreshed": result.renovada, "valid_minutes": result.minutos}


def _com_portal(call, portal=None, state_dir=None):
    """Ponto único das ferramentas de leitura: sessão pelo prazo, chamada, e renovação no 401.

    Garante a sessão sem prova de vida e roda ``call(portal)``. Se a API recusar o
    token (401) apesar do prazo, força a renovação e repete UMA vez com o token novo
    (ver `auth.repetir_apos_401`). Só para leituras: nada aqui cria nada no INSS.
    """
    do_ensure(state_dir)
    used = {}

    def attempt():
        api = used["api"] = portal or _portal()
        return call(api)

    def renew():
        do_ensure(state_dir, forcar=True, recusado=getattr(used.get("api"), "token", None))

    return auth.repetir_apos_401(attempt, renew)


def do_end_session(state_dir=None):
    """Encerra a sessão no GERID e apaga os tokens locais (os downloads ficam)."""
    return auth.end_session(Path(state_dir or _state_dir()))


_PROBLEM_LABELS = (("token A3", "token"), ("PIN", "pin"), ("TOTP", "totp"))


def do_diagnose():
    """Pré-verificação para o agente: A3? PIN/TOTP? Rede? (sem segredos)."""
    from gerid_adapter import net as netprobe

    state = auth.diagnose()
    net = netprobe.gerid_status()
    problems = [
        {"item": label, "estado": getattr(state, name).detalhe}
        for label, name in _PROBLEM_LABELS
        if getattr(state, name).bloqueia
    ]
    if net["tcp_8443"].startswith("falhou"):
        problems.append({"item": "rede", "estado": net["veredito"]})
    browser = state.navegador
    if browser is not None and browser.estado is auth.Estado.AUSENTE:
        problems.append({"item": "navegador do captcha", "estado": browser.detalhe})
    result = {"problemas": problems, "token": state.token.detalhe, "pin": state.pin.detalhe,
              "totp": state.totp.detalhe, "rede_443": net["tcp_443"], "rede_8443": net["tcp_8443"],
              "egress_ip": net["egress_ip"], "veredito_rede": net["veredito"]}
    if browser is not None:
        result["navegador"] = browser.detalhe
    if state.assinador is not None:  # GERID_SIGNER em uso (chave acrescentada; as outras não mudam)
        result["assinador"] = state.assinador
    stats = captcha_stats()
    if stats:  # medição dos backends do captcha neste processo (chave acrescentada, só se houver)
        result["captcha_medicao"] = stats
    return result


def _attempts():
    """Tenta tokens novos no Chrome headed persistente antes da reserva do MCP."""
    preferred = os.environ.get("INSS_BROWSER")
    if preferred == "cdp-headed":
        return ["cdp-headed"] * 3
    if preferred:  # escolha explícita: preferido na frente, headed de reserva
        return [preferred, "cdp-headed", "cdp-headed", "cdp-headed"]
    return ["cdp-headed", "cdp-headed", "cdp-headed", "cloak"]


# Medição dos backends do captcha (processo inteiro, sem segredo): por backend, quantas consultas
# passaram (`aceitos`, inclusive as que passaram só depois do desafio 428 resolvido por OCR, contadas
# também em `desafios_ocr`), quantos tokens o portal recusou (400/428 que voltou à fila) e quantos
# mints falharam. Sai em stderr a cada consulta e no `gerid_diagnose` (chave `captcha_medicao`).
CAPTCHA_STATS = {}
_STATS_LOCK = threading.Lock()
_CURRENT = threading.local()  # backend do token em uso na thread (para a busca contar o 428 resolvido)


def _count(backend, field):
    with _STATS_LOCK:
        item = CAPTCHA_STATS.setdefault(
            backend, {"aceitos": 0, "recusados": 0, "desafios_ocr": 0, "falhas_mint": 0})
        item[field] += 1


def captcha_stats():
    with _STATS_LOCK:
        return {backend: dict(item) for backend, item in CAPTCHA_STATS.items()}


def _log_captcha(backend, refusals):
    before = ", ".join(refusals) if refusals else "nenhuma"
    print(f"captcha: aceito com o backend {backend} (recusas/falhas antes: {before})", file=sys.stderr)


def _with_fresh_captcha(factory, state_dir):
    """Minta e chama; se o captcha for recusado (400 ou 428) ou o mint falhar, tenta de novo (outro navegador se houver).

    O 428 é o portal exigindo captcha de imagem quando a nota do token ficou baixa:
    mesmo diagnóstico do 400, e um token melhor (fallback headed) dispensa a imagem.
    Falha de ambiente (ex.: Chrome não instalado) não se repete: o navegador sai da fila.
    Se nada passar, o erro final traz a última causa de cada navegador tentado.
    """
    causes = {}  # navegador -> último erro (ordem da primeira tentativa)
    unavailable = set()
    last = None
    refusals = []  # para a medição: "http: 400", "cdp-headed: mint" (sem segredo)
    for backend in _attempts():
        if backend in unavailable:
            continue
        try:
            token = _mint(state_dir, backend=backend)
        except recaptcha_mod.BrowserUnavailable as error:  # ambiente: não adianta repetir
            unavailable.add(backend)
            causes[backend] = last = error
            _count(backend, "falhas_mint")
            refusals.append(f"{backend}: mint")
            continue
        except RuntimeError as error:  # mint falhou neste navegador: tenta o próximo
            causes[backend] = last = error
            _count(backend, "falhas_mint")
            refusals.append(f"{backend}: mint")
            continue
        _CURRENT.backend = backend
        try:
            result = factory(token)
        except ApiError as error:
            if not recusa_de_captcha(error):
                raise  # 400 de validação do pedido (ex.: período maior que 6 meses): outro token não resolve
            causes[backend] = last = error
            _count(backend, "recusados")
            refusals.append(f"{backend}: {getattr(error, 'status', None)}")
            continue
        finally:
            _CURRENT.backend = None
        _count(backend, "aceitos")
        _log_captcha(backend, refusals)
        return result
    print(f"captcha: nenhum backend passou ({', '.join(refusals) or 'fila vazia'})", file=sys.stderr)
    raise _captcha_failure(causes, last)


def _captcha_failure(causes, last):
    """Um erro com a causa de cada navegador distinto (sem repetir), no tipo e status do último."""
    if last is None:
        return RuntimeError("nenhum navegador do captcha configurado")
    message = " | ".join(f"{backend}: {error}" for backend, error in causes.items())
    error = (ApiError if isinstance(last, ApiError) else RuntimeError)(message)
    error.status = getattr(last, "status", None)  # pyright: ignore[reportAttributeAccessIssue] (status dinâmico da exceção)
    error.__cause__ = last
    return error


def do_notifications(first=0, calls=None):
    """Notificações da conta PAT (minta captcha e chama a API)."""
    portal, captcha = calls or (None, None)
    state_dir = _state_dir()

    def call(api):
        if captcha is not None:
            return api.notifications(captcha, first=first)
        return _with_fresh_captcha(lambda token: api.notifications(token, first=first), state_dir)

    return _com_portal(call, portal, state_dir)


def do_search_tasks(calls=None, **options):
    """Busca paginada de tarefas (minta captcha e chama a API)."""
    portal, captcha = calls or (None, None)
    state_dir = _state_dir()
    page = options.pop("page", 1)
    page_size = options.pop("page_size", 20)

    def call(api):
        if captcha is not None:
            return api.search_tasks(captcha, page=page, page_size=page_size, **options)

        def factory(token):
            try:
                return api.search_tasks(token, page=page, page_size=page_size, **options)
            except CaptchaChallenge as challenge:
                # Nota do token ficou baixa: o portal pediu o desafio de imagem.
                # Resolve por OCR (sem navegador); se falhar, a fila tenta outro backend.
                result = _solve_challenge(api, challenge, page, page_size, **options)
                backend = getattr(_CURRENT, "backend", None)
                if backend:  # o token levou 428: a medição separa isso de "passou direto"
                    _count(backend, "desafios_ocr")
                return result

        return _with_fresh_captcha(factory, state_dir)

    return _com_portal(call, portal, state_dir)


def _solve_challenge(portal, challenge, page, page_size, attempts=2, **options):
    """Lê o imagemCaptcha do 428 e reenvia; solução errada devolve novo desafio."""
    from gerid_adapter import captcha_image

    last = challenge
    for _ in range(attempts):
        images = getattr(last, "images", None) or {}
        if not images:
            raise last
        captcha_id = next(iter(images))
        try:
            png = base64.b64decode(images[captcha_id], validate=True)
            solution = captcha_image.solve(png)
        except Exception as error:
            # Preserva o 428 para a fila continuar se o OCR estiver indisponível.
            raise last from error
        try:
            return portal.search_tasks_challenge(captcha_id, solution, page=page, page_size=page_size, **options)
        except CaptchaChallenge as again:
            last = again
    raise last


def do_get_task(protocolo, portal=None, full=False):
    """Detalhes de uma tarefa: visão compacta (padrão) ou o JSON bruto do portal."""
    task = _com_portal(lambda api: api.get_task(protocolo), portal)
    if task is None:
        raise LookupError(f"protocolo {protocolo} não encontrado")
    return task if full else compact_task(task)


_TAG = re.compile(r"<(/?)([a-zA-Z0-9]+)[^>]*>")


def html_to_text(value):
    """Comentários do portal vêm em HTML: texto com quebras e listas indentadas."""
    parts, depth, last = [], 0, 0
    source = str(value or "")
    for tag in _TAG.finditer(source):
        parts.append(source[last:tag.start()])
        last = tag.end()
        closing, name = tag[1] == "/", tag[2].lower()
        if name in ("ul", "ol"):
            depth = max(0, depth + (-1 if closing else 1))
            parts.append("\n")
        elif name == "li" and not closing:
            parts.append("\n" + "  " * max(0, depth - 1) + "- ")
        elif name in ("br", "p", "div", "li"):
            parts.append("\n")
    parts.append(source[last:])
    text = html.unescape("".join(parts)).replace("\xa0", " ")
    lines = (re.sub(r"(?<=\S)[ \t]+", " ", line).rstrip() for line in text.splitlines())
    return "\n".join(line for line in lines if line.strip())


_DECISION = re.compile(r"(não )?foi reconhecido o direito", re.I)
_NB = re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d\b")
_REASON = re.compile(r"motivo\(s\):\s*(.+?)\s*(?:Comunicamos|Caso discorde|$)", re.I | re.S)


def _decision(comments):
    """A comunicação de decisão mais recente: resultado, NB e motivo."""
    for comment in reversed(comments):
        found = _DECISION.search(comment["texto"])
        if not found:
            continue
        nb = _NB.search(comment["texto"])
        reason = _REASON.search(comment["texto"])
        return {"resultado": "indeferido" if found[1] else "deferido", "data": comment["data"],
                "nb": nb[0] if nb else None, "motivo": reason[1].strip() if reason else None}
    return None


def _age(birth, today=None):
    try:
        year, month, day = (int(part) for part in str(birth)[:10].split("-"))
    except ValueError:
        return None
    today = today or __import__("datetime").date.today()
    return today.year - year - ((today.month, today.day) < (month, day))


def _unique(items, key):
    seen, out = set(), []
    for item in items or []:
        if item.get(key) not in seen:
            seen.add(item.get(key))
            out.append(item)
    return out


def _requirement(task):
    """O que o INSS está pedindo numa exigência aberta (None quando não há)."""
    kind = task.get("tipoExigencia")
    docs_required = [
        {"nome": item.get("nome"), "obrigatorio": bool(item.get("obrigatorio")),
         "extensoes": item.get("extensoes") or []}
        for item in task.get("definicoesAnexoExigencia") or [] if item.get("ativo", True)
    ]
    fields = [item.get("nome") for item in task.get("camposAdicionaisExigencia") or [] if item.get("nome")]
    if not (kind or docs_required or fields):
        return None
    return {"tipo": kind, "documentosExigidos": docs_required, "camposExigidos": fields}


def compact_task(task):
    """Só o que importa para triagem e peças, sem duplicatas nem HTML (~3x menor).

    Traz o que a rotina GERID→Juridiq usa: nome, CPF, nascimento (menor?),
    protocolo, NB, serviço, status, decisão com motivo, agendamentos e prazos.
    """
    comments = [
        {"data": item.get("dataCriacao"), "servidor": bool(item.get("incluidoPorServidor")),
         "texto": html_to_text(item.get("conteudo")),
         "anexos": [anexo.get("id") for anexo in item.get("anexos") or []]}
        for item in task.get("comentarios") or [] if item.get("visivel", True)
    ]
    people = []
    for person in _unique(task.get("interessados"), "cpf"):
        age = _age(person.get("dataNascimento"))
        people.append({"nome": person.get("nome"), "cpf": str(person.get("cpf") or "").zfill(11),
                       "dataNascimento": person.get("dataNascimento"), "idade": age,
                       "menor": age is not None and age < 18, "nomeMae": person.get("nomeMae")})
    schedules = [
        {"tipo": kind, "data": item.get("descricaoDataHoraAgendamento"), "situacao": item.get("situacaoAgendamento"),
         "unidade": item.get("nomeUnidade"), "protocolo": item.get("protocolo")}
        for kind, field in (("perícia", "agendamentosPericia"), ("avaliação social", "agendamentosAvaliacaoSocial"))
        for item in task.get(field) or []
    ]
    return {
        "protocolo": task.get("protocolo"),
        "status": task.get("status"),
        "servico": task.get("nomeServico"),
        "especie": task.get("especieBeneficio"),
        "dataEntrada": task.get("dataEntradaRequerimento"),
        "unidade": task.get("nomeUnidade"),
        "unidadeCriacao": task.get("nomeUnidadeCriacao"),
        "canal": task.get("tipoCanalAtendimentoPublico"),
        "interessados": people,
        "procuradores": [item.get("nomeOuRazaoSocial") for item in task.get("procuradores") or []],
        "decisao": _decision(comments),
        "etapas": {"avaliacaoSocial": task.get("descricaoEtapaAvaliacao"), "pericia": task.get("descricaoEtapaPericia")},
        "agendamentos": schedules,
        "podeCumprirExigencia": task.get("podeCumprirExigencia"),
        "exigencia": _requirement(task),
        "comentarios": comments,
        "anexos": [
            {"id": item.get("id"), "nome": item.get("nomeArquivo"), "descricao": item.get("descricaoArquivo"),
             "categoria": item.get("categoria")}
            for item in _unique(task.get("anexos"), "id")
        ],
    }


def attachment_filename(disposition, fallback):
    """Nome seguro a partir do Content-Disposition, sem atravessar diretórios."""
    encoded = re.search(r"filename\*=UTF-8''([^;]+)", disposition or "", re.I)
    plain = re.search(r'filename="?([^";]+)"?', disposition or "", re.I)
    raw = disposition if disposition and ";" not in disposition else None
    try:
        name = unquote((encoded and encoded[1]) or (plain and plain[1]) or raw or fallback, errors="strict")
    except (UnicodeDecodeError, ValueError):
        name = fallback
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", os.path.basename(name)).strip()
    return name if name and name not in (".", "..") else fallback


def save_download(data, filename, fallback, directory=None):
    """Decodifica o Base64, salva na pasta de downloads e devolve os metadados."""
    content = docs.decode_download(data)
    meta = docs.save_bytes(content, attachment_filename(filename, fallback), fallback,
                           directory or _download_dir())
    return {**meta, "is_pdf": content.startswith(b"%PDF-")}


def do_get_attachment(protocolo, anexo_id, filename=None, portal=None, directory=None, max_chars=40_000):
    """Baixa um anexo, salva localmente e devolve metadados + 1ª janela do texto."""
    payload = _com_portal(lambda api: api.attachment(protocolo, anexo_id), portal)
    if payload is None:
        raise LookupError(f"anexo {anexo_id} não encontrado no protocolo {protocolo}")
    content = docs.decode_download(payload["base64"])
    fallback = f"{protocolo}-{anexo_id}.bin"
    # Nomes do portal se repetem entre processos ("Despacho de Análise.pdf"):
    # prefixar com protocolo e id identifica o anexo, e como o conteúdo de um id
    # não muda, baixar de novo substitui em vez de criar cópias -1, -2...
    original = attachment_filename(payload["filename"], "anexo.bin")
    name = filename or f"{protocolo}-{anexo_id}-{original}"
    meta = docs.save_bytes(content, name, fallback, directory or _download_dir(), overwrite=not filename)
    return {"protocolo": protocolo, "anexoId": anexo_id, **meta,
            **docs.slice_text(docs.cached_analysis(meta["path"], content), 0, max_chars)}


PROCESS_REUSE_SECONDS = 3600


def do_get_process(protocolo, filename=None, portal=None, directory=None, max_chars=40_000, refresh=False):
    """Baixa o relatório consolidado em PDF, salva e devolve metadados + 1ª janela.

    Sem `filename`, usa o nome canônico `<protocolo>-processo.pdf`: reaproveita a
    cópia de até 1 h (sem rede) e, ao baixar de novo, substitui a antiga.
    """
    folder = Path(directory or _download_dir())
    canonical = folder / f"{protocolo}-processo.pdf"
    if not filename and not refresh and canonical.is_file():
        age = time.time() - canonical.stat().st_mtime
        if age < PROCESS_REUSE_SECONDS:
            content = canonical.read_bytes()
            return {"protocolo": int(protocolo), "reutilizado": True, "baixadoHaMinutos": int(age // 60),
                    "path": str(canonical), "filename": canonical.name, "savedAs": canonical.name, "bytes": len(content),
                    **docs.slice_text(docs.cached_analysis(canonical, content), 0, max_chars)}
    payload = _com_portal(lambda api: api.process(protocolo), portal)
    if payload is None or not payload.get("relatorio"):
        raise LookupError(f"relatório do processo {protocolo} não disponível (protocolo inexistente ou sem acesso)")
    content = docs.decode_download(payload["relatorio"])
    meta = docs.save_bytes(content, filename or canonical.name, canonical.name, folder, overwrite=not filename)
    return {"protocolo": payload.get("protocolo", int(protocolo)),
            "permitidoEmissaoSemConfirmacao": payload.get("permitidoEmissaoSemConfirmacao"),
            "reutilizado": False, **meta, **docs.slice_text(docs.cached_analysis(meta["path"], content), 0, max_chars)}


def do_read_document(filename, offset=0, max_chars=40_000, directory=None):
    """Continua a leitura de um arquivo já baixado (janela seguinte do texto)."""
    return docs.read_saved_document(filename, offset, max_chars, directory or _download_dir())


def document_result(file):
    """Metadados em JSON + janela do texto extraído para o agente analisar."""
    file = dict(file)
    markdown = file.pop("markdown", None)
    content = [TextContent(type="text", text=json.dumps(file, ensure_ascii=False, indent=2))]
    if markdown:
        content.append(TextContent(type="text", text=f"Texto extraído do documento:\n\n{markdown}"))
    # Clientes que preferem o structured_content (ex.: Claude Code) descartam o
    # content: o texto precisa ir nos dois para chegar ao agente.
    structured = {**file, "textReturned": bool(markdown)}
    if markdown:
        structured["text"] = markdown
    return CallToolResult(content=content, structured_content=structured)


DOWNLOADS_LIMIT = 100
_GERID_NAME = re.compile(r"^\d+-")  # `<protocolo>-processo.pdf`, `<protocolo>-<anexoId>-<nome>`


def do_list_downloads(directory=None, protocolo=None, todos=False, limite=DOWNLOADS_LIMIT):
    """Arquivos já baixados pelo `gerid_get_attachment`/`gerid_get_process`.

    A pasta pode ser compartilhada com outros conectores. No padrão só entram os arquivos com
    o nome que estas ferramentas dão (`<protocolo>-...`); `todos=True` lista a pasta inteira
    (inclui os salvos com `filename` próprio). `protocolo` restringe a um protocolo e `limite`
    corta a lista (mais recentes primeiro), com `total` e `omitidos` dizendo o que ficou de fora.
    """
    folder = Path(directory or _download_dir())
    if not folder.is_dir():
        return {"files": [], "total": 0, "omitidos": 0}
    prefix = f"{_digits_only(protocolo)}-" if protocolo not in (None, "") else None
    found = []
    for path in folder.iterdir():
        name = path.name
        if not path.is_file() or name.endswith(docs.SIDECAR_SUFFIX) or name.startswith("."):
            continue
        if prefix is not None:
            if not name.startswith(prefix):
                continue
        elif not todos and not _GERID_NAME.match(name):
            continue
        stat = path.stat()
        found.append((stat.st_mtime, {"filename": name, "bytes": stat.st_size, "path": str(path)}))
    found.sort(key=lambda item: (-item[0], item[1]["filename"]))
    limite = max(1, int(limite or DOWNLOADS_LIMIT))
    files = sorted((item for _, item in found[:limite]), key=lambda item: item["filename"])
    return {"files": files, "total": len(found), "omitidos": max(0, len(found) - limite)}


def _digits_only(value):
    text = str(value).strip()
    if not text.isdigit():
        raise ValueError("protocolo deve ter só dígitos")
    return text


# Abaixo dos 60 s em que o cliente MCP desiste, para a ferramenta explicar o atraso.
CAPTCHA_BUDGET = float(os.environ.get("GERID_CAPTCHA_BUDGET", "50"))


def _prepare_browser_in_background():
    """Baixa o Chromium do cloak enquanto o servidor espera a primeira chamada."""
    if "cloak" not in _attempts():
        return

    def run():
        try:
            recaptcha_mod.prepare_cloak()
        except Exception as error:  # o mint repete e reporta; aqui só registra
            print(f"Preparo do navegador do captcha falhou: {sanitize(error)}", file=sys.stderr)

    threading.Thread(target=run, name="prepare-cloak", daemon=True).start()


async def _call(operation, label, budget=None):
    # Sem redirect_stdout aqui (troca global, insegura entre threads): o stdio_server
    # do mcp>=2.3 desvia o fd 1 para o stderr enquanto serve, e o main() tira o
    # buffer do sys.stdout para nada sobrar para o pipe no encerramento. A sessão
    # (auth.py) não imprime nada; a proteção fica para o resto (captcha, bibliotecas).
    try:
        # Playwright sync (mint do captcha) não roda dentro do loop: vai para uma thread.
        pending = operation if hasattr(operation, "__await__") else asyncio.to_thread(operation)
        value = await asyncio.wait_for(pending, budget) if budget else await pending
    except TimeoutError:
        # O cliente MCP (Claude Desktop) desiste em 60 s com um -32001 sem explicação; respondemos
        # antes. A thread segue até o fim (ex.: o download do navegador termina e a próxima passa).
        raise ToolError(
            f"{label}: sem resposta em {budget:.0f}s. Na primeira vez o navegador do captcha é baixado "
            "(centenas de MB) e isso continua em segundo plano: tente de novo em 1 a 2 minutos."
        ) from None
    except (ApiError, ValueError, RuntimeError, LookupError, FileNotFoundError, OSError) as error:
        raise ToolError(f"{label}: {sanitize(error) or 'falhou'}") from error
    except Exception as error:  # nunca vazar traceback: agente recebe mensagem útil
        raise ToolError(f"{label}: falha inesperada ({type(error).__name__}): {sanitize(error) or 'sem detalhes'}") from error
    return value if isinstance(value, dict) else {"result": value}


@server.tool(
    name="gerid_end_session",
    title="End GERID session",
    description=(
        "Encerra a sessão: faz o logout do GERID (CAS) e apaga os tokens e cookies locais; os PDFs baixados ficam. "
        "Use só quando o usuário pedir para sair/encerrar. A próxima consulta refaz o login com o token A3 "
        "(precisa estar plugado). Não altera nada no INSS além da sessão."
    ),
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=True),  # pyright: ignore[reportCallIssue] (alias camelCase do pydantic)
)
async def end_session_tool() -> dict[str, Any]:
    return await _call(lambda: do_end_session(), "gerid_end_session")


@server.tool(
    name="gerid_diagnose",
    title="Diagnose GERID prerequisites",
    description="Pré-verificação: token A3 plugado? PIN/TOTP no cofre? Devolve o que falta fazer, sem segredos. Read-only.",
    annotations=READ_ONLY,
)
async def diagnose_tool() -> dict[str, Any]:
    return await _call(lambda: do_diagnose(), "gerid_diagnose")


@server.tool(
    name="gerid_ensure_session",
    title="Ensure GERID session",
    description=(
        "Garante sessão GERID válida e diz por quantos minutos vale. Se expirou, renova sozinho: "
        "troca de token, TOTP ou, em último caso, login com o token A3 (PIN do cofre; exige a porta 8443 "
        "acessível). Grava a sessão na pasta de estado local. Não altera nada no INSS. As outras ferramentas já chamam isto."
    ),
    annotations=SESSION,
)
async def ensure_session_tool() -> dict[str, Any]:
    # Pedido explícito do usuário: aqui a prova de vida no servidor continua.
    return await _call(lambda: do_ensure(verificar=True), "gerid_ensure_session")


@server.tool(
    name="gerid_list_notifications",
    title="List GERID notifications",
    description=(
        "Notificações da conta PAT (mudanças de status dos protocolos), 10 por página, mais recentes primeiro. "
        "Devolve notificacoes[], total e naoVisualizadas. Pagine com first=0, 10, 20... "
        "Gera um token reCAPTCHA por chamada (~5 s). Read-only."
    ),
    annotations=READ_ONLY,
)
async def list_notifications_tool(first: Annotated[int, Field(ge=0)] = 0) -> dict[str, Any]:
    return await _call(lambda: do_notifications(first), "gerid_list_notifications", CAPTCHA_BUDGET)


@server.tool(
    name="gerid_search_tasks",
    title="Search GERID tasks",
    description=(
        "Busca paginada de tarefas PAT (filtros do portal). Datas em AAAA-MM-DD; sem datas, usa os últimos "
        "180 dias de atualização. situacaoTarefa é código numérico: 1=Cancelada, 2=Concluída, 3=Exigência. "
        "Evite o filtro status (valores desconhecidos). Se o portal pedir o desafio de imagem (428), ele é "
        "resolvido por OCR local e reenviado automaticamente; falhando, cai no captcha headed. "
        "Devolve tarefas[] e quantidadeTotalTarefa. Read-only."
    ),
    annotations=READ_ONLY,
)
async def search_tasks_tool(
    page: Annotated[int, Field(ge=1)] = 1,
    pageSize: Annotated[int, Field(ge=1, le=100)] = 20,
    cpf: Annotated[str | None, Field(pattern=r"^\d{11}$", description="CPF do requerente, 11 dígitos")] = None,
    nome: str | None = None,
    protocolo: Annotated[str | None, Field(pattern=r"^\d+$")] = None,
    status: str | None = None,
    dataAtualizacaoInicial: Annotated[str | None, Field(pattern=r"^\d{4}-\d{2}-\d{2}$")] = None,
    dataAtualizacaoFinal: Annotated[str | None, Field(pattern=r"^\d{4}-\d{2}-\d{2}$")] = None,
    situacaoTarefa: Annotated[str | None, Field(description="1=Cancelada, 2=Concluída, 3=Exigência")] = None,
) -> dict[str, Any]:
    return await _call(
        lambda: do_search_tasks(
            page=page, page_size=pageSize, cpf=cpf, nome=nome, protocolo=protocolo, status=status,
            dataAtualizacaoInicial=dataAtualizacaoInicial, dataAtualizacaoFinal=dataAtualizacaoFinal,
            situacaoTarefa=situacaoTarefa,
        ),
        "gerid_search_tasks",
        CAPTCHA_BUDGET,
    )


@server.tool(
    name="gerid_get_task",
    title="Get GERID task",
    description=(
        "Detalhes de uma tarefa pelo protocolo. Padrão: visão compacta (interessados com idade/menor, decisão "
        "com resultado/NB/motivo, etapas, agendamentos, comentários em texto, anexos únicos com id para "
        "gerid_get_attachment). full=true devolve o JSON bruto do portal (bem maior). Read-only."
    ),
    annotations=READ_ONLY,
)
async def get_task_tool(protocolo: Digits, full: bool = False) -> dict[str, Any]:
    return await _call(lambda: do_get_task(protocolo, full=full), "gerid_get_task")


@server.tool(
    name="gerid_get_process",
    title="Get consolidated GERID process",
    description=(
        "Baixa o relatório consolidado do processo (PDF com tarefa, anexos, despachos, CNIS e decisão) e devolve "
        "a 1ª janela do texto; continue com gerid_read_document(filename, nextOffset). Reaproveita a cópia de "
        "até 1 h sem tocar no portal; refresh=true força baixar de novo. O arquivo fica na pasta de downloads com o "
        "nome em savedAs (outras ferramentas anexam o arquivo por esse nome)."
    ),
    annotations=LOCAL_WRITE,
)
async def get_process_tool(
    protocolo: Digits, filename: str | None = None, maxChars: MaxChars = 40000, refresh: bool = False
) -> CallToolResult:
    file = await _call(lambda: do_get_process(protocolo, filename, max_chars=maxChars, refresh=refresh),
                       "gerid_get_process")
    return document_result(file) if isinstance(file, dict) and "path" in file else file


@server.tool(
    name="gerid_get_attachment",
    title="Get GERID attachment",
    description=(
        "Baixa um anexo da tarefa e devolve a 1ª janela do texto extraído para análise; continue com "
        "gerid_read_document. O arquivo fica na pasta de downloads com o nome em savedAs."
    ),
    annotations=LOCAL_WRITE,
)
async def get_attachment_tool(
    protocolo: Digits, anexoId: Digits, filename: str | None = None, maxChars: MaxChars = 40000
) -> CallToolResult:
    file = await _call(
        lambda: do_get_attachment(protocolo, anexoId, filename, max_chars=maxChars), "gerid_get_attachment"
    )
    return document_result(file) if isinstance(file, dict) and "path" in file else file


@server.tool(
    name="gerid_read_document",
    title="Read a saved GERID document",
    description="Continua a leitura de um arquivo baixado (passe filename e nextOffset). Sem login novo. Read-only.",
    annotations=READ_ONLY,
)
async def read_document_tool(
    filename: Annotated[str, Field(min_length=1, max_length=255)],
    offset: Annotated[int, Field(ge=0)] = 0,
    maxChars: MaxChars = 40000,
) -> CallToolResult:
    return document_result(await _call(lambda: do_read_document(filename, offset, maxChars), "gerid_read_document"))


@server.tool(
    name="gerid_list_downloads",
    title="List downloaded GERID documents",
    description=(
        "Arquivos já baixados por gerid_get_process/gerid_get_attachment. No padrão lista só os do GERID "
        "(nome `<protocolo>-...`), os 100 mais recentes; `protocolo` filtra um protocolo, `todos=true` "
        "mostra a pasta inteira (pode ser compartilhada com outros conectores). Read-only."
    ),
    annotations=READ_ONLY,
)
async def list_downloads_tool(protocolo: str | None = None, todos: bool = False,
                              limite: int = DOWNLOADS_LIMIT) -> dict[str, Any]:
    return await _call(lambda: do_list_downloads(None, protocolo, todos, limite), "gerid_list_downloads")


# Requerimentos (preparar → revisão humana → protocolar): ferramentas em `mcp_requerimentos`.
# Aqui a sessão é provada no servidor antes (como nas CLIs): um 401 na criação não é repetido.
mcp_requerimentos.registrar(server, _call, ensure=lambda pasta: do_ensure(pasta, verificar=True), state_dir=lambda: _state_dir())


def main(argv=None):
    parser = argparse.ArgumentParser(description="Servidor MCP do GERID (stdio, ou HTTP com --http).")
    parser.add_argument("--http", action="store_true", help="serve streamable HTTP em /mcp em vez de stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)
    _prepare_browser_in_background()
    if not args.http:
        # Qualquer print de dentro de uma ferramenta (o núcleo da sessão não imprime, mas
        # bibliotecas e o captcha podem) vai para o fd 1, que o stdio_server desvia
        # para o stderr enquanto serve. Sem buffer, cada print sai na hora; com
        # buffer, o texto retido era despejado no pipe JSON-RPC quando o fd 1
        # volta ao protocolo no encerramento (o cliente recebia JSON inválido).
        sys.stdout.reconfigure(line_buffering=True, write_through=True)  # pyright: ignore[reportAttributeAccessIssue] (sys.stdout é TextIOWrapper)
        server.run("stdio")
        return
    server.run("streamable-http", host=args.host, port=args.port)


if __name__ == "__main__":
    main()
