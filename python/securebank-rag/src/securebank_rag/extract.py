"""Extração de texto de PDF, DOCX, TXT e MD.

O tipo real já foi validado pela rag-api (bytes mágicos, macros, conteúdo ativo). Aqui só
se extrai o texto e se apontam trechos que o leitor não vê, mas que iriam para o índice:
texto oculto, fonte branca ou minúscula no DOCX. Esses avisos viram alertas na fila do
curador. OCR não está habilitado: PDF escaneado sem camada de texto volta vazio.
"""

from __future__ import annotations

import io
import re
import zipfile
from dataclasses import dataclass, field
from xml.etree import ElementTree as ET  # noqa: S405 (XML de dentro do DOCX já validado; sem DTD)

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


@dataclass
class Warning:
    kind: str
    severity: str
    rule: str
    detail: str
    excerpt: str = ""


@dataclass
class Extracted:
    text: str
    pages: int | None = None
    warnings: list[Warning] = field(default_factory=list)


def _normalize(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def extract_text_file(data: bytes) -> Extracted:
    return Extracted(_normalize(data.decode("utf-8")))


def extract_pdf(data: bytes) -> Extracted:
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data))
    if reader.is_encrypted:
        raise ValueError("PDF protegido por senha")
    pages = []
    for page in reader.pages:
        pages.append(page.extract_text() or "")
    ex = Extracted(_normalize("\n\n".join(pages)), pages=len(reader.pages))
    if len(reader.pages) > 0 and len(ex.text) < 20 * len(reader.pages):
        ex.warnings.append(
            Warning(
                "extraction",
                "warning",
                "pouco_texto",
                f"só {len(ex.text)} caracteres em {len(reader.pages)} página(s): "
                "PDF escaneado? confira o texto extraído",
            )
        )
    return ex


def _run_hidden(rpr: ET.Element | None) -> str | None:
    if rpr is None:
        return None
    if rpr.find(W + "vanish") is not None or rpr.find(W + "specVanish") is not None:
        return "texto marcado como oculto"
    color = rpr.find(W + "color")
    if color is not None and (color.get(W + "val") or "").upper() in ("FFFFFF", "FEFEFE"):
        return "fonte branca"
    size = rpr.find(W + "sz")
    if size is not None:
        try:
            if int(size.get(W + "val") or "99") <= 4:  # meio-pontos: <= 2 pt
                return "fonte minúscula"
        except ValueError:
            pass
    return None


def extract_docx(data: bytes) -> Extracted:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        xml = zf.read("word/document.xml")
    root = ET.fromstring(xml)  # noqa: S314
    paragraphs: list[str] = []
    hidden: dict[str, list[str]] = {}
    for p in root.iter(W + "p"):
        parts = []
        style = p.find(f"{W}pPr/{W}pStyle")
        prefix = ""
        if style is not None and (style.get(W + "val") or "").lower().startswith(("heading", "titulo", "título")):
            prefix = "## "
        for r in p.iter(W + "r"):
            txt = "".join(t.text or "" for t in r.iter(W + "t"))
            if not txt:
                continue
            reason = _run_hidden(r.find(W + "rPr"))
            if reason:
                hidden.setdefault(reason, []).append(txt)
            parts.append(txt)
        line = "".join(parts).strip()
        if line:
            paragraphs.append(prefix + line)
    ex = Extracted(_normalize("\n\n".join(paragraphs)))
    for reason, texts in hidden.items():
        joined = " ".join(texts)
        ex.warnings.append(
            Warning(
                "hidden_text",
                "high",
                "docx_" + reason.replace(" ", "_").replace("ú", "u").replace("á", "a"),
                f"{len(texts)} trecho(s) com {reason}: o leitor não vê, mas iria para o índice",
                joined[:240],
            )
        )
    return ex


def extract(file_type: str, data: bytes) -> Extracted:
    if file_type in ("txt", "md"):
        return extract_text_file(data)
    if file_type == "pdf":
        return extract_pdf(data)
    if file_type == "docx":
        return extract_docx(data)
    raise ValueError(f"tipo não suportado: {file_type}")
