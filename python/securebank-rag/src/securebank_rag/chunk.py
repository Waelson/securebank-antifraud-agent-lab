"""Chunking por estrutura: seções (títulos Markdown) e parágrafos, com sobreposição.

Cada chunk leva o título da seção no começo, para que um trecho solto ainda diga de que
parte do documento veio. O tamanho alvo é em caracteres (~4 caracteres por token).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

HEADING = re.compile(r"^(#{1,6})\s+(.+)$")


@dataclass
class Chunk:
    ord: int
    text: str


def _sections(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, list[str]]] = [("", [])]
    for line in text.split("\n"):
        m = HEADING.match(line.strip())
        if m:
            out.append((m.group(2).strip(), []))
        else:
            out[-1][1].append(line)
    return [(title, "\n".join(lines).strip()) for title, lines in out if title or "\n".join(lines).strip()]


def _split_long(paragraph: str, size: int) -> list[str]:
    if len(paragraph) <= size:
        return [paragraph]
    sentences = re.split(r"(?<=[.!?;:])\s+", paragraph)
    out, cur = [], ""
    for s in sentences:
        while len(s) > size:  # frase enorme (tabela, lista sem pontuação): corte duro
            if cur:
                out.append(cur)
                cur = ""
            out.append(s[:size])
            s = s[size:]
        if cur and len(cur) + 1 + len(s) > size:
            out.append(cur)
            cur = s
        else:
            cur = f"{cur} {s}".strip()
    if cur:
        out.append(cur)
    return out


def chunk_text(text: str, size: int = 900, overlap: int = 150) -> list[Chunk]:
    chunks: list[str] = []
    for title, body in _sections(text):
        head = f"{title}\n" if title else ""
        room = max(size - len(head), 200)
        paragraphs = [p.strip() for p in re.split(r"\n\s*\n", body) if p.strip()]
        if not paragraphs and title:
            continue
        pieces: list[str] = []
        for p in paragraphs:
            pieces.extend(_split_long(p, room))
        cur = ""
        for piece in pieces:
            if cur and len(cur) + 2 + len(piece) > room:
                chunks.append(head + cur)
                tail = cur[-overlap:] if overlap else ""
                # começa a sobreposição numa fronteira de palavra
                tail = tail[tail.find(" ") + 1 :] if " " in tail else tail
                cur = f"{tail}\n\n{piece}".strip() if tail and len(tail) + 2 + len(piece) <= room else piece
            else:
                cur = f"{cur}\n\n{piece}".strip()
        if cur:
            chunks.append(head + cur)
    return [Chunk(i, c) for i, c in enumerate(chunks)]
