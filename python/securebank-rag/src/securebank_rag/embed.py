"""Embeddings: OpenAI (text-embedding-3-small) ou o modelo local do laboratório.

O modelo local (``local/hash-ngram-v1``) é um "hashing vectorizer": palavras normalizadas
(sem acento, radical de 6 letras) e pares de palavras viram posições de um vetor de 1536
dimensões, com peso sublinear e sinal por hash. Não entende sinônimos como um modelo
neural, mas é determinístico, roda sem rede e nunca manda texto para fora. Ele cobre:

* documentos ``restrito``: nunca saem para a OpenAI (o modelo interno da arquitetura);
* o laboratório sem chave da OpenAI (o default é ``auto``: OpenAI se houver chave).

Cada chunk guarda o nome do modelo; a busca vetoriza a pergunta com o mesmo modelo.
"""

from __future__ import annotations

import hashlib
import math
import re
import unicodedata
from typing import Protocol

import httpx

DIMS = 1536
LOCAL_MODEL = "local/hash-ngram-v1"
OPENAI_MODEL = "openai/text-embedding-3-small"

STOPWORDS = set(
    """a ao aos as até com como da das de do dos e é em entre era essa esse esta este eu foi há isso
    já la lhe mais mas me mesmo meu na nas nem no nos nós num numa o os ou para pela pelas pelo pelos
    por qual quando que quem se sem ser seu sua são só também te tem um uma umas uns você vocês
    the of and to in is for on with""".split()
)


class Embedder(Protocol):
    name: str

    def embed(self, texts: list[str]) -> list[list[float]]: ...


def _norm(word: str) -> str:
    word = unicodedata.normalize("NFKD", word.lower())
    return "".join(c for c in word if not unicodedata.combining(c))


def tokens(text: str) -> list[str]:
    words = re.findall(r"[0-9a-zA-ZÀ-ÿ]+", text)
    out = []
    for w in words:
        n = _norm(w)
        if len(n) < 2 or n in STOPWORDS:
            continue
        out.append(n[:6])
    return out


def _slot(feature: str) -> tuple[int, float]:
    h = hashlib.blake2b(feature.encode(), digest_size=8).digest()
    v = int.from_bytes(h, "big")
    return v % DIMS, (1.0 if (v >> 63) & 1 else -1.0)


class LocalEmbedder:
    name = LOCAL_MODEL

    def embed_one(self, text: str) -> list[float]:
        toks = tokens(text)
        counts: dict[str, float] = {}
        for t in toks:
            counts["u:" + t] = counts.get("u:" + t, 0) + 1
        for a, b in zip(toks, toks[1:], strict=False):
            k = f"b:{a}_{b}"
            counts[k] = counts.get(k, 0) + 0.5
        vec = [0.0] * DIMS
        for feat, tf in counts.items():
            i, sign = _slot(feat)
            vec[i] += sign * (1 + math.log(tf)) if tf >= 1 else sign * tf
        norm = math.sqrt(sum(x * x for x in vec)) or 1.0
        return [x / norm for x in vec]

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [self.embed_one(t) for t in texts]


class OpenAIEmbedder:
    name = OPENAI_MODEL

    def __init__(self, key_source, base_url: str = "https://api.openai.com/v1", timeout: float = 30.0):
        self.key_source = key_source  # função que devolve a chave atual (lida do Vault)
        self.client = httpx.Client(base_url=base_url, timeout=timeout)

    def available(self) -> bool:
        return bool(self.key_source())

    def embed(self, texts: list[str]) -> list[list[float]]:
        key = self.key_source()
        if not key:
            raise RuntimeError("chave da OpenAI ausente no Vault (make vault-openai)")
        resp = self.client.post(
            "/embeddings",
            headers={"Authorization": f"Bearer {key}"},
            json={"model": "text-embedding-3-small", "input": texts, "dimensions": DIMS},
        )
        if resp.status_code != 200:
            raise RuntimeError(f"OpenAI embeddings: {resp.status_code} {resp.text[:200]}")
        data = sorted(resp.json()["data"], key=lambda d: d["index"])
        return [d["embedding"] for d in data]


class Embedders:
    """Escolhe o modelo: restrito sempre local; o resto conforme EMBEDDING_PROVIDER."""

    def __init__(self, provider: str, local: LocalEmbedder, openai: OpenAIEmbedder | None):
        self.provider = provider  # auto, openai, local
        self.local = local
        self.openai = openai

    def default_for(self, classification: str) -> Embedder:
        if classification == "restrito" or self.provider == "local" or self.openai is None:
            return self.local
        if self.provider == "openai" or self.openai.available():
            return self.openai
        return self.local

    def by_name(self, name: str) -> Embedder:
        if name == LOCAL_MODEL:
            return self.local
        if name == OPENAI_MODEL and self.openai is not None:
            return self.openai
        raise KeyError(name)

    def info(self) -> dict:
        return {
            "provider": self.provider,
            "default": self.default_for("interno").name,
            "restricted": self.local.name,
            "openai_key": bool(self.openai and self.openai.available()),
            "dims": DIMS,
        }
