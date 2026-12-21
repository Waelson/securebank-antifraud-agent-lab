"""Features do modelo antifraude: o MESMO código no treino (offline) e na inferência (online).

O estado de cada entidade (cliente e recebedor) é uma lista de eventos com o horário da
transação (``requested_at``, que no simulador é o relógio simulado). Duas funções puras
fazem todo o trabalho:

- ``compute(req, customer, payee)`` calcula as features de uma transação olhando só o que
  aconteceu ANTES dela (eventos com horário < requested_at). É o "point-in-time": mesmo que
  a feature store online já tenha aplicado a própria transação (o evento chega pelo Kafka
  em paralelo à avaliação), ou eventos fora de ordem, o resultado não muda.
- ``apply(req, customer, payee)`` devolve o estado novo depois da transação.

Offline, o treino percorre o dataset em ordem de horário guardando o estado em memória
(``store.MemoryStore``); online, o consumidor da feature store aplica os eventos do Kafka no
Redis (``store.RedisStore``) e o gateway Go entrega o estado lido do Redis à inferência.
Os dois caminhos chamam estas funções, e ``tests/test_paridade.py`` confere que as features
online e offline da mesma transação são iguais.

LGPD: a chave PIX nunca é guardada em claro; o estado usa o hash (``key_hash``).
"""

from __future__ import annotations

import bisect
import hashlib
import math
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

FEATURE_STATE_VERSION = 1
SP = ZoneInfo("America/Sao_Paulo")

# Janela e tamanho máximos do estado (memória do Redis limitada).
STATE_WINDOW_S = 8 * 86400
MAX_CUSTOMER_TX = 60
MAX_CUSTOMER_PAYEES = 120
MAX_CUSTOMER_DEVICES = 12
MAX_PAYEE_TX = 300

SEGMENTS = {"varejo": 0, "alta_renda": 1, "pj": 2}
# Valor típico por segmento (centavos) enquanto o cliente não tem histórico.
SEGMENT_TYPICAL = {"varejo": 15_000.0, "alta_renda": 150_000.0, "pj": 400_000.0}

# Ordem fixa: é a ordem das colunas do modelo (gravada no meta.json do bundle).
FEATURES: list[str] = [
    "amount_log10",
    "amount_vs_customer_avg",
    "amount_vs_segment_typical",
    "customer_tx_count_1h",
    "customer_tx_count_24h",
    "customer_seconds_since_last",
    "customer_history_n",
    "customer_new_payees_24h",
    "payee_new_for_customer",
    "device_new",
    "device_missing",
    "customer_devices_known",
    "geo_distance_km",
    "hour_of_day",
    "is_night",
    "payee_key_age_days",
    "payee_distinct_payers_24h",
    "payee_tx_count_24h",
    "payee_amount_24h_log10",
    "payee_first_seen_hours",
    "account_age_days",
    "segment_code",
    "payee_holder_pj",
]

MISSING = -1.0


def key_hash(pix_key: str) -> str:
    return hashlib.sha256(pix_key.encode()).hexdigest()[:32]


def ts(value: str | datetime | None) -> float | None:
    """ISO 8601 (com Z e até nanossegundos, como o Go serializa) -> epoch em segundos."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.timestamp()
    s = value.replace("Z", "+00:00")
    # fromisoformat aceita só até microssegundos: corta os nanossegundos do Go.
    if "." in s:
        head, rest = s.split(".", 1)
        frac = rest
        tz = ""
        for sep in ("+", "-"):
            if sep in rest:
                frac, tz = rest.split(sep, 1)
                tz = sep + tz
                break
        s = f"{head}.{frac[:6]}{tz}"
    return datetime.fromisoformat(s).timestamp()


def _haversine_km(a: tuple[float, float], b: tuple[float, float]) -> float:
    la1, la2 = math.radians(a[0]), math.radians(b[0])
    dla, dlo = la2 - la1, math.radians(b[1] - a[1])
    h = math.sin(dla / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin(dlo / 2) ** 2
    return 2 * 6371.0 * math.asin(math.sqrt(min(1.0, h)))


def empty_customer() -> dict[str, Any]:
    # tx: [ts, amount_cents, payee_hash]; payees/devices: {id: [primeiro, último]}; home: [lat, lon, ts]
    return {"v": FEATURE_STATE_VERSION, "n": 0, "tx": [], "payees": {}, "devices": {}, "home": None}


def empty_payee() -> dict[str, Any]:
    # tx: [ts, customer_id, amount_cents]
    return {"v": FEATURE_STATE_VERSION, "n": 0, "first": None, "tx": []}


def _device_id(req: dict[str, Any]) -> str | None:
    dev = req.get("device") or {}
    d = dev.get("id")
    return d or None


def _geo(req: dict[str, Any]) -> tuple[float, float] | None:
    g = req.get("geo")
    if not g or g.get("lat") is None or g.get("lon") is None:
        return None
    return float(g["lat"]), float(g["lon"])


def compute(req: dict[str, Any], customer: dict[str, Any] | None, payee: dict[str, Any] | None) -> dict[str, float]:
    """Features da transação ``req`` (corpo do POST /fraud/evaluate) a partir do estado."""
    c = customer or empty_customer()
    p = payee or empty_payee()
    now = ts(req["requested_at"])
    assert now is not None
    amount = float(req["amount_cents"])
    segment = req.get("segment") or "varejo"
    dest = req.get("destination") or {}
    ph = key_hash(dest["pix_key"])

    past = [t for t in c["tx"] if t[0] < now]
    later = len(c["tx"]) - len(past)
    amounts = [t[1] for t in past[-20:]]
    typical = sum(amounts) / len(amounts) if len(amounts) >= 3 else SEGMENT_TYPICAL.get(segment, 15_000.0)

    payee_entry = c["payees"].get(ph)
    known_payee = payee_entry is not None and payee_entry[0] < now
    known_devices = {d for d, (first, _last) in c["devices"].items() if first < now}
    dev = _device_id(req)

    geo = _geo(req)
    home = c.get("home")
    dist = MISSING
    if geo is not None and home is not None and home[2] < now:
        dist = _haversine_km((home[0], home[1]), geo)

    hour = datetime.fromtimestamp(now, SP).hour
    key_created = ts(dest.get("key_created_at"))
    acc_created = ts(req.get("account_created_at"))

    ptx = [t for t in p["tx"] if t[0] < now]
    p24 = [t for t in ptx if t[0] >= now - 86400]
    customer_id = req["customer_id"]
    payers24 = {t[1] for t in p24 if t[1] != customer_id}
    first_seen = p.get("first")

    return {
        "amount_log10": math.log10(amount / 100 + 1),
        "amount_vs_customer_avg": amount / max(typical, 1.0),
        "amount_vs_segment_typical": amount / SEGMENT_TYPICAL.get(segment, 15_000.0),
        "customer_tx_count_1h": float(sum(1 for t in past if t[0] >= now - 3600)),
        "customer_tx_count_24h": float(sum(1 for t in past if t[0] >= now - 86400)),
        "customer_seconds_since_last": (now - past[-1][0]) if past else MISSING,
        "customer_history_n": float(max(c["n"] - later, 0)),
        "customer_new_payees_24h": float(sum(1 for first, _ in c["payees"].values() if now - 86400 <= first < now)),
        "payee_new_for_customer": 0.0 if known_payee else 1.0,
        "device_new": 1.0 if (dev is not None and known_devices and dev not in known_devices) else 0.0,
        "device_missing": 1.0 if dev is None else 0.0,
        "customer_devices_known": float(len(known_devices)),
        "geo_distance_km": dist,
        "hour_of_day": float(hour),
        "is_night": 1.0 if hour < 6 else 0.0,
        "payee_key_age_days": (now - key_created) / 86400 if key_created is not None else MISSING,
        "payee_distinct_payers_24h": float(len(payers24)),
        "payee_tx_count_24h": float(len(p24)),
        "payee_amount_24h_log10": math.log10(sum(t[2] for t in p24) / 100 + 1),
        "payee_first_seen_hours": (now - first_seen) / 3600 if first_seen is not None and first_seen < now else MISSING,
        "account_age_days": (now - acc_created) / 86400 if acc_created is not None else MISSING,
        "segment_code": float(SEGMENTS.get(segment, 0)),
        "payee_holder_pj": 1.0 if dest.get("holder_type") == "pj" else 0.0,
    }


def vector(feats: dict[str, float]) -> list[float]:
    return [feats[name] for name in FEATURES]


def _insort(lst: list[list[Any]], item: list[Any]) -> None:
    bisect.insort(lst, item, key=lambda x: x[0])


def apply(
    req: dict[str, Any], customer: dict[str, Any] | None, payee: dict[str, Any] | None
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Estado do cliente e do recebedor depois da transação.

    Altera e devolve os dicionários recebidos (ou novos, se vierem ``None``): quem chama é
    dono do estado (o replay offline em memória, ou o consumidor que acabou de ler do Redis).
    """
    c = customer if customer else empty_customer()
    p = payee if payee else empty_payee()
    now = ts(req["requested_at"])
    assert now is not None
    amount = int(req["amount_cents"])
    ph = key_hash(req["destination"]["pix_key"])

    c["n"] += 1
    _insort(c["tx"], [now, amount, ph])
    newest = c["tx"][-1][0]
    c["tx"] = [t for t in c["tx"] if t[0] >= newest - STATE_WINDOW_S][-MAX_CUSTOMER_TX:]
    first, last = c["payees"].get(ph, [now, now])
    c["payees"][ph] = [min(first, now), max(last, now)]
    if len(c["payees"]) > MAX_CUSTOMER_PAYEES:  # sai o recebedor usado há mais tempo
        oldest = min(c["payees"], key=lambda k: c["payees"][k][1])
        del c["payees"][oldest]
    dev = _device_id(req)
    if dev is not None:
        first, last = c["devices"].get(dev, [now, now])
        c["devices"][dev] = [min(first, now), max(last, now)]
        if len(c["devices"]) > MAX_CUSTOMER_DEVICES:
            oldest = min(c["devices"], key=lambda k: c["devices"][k][1])
            del c["devices"][oldest]
    geo = _geo(req)
    # A referência de localização é a da primeira transação conhecida (a casa do cliente).
    if geo is not None and (c["home"] is None or now < c["home"][2]):
        c["home"] = [geo[0], geo[1], now]

    p["n"] += 1
    p["first"] = now if p["first"] is None else min(p["first"], now)
    _insort(p["tx"], [now, req["customer_id"], amount])
    newest = p["tx"][-1][0]
    p["tx"] = [t for t in p["tx"] if t[0] >= newest - STATE_WINDOW_S][-MAX_PAYEE_TX:]
    return c, p


def display_value(name: str, value: float) -> float | bool | None:
    """Valor da feature para o motivo (reasons): legível e sem ruído de ponto flutuante."""
    if value == MISSING and name in {
        "geo_distance_km",
        "payee_key_age_days",
        "payee_first_seen_hours",
        "customer_seconds_since_last",
        "account_age_days",
    }:
        return None
    if name in {"payee_new_for_customer", "device_new", "device_missing", "is_night", "payee_holder_pj"}:
        return bool(value)
    return round(value, 2)
