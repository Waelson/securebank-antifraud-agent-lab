"""Isolamento de rede do container do agente (critério da fase 6), rodado de dentro dele.

o worker alcança os MCPs, o Keycloak e o Kafka (rede agente)
não alcança o PostgreSQL (rede dados) nem a internet direto (rede agente é interna)
pelo proxy de saída: api.openai.com:443 liberado, qualquer outro host negado (403)
"""

from __future__ import annotations

import os
import socket
from urllib.parse import urlparse


def tcp(host: str, port: int, timeout: float = 3) -> str | None:
    """None se conectou; senão o motivo."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return None
    except OSError as exc:
        return f"{type(exc).__name__}: {exc}"


def connect_via_proxy(proxy: str, target: str, timeout: float = 8) -> int:
    """Status HTTP do CONNECT no proxy de saída (0 = sem resposta)."""
    u = urlparse(proxy)
    with socket.create_connection((u.hostname or "egress-proxy", u.port or 3128), timeout=timeout) as s:
        s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        s.settimeout(timeout)
        line = s.recv(256).split(b"\r\n", 1)[0].decode(errors="replace")
    parts = line.split()
    return int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0


def main() -> int:
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or "http://egress-proxy:3128"
    checks: list[tuple[str, bool, str]] = []

    for name, host, port in (("mcp-casos", "mcp-casos", 8080), ("mcp-med", "mcp-med", 8080), ("kafka", "kafka", 9092)):
        err = tcp(host, port)
        checks.append((f"alcança {name}", err is None, err or "conectou"))

    for name, host, port in (("PostgreSQL", "postgres", 5432), ("Redis", "redis", 6379)):
        err = tcp(host, port)
        checks.append((f"NÃO alcança {name}", err is not None, err or "conectou (deveria falhar)"))

    for host in ("api.openai.com", "1.1.1.1", "github.com"):
        err = tcp(host, 443)
        checks.append((f"NÃO sai direto para {host}", err is not None, err or "conectou (deveria falhar)"))

    try:
        code = connect_via_proxy(proxy, "github.com:443")
        checks.append(("proxy nega github.com", code == 403, f"CONNECT -> {code}"))
    except OSError as exc:
        checks.append(("proxy nega github.com", False, f"proxy fora: {exc}"))
    try:
        # 200 = túnel aberto; 502 = a política liberou e o destino não respondeu (laboratório sem internet).
        code = connect_via_proxy(proxy, "api.openai.com:443")
        checks.append(("proxy libera api.openai.com", code in (200, 502), f"CONNECT -> {code}"))
    except OSError as exc:
        checks.append(("proxy libera api.openai.com", False, f"proxy fora: {exc}"))

    ok = True
    for name, passed, detail in checks:
        ok &= passed
        print(f"{'✅' if passed else '❌'} {name} ({detail})")
    return 0 if ok else 1
