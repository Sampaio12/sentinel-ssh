#!/usr/bin/env python3
"""Sentinel SSH — bounded, local parser for OpenSSH authentication logs."""
from __future__ import annotations

import argparse
import ipaddress
import os
import re
import stat
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

MAX_LOG_BYTES = 1024 * 1024 * 1024
MAX_LOG_LINES = 10_000_000
MAX_LINE_BYTES = 64 * 1024
MAX_TRACKED_IPS = 100_000
MAX_USERS_PER_IP = 100
MAX_USERNAME_CHARS = 128

FAILED_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)")
ACCEPTED_RE = re.compile(r"Accepted password for (\S+) from (\S+)")


def positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def _safe_username(value: str) -> str:
    clean = "".join(char for char in value if char.isprintable())
    return (clean[:MAX_USERNAME_CHARS] or "<invalid-user>")


def _canonical_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def analisar(caminho_log: str, limite: int = 5):
    """Parse a bounded regular log file; never follow symlinks or retain all successes."""
    if not isinstance(limite, int) or isinstance(limite, bool) or limite <= 0:
        raise ValueError("limite must be a positive integer")

    path = Path(caminho_log)
    if path.is_symlink():
        raise ValueError(f"Refusing to follow symlink log file: {path}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    tentativas: Counter[str] = Counter()
    usuarios_por_ip: dict[str, set[str]] = defaultdict(set)
    aceitos = 0
    total_falhas = 0
    total_bytes = 0
    total_lines = 0

    with os.fdopen(fd, "rb") as log:
        metadata = os.fstat(log.fileno())
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("log path must be a regular file")
        if metadata.st_size > MAX_LOG_BYTES:
            raise ValueError(f"log exceeds the {MAX_LOG_BYTES}-byte limit")

        while True:
            raw_line = log.readline(MAX_LINE_BYTES + 1)
            if not raw_line:
                break
            if len(raw_line) > MAX_LINE_BYTES:
                raise ValueError(f"log line exceeds the {MAX_LINE_BYTES}-byte limit")
            total_bytes += len(raw_line)
            total_lines += 1
            if total_bytes > MAX_LOG_BYTES:
                raise ValueError(f"log exceeds the {MAX_LOG_BYTES}-byte limit")
            if total_lines > MAX_LOG_LINES:
                raise ValueError(f"log exceeds the {MAX_LOG_LINES}-line limit")

            line = raw_line.decode("utf-8", errors="replace")
            failed = FAILED_RE.search(line)
            if failed:
                username = _safe_username(failed.group(1))
                ip = _canonical_ip(failed.group(2))
                if ip is None:
                    continue
                if ip not in tentativas and len(tentativas) >= MAX_TRACKED_IPS:
                    raise ValueError(f"log contains more than {MAX_TRACKED_IPS} distinct source IPs")
                tentativas[ip] += 1
                total_falhas += 1
                users = usuarios_por_ip[ip]
                if len(users) < MAX_USERS_PER_IP:
                    users.add(username)
                continue

            accepted = ACCEPTED_RE.search(line)
            if accepted:
                if _canonical_ip(accepted.group(2)) is not None:
                    aceitos += 1

    return tentativas, usuarios_por_ip, aceitos, total_falhas


def relatorio(tentativas, usuarios_por_ip, aceitos, total_falhas, limite: int = 5) -> str:
    if not isinstance(limite, int) or isinstance(limite, bool) or limite <= 0:
        raise ValueError("limite must be a positive integer")
    suspeitos = [(ip, count) for ip, count in tentativas.items() if count >= limite]
    suspeitos.sort(key=lambda item: (-item[1], item[0]))

    linhas = [
        "=== SENTINEL SSH - RELATORIO DE SEGURANCA ===",
        f"Data da analise: {datetime.now().isoformat(timespec='seconds')}",
        "",
        "RESUMO:",
        f"  Total de tentativas falhas: {total_falhas}",
        f"  Logins aceitos com IP valido: {aceitos}",
        f"  IPs unicos com falha: {len(tentativas)}",
        f"  IPs suspeitos (limite >= {limite}): {len(suspeitos)}",
        "",
        "IP'S SUSPEITOS:",
    ]
    if suspeitos:
        for ip, count in suspeitos:
            users = ", ".join(sorted(usuarios_por_ip[ip]))
            if len(usuarios_por_ip[ip]) >= MAX_USERS_PER_IP:
                users += ", ... (lista limitada)"
            linhas.append(f"  [ALERTA] {ip} - {count} tentativas - Usuarios: {users}")
    else:
        linhas.append("  Nenhum IP atingiu o limite de alerta.")
    linhas.extend(["", "=== FIM DO RELATORIO ===", ""])
    return "\n".join(linhas)


def _write_report(path: str, content: str) -> None:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.is_symlink():
        raise ValueError(f"Refusing to write through symlink report path: {output}")
    fd, temp_name = tempfile.mkstemp(prefix=output.name + ".", suffix=".tmp", dir=output.parent)
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as report_file:
            report_file.write(content)
            report_file.flush()
            os.fsync(report_file.fileno())
        if output.is_symlink():
            raise ValueError(f"Report path became a symlink: {output}")
        os.replace(temp_path, output)
    except BaseException:
        try:
            temp_path.unlink()
        except FileNotFoundError:
            pass
        raise


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Sentinel SSH - analisador local de logs OpenSSH")
    parser.add_argument("--log", default="exemplo_auth.log", help="Caminho do arquivo auth.log")
    parser.add_argument("--limite", type=positive_int, default=5, help="Tentativas para classificar um IP como suspeito (positivo)")
    parser.add_argument("--saida", default="relatorio.txt", help="Arquivo de saida do relatorio")
    args = parser.parse_args(argv)

    try:
        tentativas, usuarios_por_ip, aceitos, total_falhas = analisar(args.log, args.limite)
        texto = relatorio(tentativas, usuarios_por_ip, aceitos, total_falhas, args.limite)
        _write_report(args.saida, texto)
    except (OSError, ValueError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 2

    print(f"Analise concluida. Relatorio salvo em: {args.saida}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
