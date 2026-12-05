#!/usr/bin/env python3
"""
sentinel-ssh — Detector defensivo de força bruta em logs SSH.

Uso defensivo: analise apenas logs de servidores que você administra
ou com autorização explícita. Não use contra alvos de terceiros.

Exemplo:
    python sentinel.py --log exemplo_auth.log --limite 5
    python sentinel.py --log /var/log/auth.log --limite 5 --saida relatorio.txt
"""
import argparse
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime

# Failed password for root from 203.0.113.10 port 22 ssh2
PADRAO_FALHA = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
)
PADRAO_ACEITO = re.compile(
    r"Accepted password for (\S+) from (\d+\.\d+\.\d+\.\d+)"
)


def analisar(caminho):
    tentativas = Counter()
    usuarios_por_ip = defaultdict(set)
    aceitos = []
    total_falhas = 0
    try:
        with open(caminho, encoding="utf-8", errors="ignore") as f:
            for linha in f:
                m = PADRAO_FALHA.search(linha)
                if m:
                    usuario, ip = m.groups()
                    tentativas[ip] += 1
                    usuarios_por_ip[ip].add(usuario)
                    total_falhas += 1
                    continue
                m = PADRAO_ACEITO.search(linha)
                if m:
                    aceitos.append((m.group(1), m.group(2)))
    except FileNotFoundError:
        print(f"Arquivo não encontrado: {caminho}", file=sys.stderr)
        sys.exit(2)
    return tentativas, usuarios_por_ip, aceitos, total_falhas


def relatorio(tentativas, usuarios_por_ip, aceitos, total_falhas, limite):
    linhas = []
    linhas.append("=== sentinel-ssh — Relatório defensivo ===")
    linhas.append(f"Gerado em: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    linhas.append(f"Total de tentativas falhas: {total_falhas}")
    linhas.append(f"IPs distintos com falha: {len(tentativas)}")
    linhas.append(f"Logins aceitos: {len(aceitos)}")
    linhas.append("")
    suspeitos = {ip: n for ip, n in tentativas.items() if n >= limite}
    linhas.append(f"IPs suspeitos (>= {limite} falhas): {len(suspeitos)}")
    for ip, n in sorted(suspeitos.items(), key=lambda x: -x[1]):
        usuarios = ", ".join(sorted(usuarios_por_ip[ip]))
        linhas.append(f"  - {ip}: {n} falhas | usuários tentados: {usuarios}")
    if not suspeitos:
        linhas.append("  Nenhum IP acima do limite. Bom sinal.")
    linhas.append("")
    linhas.append("Recomendações:")
    linhas.append("  1. Bloqueie os IPs suspeitos no firewall (ex.: fail2ban).")
    linhas.append("  2. Desative login por senha e use chave SSH.")
    linhas.append("  3. Troque a porta padrão do SSH, se possível.")
    linhas.append("  4. Ative autenticação em dois fatores.")
    return "\n".join(linhas)


def main():
    parser = argparse.ArgumentParser(description="Detector de força bruta em logs SSH")
    parser.add_argument("--log", required=True, help="Caminho do arquivo de log")
    parser.add_argument("--limite", type=int, default=5, help="Falhas para marcar IP como suspeito (padrão: 5)")
    parser.add_argument("--saida", help="Salvar o relatório em arquivo")
    args = parser.parse_args()

    tentativas, usuarios_por_ip, aceitos, total_falhas = analisar(args.log)
    texto = relatorio(tentativas, usuarios_por_ip, aceitos, total_falhas, args.limite)
    print(texto)
    if args.saida:
        with open(args.saida, "w", encoding="utf-8") as f:
            f.write(texto + "\n")
        print(f"\nRelatório salvo em: {args.saida}")


if __name__ == "__main__":
    main()
