# sentinel-ssh 🛡️

Detector defensivo de tentativas de força bruta em logs SSH.

Ele lê um arquivo regular de log (ex.: `/var/log/auth.log`), valida endereços IPv4/IPv6, conta tentativas de login com falha por IP e gera um relatório local com os IPs suspeitos. Não bloqueia IPs nem altera o firewall.

## O que ele faz

- Conta falhas por IP e registra até 100 nomes de usuários tentados por IP
- Marca como suspeito todo IP com 5 ou mais falhas (limite ajustável)
- Conta logins aceitos apenas quando o IP de origem é válido
- Gera relatório em texto com nomes de usuário sanitizados e gravação atômica

## Como usar

```bash
python sentinel.py --log exemplo_auth.log --limite 5
python sentinel.py --log /var/log/auth.log --limite 5 --saida relatorio.txt
```

O limite precisa ser um inteiro positivo. O analisador rejeita links simbólicos e arquivos que não sejam regulares; impõe limites de 1 GiB por log, 10 milhões de linhas, 64 KiB por linha e 100.000 IPs distintos. O relatório também recusa um destino que seja link simbólico.

Exemplo de saída:

```
Total de tentativas falhas: 12
IPs distintos com falha: 2
IPs suspeitos (>= 5 falhas): 1
  - 203.0.113.10: 9 falhas | usuários tentados: root, admin
```

## Por que é útil para uma empresa

Mostra que você sabe ler logs, detectar um ataque em andamento e transformar isso em ação: bloquear IP, usar chave SSH e ativar 2FA. É o tipo de ferramenta que um analista júnior de SOC usa no dia a dia.

## Uso ético

Analise apenas logs de servidores que você administra ou com autorização explícita. Nunca use contra alvos de terceiros.

## Segurança e limites

- Processamento em streaming, sem armazenar todas as tentativas aceitas em memória
- IPv4 e IPv6 são normalizados por `ipaddress`; endereços inválidos são ignorados
- Nomes de usuário com caracteres de controle são sanitizados antes de aparecer no relatório
- Arquivos e linhas têm limites explícitos; arquivos especiais e links simbólicos são recusados
- Relatórios são gravados atomicamente e destinos simbólicos são recusados
- O resultado é um indicador para investigação humana, não uma prova de comprometimento nem uma lista automática de bloqueio

## Tecnologias

Python 3 (só biblioteca padrão, sem dependências) • `ipaddress` • Regex • CLI com `argparse` • `unittest`
