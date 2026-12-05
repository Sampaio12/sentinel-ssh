# sentinel-ssh 🛡️

Detector defensivo de tentativas de força bruta em logs SSH.

Ele lê um arquivo de log (ex.: `/var/log/auth.log`), conta as tentativas de login com falha por IP e gera um relatório com os IPs suspeitos e recomendações de proteção.

## O que ele faz

- Conta falhas de login por IP e por usuário tentado
- Marca como suspeito todo IP com 5 ou mais falhas (limite ajustável)
- Conta logins aceitos, para você conferir se houve acesso estranho
- Gera relatório em texto, pronto para anexar a um chamado ou auditoria

## Como usar

```bash
python sentinel.py --log exemplo_auth.log --limite 5
python sentinel.py --log /var/log/auth.log --limite 5 --saida relatorio.txt
```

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

## Tecnologias

Python 3 (só biblioteca padrão, sem dependências) • Regex • CLI com `argparse`
