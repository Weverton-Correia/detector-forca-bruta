# Detector de força bruta em logs SSH

Script em Python que lê um log de autenticação do Linux (`/var/log/auth.log`), encontra tentativas de login que falharam e monta um relatório de triagem: quais IPs atacaram, quantas vezes, quais usuários tentaram e em que janela de horário.

Feito para praticar análise de logs e resposta a incidentes. Usa só a biblioteca padrão do Python.

## O que ele faz

- Conta as linhas `Failed password` por IP, incluindo as de usuário inexistente (`invalid user`).
- Lista os usuários que cada IP tentou. Muitos usuários diferentes indicam um robô testando nomes comuns; um usuário só indica um ataque direcionado (por exemplo, ao `root`).
- Mostra a primeira e a última tentativa de cada IP, mesmo que o log esteja fora de ordem.
- Lê os dois formatos de data do `auth.log`: o clássico (`Dec 14 10:22:31`) e o do Ubuntu 24.04 em diante (`2026-12-14T10:22:31.123456-03:00`).
- Aceita IPv4 e IPv6, ignora linhas em que não há um IP válido depois do `from` e não para se o arquivo tiver caracteres em outra codificação.
- Separa IPs externos (**ALERTA**) de IPs da rede interna (**VERIFICAR**), que costumam ser usuários errando a senha. As faixas internas são as da RFC 1918: `10.0.0.0/8`, `172.16.0.0/12` e `192.168.0.0/16`.
- Pergunta como ordenar o relatório: por volume de falhas (triagem) ou por horário de início (investigação).

## Como usar

Requer Python 3.

```
python detector.py auth_grande.log
```

Exemplo de saída, com a ordenação por volume (opção 1):

```
[ALERTA] IPs externos com 5 falhas ou mais:
  203.0.113.9: 178 falhas, de 08:00:12 a 09:44:20
    usuários tentados: admin, deploy, guest, oracle, pi, postgres, root, test, ubuntu, user
  198.51.100.23: 67 falhas, de 08:00:05 a 09:43:22
    usuários tentados: root

[VERIFICAR] IPs da rede interna (pode ser usuário errando a senha):
  192.168.0.52: 12 falhas, de 08:05:09 a 09:25:21
    usuários tentados: joao, maria, weverton
```

## Arquivos

| Arquivo | O que é |
|---|---|
| `detector.py` | O script |
| `exemplo_auth.log` | Log pequeno (14 linhas) para testar |
| `auth_grande.log` | Log simulado de 600 linhas, com dois ataques e tráfego normal misturados |
| `exemplo_ubuntu24.log` | Formato de data do Ubuntu 24.04, com casos difíceis: linha fora de ordem, texto que não é IP, linha cortada, IPv6 e caractere fora do UTF-8 |

Os logs são fictícios. Os IPs externos usam as faixas reservadas para documentação (`203.0.113.0/24` e `198.51.100.0/24`).

## Limitações e próximos passos

- Lê só o formato `Failed password` do `sshd`. Ainda não lê `pam_unix ... authentication failure` nem o evento 4625 do Windows.
- Compara horários como texto, o que só funciona dentro do mesmo dia. Para logs de vários dias, o caminho é converter com o módulo `datetime`.
- A escolha da ordenação é feita por `input`, o que impede rodar o script agendado. Próximo passo: opção na linha de comando com `argparse`.
- Faltam testes automatizados com `pytest`.
