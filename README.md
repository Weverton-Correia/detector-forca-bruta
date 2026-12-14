# Detector de força bruta em logs de autenticação

[![CI](https://github.com/Weverton-Correia/detector-forca-bruta/actions/workflows/ci.yml/badge.svg)](https://github.com/Weverton-Correia/detector-forca-bruta/actions/workflows/ci.yml)

Script em Python que lê logs de autenticação do Linux (`/var/log/auth.log`) e do Windows (evento 4625 em XML, CSV ou Excel), encontra tentativas de login que falharam e monta um relatório de triagem: quais IPs atacaram, quantas vezes, quais usuários tentaram e em que janela de horário.

Feito para praticar análise de logs e resposta a incidentes. Usa só a biblioteca padrão do Python, exceto para ler Excel (`openpyxl`).

## O que ele faz

- **Linux:** conta as linhas `Failed password` do `sshd` por IP, incluindo as de usuário inexistente (`invalid user`).
- **Windows:** conta os eventos 4625 (falha de logon) por IP, lidos de XML, CSV ou Excel. Eventos de outro ID e logons sem IP (`-`) são ignorados.
- Lista os usuários que cada IP tentou. Muitos usuários diferentes indicam um robô testando nomes comuns; um usuário só indica um ataque direcionado (por exemplo, ao `root`).
- Mostra a primeira e a última tentativa de cada IP, mesmo que o log esteja fora de ordem.
- Lê os dois formatos de data do `auth.log`: o clássico (`Dec 14 10:22:31`) e o do Ubuntu 24.04 em diante (`2026-12-14T10:22:31.123456-03:00`).
- Aceita IPv4 e IPv6, ignora linhas em que não há um IP válido depois do `from` e não para se o arquivo tiver caracteres em outra codificação.
- Separa IPs externos (**ALERTA**) de IPs da rede interna (**VERIFICAR**), que costumam ser usuários errando a senha. As faixas internas são as da RFC 1918: `10.0.0.0/8`, `172.16.0.0/12` e `192.168.0.0/16`.
- Pergunta como ordenar o relatório: por volume de falhas (triagem) ou por horário de início (investigação).

## Como usar

Requer Python 3. Para ler Excel, instale a dependência:

```
pip install -r requirements.txt
```

O tipo de arquivo é escolhido pela extensão:

```
python detector.py auth_grande.log         # Linux (qualquer extensão que não seja as abaixo)
python detector.py exemplo_windows.xml     # Windows, XML
python detector.py exemplo_windows.csv     # Windows, CSV (separado por ; ou ,)
python detector.py exemplo_windows.xlsx    # Windows, Excel
```

### Como exportar o evento 4625 no Windows

Ler o log de Segurança exige permissão de administrador. Faça isso só em máquinas em que você tem autorização.

**XML**, pelo prompt de comando:

```
wevtutil qe Security /q:"*[System[(EventID=4625)]]" /f:xml > eventos.xml
```

Ou no Visualizador de Eventos: filtre o log de Segurança pelo ID 4625 e use **Salvar Todos os Eventos como… > XML**.

**CSV**, pelo PowerShell (o arquivo pode ser aberto e salvo como `.xlsx` no Excel):

```powershell
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4625} | ForEach-Object {
    $d = ([xml]$_.ToXml()).Event.EventData.Data
    [pscustomobject]@{
        Id             = $_.Id
        TimeCreated    = $_.TimeCreated.ToString("dd/MM/yyyy HH:mm:ss")
        TargetUserName = ($d | Where-Object Name -eq "TargetUserName").InnerText
        IpAddress      = ($d | Where-Object Name -eq "IpAddress").InnerText
    }
} | Export-Csv eventos.csv -NoTypeInformation -Encoding UTF8 -Delimiter ";"
```

Na planilha, o script procura as colunas `TimeCreated`, `TargetUserName` e `IpAddress` (aceita também `horario`, `usuario` e `ip`). Se houver uma coluna `Id`, só as linhas com 4625 são contadas.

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
| `exemplo_windows.xml` | 67 eventos do Windows no formato do `wevtutil`: ataque de senha a contas administrativas, ataque a uma conta de serviço, usuária interna errando a senha, logons sem IP e logons bem-sucedidos (4624) |
| `exemplo_windows.csv` e `.xlsx` | Os mesmos eventos em CSV (com `;`) e em Excel |
| `requirements.txt` | Dependência para ler Excel |

Os logs são fictícios. Os IPs externos usam as faixas reservadas para documentação (`203.0.113.0/24` e `198.51.100.0/24`).

## Limitações e próximos passos

- No Linux, lê só o formato `Failed password` do `sshd`. Ainda não lê `pam_unix ... authentication failure`.
- Usa `defusedxml` para ler o XML do Windows, recusando arquivos com entidades perigosas (ataques de XML como billion laughs e XXE).
- No XML do Windows, o horário vem em UTC (`SystemTime`), enquanto no CSV e no Excel exportados pelo PowerShell vem no horário local. Ao comparar fontes diferentes, é preciso converter para o mesmo fuso.
- Compara horários como texto, o que só funciona dentro do mesmo dia. Para logs de vários dias, o caminho é converter com o módulo `datetime`.
- A escolha da ordenação é feita por `input`, o que impede rodar o script agendado. Próximo passo: opção na linha de comando com `argparse`.
- Faltam testes automatizados com `pytest`.
