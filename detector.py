import ipaddress
import sys

LIMITE = 5  # a partir de quantas falhas o IP é considerado suspeito


def ler_falha(linha):
    """Lê uma linha de falha de login e devolve (horario, usuario, ip).

    Devolve None se a linha não tiver o formato esperado.
    """
    lista = linha.split()
    if "from" not in lista:
        return None
    posicao = lista.index("from")
    horario = lista[2]
    usuario = lista[posicao - 1]
    ip = lista[posicao + 1]
    return horario, usuario, ip


def atualizar_horarios(info, horario):
    """Guarda o horário mais cedo em "primeira" e o mais tarde em "ultima".

    Compara os horários em vez de confiar na ordem das linhas, porque
    o log pode vir fora de ordem. Os horários no formato "08:05:09"
    (sempre com 2 dígitos) podem ser comparados como texto.
    """
    if horario < info["primeira"]:
        info["primeira"] = horario
    if horario > info["ultima"]:
        info["ultima"] = horario


def analisar(caminho):
    """Lê o log e devolve um dicionário com os dados de cada IP.

    Exemplo de um item:
    "203.0.113.9": {"falhas": 178, "usuarios": ["pi", "admin"],
                    "primeira": "08:00:12", "ultima": "11:40:03"}
    """
    dados = {}
    with open(caminho, encoding="utf-8") as arquivo:
        for linha in arquivo:
            if "Failed password" not in linha:
                continue
            falha = ler_falha(linha)
            if falha is None:
                continue
            horario, usuario, ip = falha

            if ip not in dados:
                dados[ip] = {
                    "falhas": 0,
                    "usuarios": [],
                    "primeira": horario,
                    "ultima": horario,
                }

            dados[ip]["falhas"] = dados[ip]["falhas"] + 1
            atualizar_horarios(dados[ip], horario)
            if usuario not in dados[ip]["usuarios"]:
                dados[ip]["usuarios"].append(usuario)
    return dados


# As 3 faixas de rede interna (RFC 1918)
REDES_INTERNAS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]


def eh_interno(ip):
    """True se o IP estiver em uma das faixas de rede interna."""
    endereco = ipaddress.ip_address(ip)
    for rede in REDES_INTERNAS:
        if endereco in rede:
            return True
    return False


def quantidade_de_falhas(item):
    """Usado pelo sorted: diz que a ordem é pela quantidade de falhas."""
    ip, info = item
    return info["falhas"]


def horario_da_primeira(item):
    """Usado pelo sorted: diz que a ordem é pelo horário da primeira falha."""
    ip, info = item
    return info["primeira"]


def escolher_ordem():
    """Pergunta ao usuário como ordenar o relatório e devolve "1" ou "2"."""
    print("Como ordenar o relatório?")
    print("  1 - Triagem: mais falhas primeiro")
    print("  2 - Investigação: quem começou primeiro")
    while True:
        opcao = input("Escolha 1 ou 2: ").strip()
        if opcao in ("1", "2"):
            print()
            return opcao
        print("Opção inválida.")


def mostrar(titulo, suspeitos):
    """Imprime uma seção do relatório."""
    print(titulo)
    if not suspeitos:
        print("  nenhum")
    for ip, info in suspeitos:
        print(f"  {ip}: {info['falhas']} falhas, "
              f"de {info['primeira']} a {info['ultima']}")
        print(f"    usuários tentados: {', '.join(sorted(info['usuarios']))}")
    print()


def main():
    if len(sys.argv) != 2:
        print("Uso: python detector.py <arquivo de log>")
        sys.exit(1)

    dados = analisar(sys.argv[1])

    opcao = escolher_ordem()
    if opcao == "1":
        ordenados = sorted(dados.items(), key=quantidade_de_falhas, reverse=True)
    else:
        ordenados = sorted(dados.items(), key=horario_da_primeira)

    externos = []
    internos = []
    for ip, info in ordenados:
        if info["falhas"] < LIMITE:
            continue
        if eh_interno(ip):
            internos.append((ip, info))
        else:
            externos.append((ip, info))

    mostrar(f"[ALERTA] IPs externos com {LIMITE} falhas ou mais:", externos)
    mostrar("[VERIFICAR] IPs da rede interna (pode ser usuário errando a senha):",
            internos)


if __name__ == "__main__":
    main()
