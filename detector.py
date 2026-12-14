import csv
import datetime
import ipaddress
import sys

# defusedxml em vez de xml.etree: o XML vem de um log que pode ter sido
# adulterado, e a biblioteca padrão é vulnerável a ataques de XML
# (billion laughs, XXE). O defusedxml recusa esses casos.
from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import ParseError
from defusedxml.ElementTree import fromstring as xml_fromstring

LIMITE = 5  # a partir de quantas falhas o IP é considerado suspeito


def extrair_horario(lista):
    """Devolve o horário (HH:MM:SS) da linha, nos dois formatos de data.

    Formato antigo: Dec 14 10:22:31 servidor sshd[...]
                    o horário é a 3ª palavra.
    Formato novo (Ubuntu 24.04+): 2026-12-14T10:22:31.123456-03:00 servidor ...
                    o horário vem na 1ª palavra, depois do "T".
    """
    primeira = lista[0]
    if "T" in primeira and primeira[0].isdigit():
        _data, resto = primeira.split("T", 1)
        return resto[:8]
    return lista[2]


def ip_valido(texto):
    """True se o texto for um endereço IP (v4 ou v6)."""
    try:
        ipaddress.ip_address(texto)
        return True
    except ValueError:
        return False


def ler_falha(linha):
    """Lê uma linha de falha de login e devolve (horario, usuario, ip).

    Devolve None se a linha não tiver o formato esperado.
    """
    lista = linha.split()
    if "from" not in lista:
        return None
    posicao = lista.index("from")
    if posicao + 1 >= len(lista):
        return None
    ip = lista[posicao + 1]
    if not ip_valido(ip):
        return None
    horario = extrair_horario(lista)
    usuario = lista[posicao - 1]
    return horario, usuario, ip


def atualizar_horarios(info, horario):
    """Guarda o horário mais cedo em "primeira" e o mais tarde em "ultima".

    Compara os horários em vez de confiar na ordem das linhas, porque
    o log pode vir fora de ordem. Os horários no formato "08:05:09"
    (sempre com 2 dígitos) podem ser comparados como texto.
    """
    info["primeira"] = min(info["primeira"], horario)
    info["ultima"] = max(info["ultima"], horario)


# ---------------------------------------------------------------------------
# Leitores: cada um lê um tipo de arquivo e devolve uma lista de falhas,
# sempre no mesmo formato: (horario, usuario, ip).
# ---------------------------------------------------------------------------

def ler_log_linux(caminho):
    """Lê um auth.log do Linux e devolve as falhas de login do SSH."""
    falhas = []
    # errors="replace": se aparecer um caractere em outra codificação,
    # ele vira "�" em vez de parar o script
    with open(caminho, encoding="utf-8", errors="replace") as arquivo:
        for linha in arquivo:
            if "Failed password" not in linha:
                continue
            falha = ler_falha(linha)
            if falha is not None:
                falhas.append(falha)
    return falhas


def horario_de(valor):
    """Converte o horário de um evento do Windows para "HH:MM:SS".

    Aceita os jeitos mais comuns em que ele aparece:
    - "2026-12-14T13:22:31.1234567Z"  (XML do Windows)
    - "14/12/2026 10:22:31"           (CSV ou Excel exportado)
    - um valor de data e hora do Excel (datetime)
    """
    if isinstance(valor, datetime.datetime):
        return valor.strftime("%H:%M:%S")
    texto = str(valor).strip()
    if "T" in texto:
        return texto.split("T", 1)[1][:8]
    return texto.split()[-1][:8]


def ler_xml_windows(caminho):
    """Lê eventos do Windows exportados em XML e devolve as falhas (ID 4625).

    Funciona com o XML do Visualizador de Eventos ("Salvar como XML") e com
    a saída do comando:
        wevtutil qe Security /q:"*[System[(EventID=4625)]]" /f:xml
    """
    with open(caminho, encoding="utf-8-sig", errors="replace") as arquivo:
        texto = arquivo.read()

    # O wevtutil gera vários <Event> soltos, sem uma tag em volta de todos.
    # O XML exige uma tag "raiz", então colocamos uma se precisar.
    try:
        try:
            raiz = xml_fromstring(texto)
        except ParseError:
            raiz = xml_fromstring("<Eventos>" + texto + "</Eventos>")
    except DefusedXmlException:
        # O arquivo tem entidades ou referências externas perigosas: isso
        # já é um sinal de adulteração. Recusamos em vez de processar.
        print(f"XML recusado: {caminho} contém entidades perigosas (possível ataque de XML).")
        sys.exit(1)

    falhas = []
    # "{*}" ignora o namespace que o Windows coloca em todas as tags
    for evento in raiz.iterfind(".//{*}Event"):
        if evento.findtext("{*}System/{*}EventID") != "4625":
            continue
        quando = evento.find("{*}System/{*}TimeCreated").get("SystemTime")

        campos = {}
        for dado in evento.findall("{*}EventData/{*}Data"):
            campos[dado.get("Name")] = dado.text

        ip = campos.get("IpAddress")
        if not ip or not ip_valido(ip):
            continue
        usuario = campos.get("TargetUserName") or "?"
        falhas.append((horario_de(quando), usuario, ip))
    return falhas


# Nomes de coluna aceitos nas planilhas (em minúsculas)
COLUNAS = {
    "horario": ["timecreated", "horario", "horário", "data", "date"],
    "usuario": ["targetusername", "usuario", "usuário", "user"],
    "ip": ["ipaddress", "ip"],
    "id": ["id", "eventid"],
}


def achar_coluna(cabecalho, campo):
    """Devolve a posição da coluna do campo no cabeçalho, ou None."""
    nomes = [str(nome).strip().lower() for nome in cabecalho]
    for aceito in COLUNAS[campo]:
        if aceito in nomes:
            return nomes.index(aceito)
    return None


def falhas_da_tabela(linhas):
    """Recebe as linhas de uma planilha (a 1ª é o cabeçalho) e devolve as falhas."""
    cabecalho = linhas[0]
    col_horario = achar_coluna(cabecalho, "horario")
    col_usuario = achar_coluna(cabecalho, "usuario")
    col_ip = achar_coluna(cabecalho, "ip")
    col_id = achar_coluna(cabecalho, "id")
    if col_horario is None or col_usuario is None or col_ip is None:
        print("A planilha precisa das colunas TimeCreated, TargetUserName e IpAddress.")
        sys.exit(1)

    falhas = []
    for linha in linhas[1:]:
        if col_id is not None and str(linha[col_id]).strip() != "4625":
            continue
        ip = str(linha[col_ip]).strip()
        if not ip_valido(ip):
            continue
        falhas.append((horario_de(linha[col_horario]), str(linha[col_usuario]), ip))
    return falhas


def ler_csv(caminho):
    """Lê eventos do Windows de um CSV (separado por vírgula ou ponto e vírgula)."""
    with open(caminho, encoding="utf-8-sig", errors="replace", newline="") as arquivo:
        primeira_linha = arquivo.readline()
        arquivo.seek(0)
        # O Excel em português usa ";" como separador
        separador = ";" if ";" in primeira_linha else ","
        linhas = list(csv.reader(arquivo, delimiter=separador))
    return falhas_da_tabela(linhas)


def ler_excel(caminho):
    """Lê eventos do Windows da primeira aba de uma planilha .xlsx."""
    try:
        import openpyxl
    except ImportError:
        print("Para ler Excel, instale a biblioteca: pip install openpyxl")
        sys.exit(1)
    planilha = openpyxl.load_workbook(caminho, read_only=True, data_only=True)
    linhas = list(planilha.active.iter_rows(values_only=True))
    planilha.close()
    return falhas_da_tabela(linhas)


def ler_falhas(caminho):
    """Escolhe o leitor certo pela extensão do arquivo."""
    extensao = caminho.lower().rsplit(".", 1)[-1]
    if extensao == "xml":
        return ler_xml_windows(caminho)
    if extensao == "xlsx":
        return ler_excel(caminho)
    if extensao == "csv":
        return ler_csv(caminho)
    return ler_log_linux(caminho)


def analisar(caminho):
    """Lê o arquivo e devolve um dicionário com os dados de cada IP.

    Exemplo de um item:
    "203.0.113.9": {"falhas": 178, "usuarios": ["pi", "admin"],
                    "primeira": "08:00:12", "ultima": "11:40:03"}
    """
    dados = {}
    for horario, usuario, ip in ler_falhas(caminho):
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


# As 3 faixas de rede interna (RFC 1918) e o loopback (a própria máquina)
REDES_INTERNAS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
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
    _ip, info = item
    return info["falhas"]


def horario_da_primeira(item):
    """Usado pelo sorted: diz que a ordem é pelo horário da primeira falha."""
    _ip, info = item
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
