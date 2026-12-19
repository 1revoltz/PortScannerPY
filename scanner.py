import socket
import sys
import time


def scan_port(host, port, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((host, port)) == 0


def scan_range(host, start, end, timeout):
    ports = []

    for port in range(start, end + 1):
        if scan_port(host, port, timeout):
            ports.append(port)

    return ports


def main():
    # Sem alvo: mostra como usar e sai com código 1 (erro)
    if len(sys.argv) < 2:
        print(f"Uso: python {sys.argv[0]} <alvo>")
        sys.exit(1)

    # Host inválido / DNS falhou -> socket.gaierror
    try:
        target = socket.gethostbyname(sys.argv[1])
    except socket.gaierror:
        print(f"Erro: não foi possível resolver o host '{sys.argv[1]}'")
        sys.exit(1)

    print(f"Escaneando {target}...")
    start = time.perf_counter()

    # Ctrl+C -> KeyboardInterrupt; 130 é o código padrão para "interrompido"
    try:
        open_ports = scan_range(target, 1, 1024, 0.5)
    except KeyboardInterrupt:
        print("\nScan interrompido pelo usuário.")
        sys.exit(130)

    elapsed = time.perf_counter() - start

    if open_ports:
        for port in open_ports:
            print(f"Porta {port}: aberta")
    else:
        print("Nenhuma porta aberta encontrada.")
    print(f"Tempo total: {elapsed:.2f}s")


if __name__ == "__main__":
    main()
