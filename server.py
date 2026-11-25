import socket, threading

HOST, TCP_PORT, UDP_PORT = "127.0.0.1", 9999, 9998

def udp_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((HOST, UDP_PORT))
    while True:
        data, addr = s.recvfrom(1024)
        print("UDP got:", data)
        s.sendto(b"OK: " + data, addr)

def tcp_server():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, TCP_PORT))
    s.listen()
    print(f"Server listening TCP {TCP_PORT} / UDP {UDP_PORT}")
    while True:
        conn, addr = s.accept()
        with conn:
            data = conn.recv(1024)
            print("TCP got:", data)
            conn.sendall(b"OK: " + data)

threading.Thread(target=udp_server, daemon=True).start()
tcp_server()
