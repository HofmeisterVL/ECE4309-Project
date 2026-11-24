import socket, time
from scapy.all import IP, TCP, ICMP, Raw, send, RandShort

H, TCP_PORT, UDP_PORT = "127.0.0.1", 9999, 9998

def normal_tcp(msg=b"hello"):
    with socket.socket() as s:
        s.connect((H, TCP_PORT)); s.sendall(msg); print(s.recv(1024))

def normal_udp():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(b"hello udp", (H, UDP_PORT)); print(s.recv(1024))

def normal_icmp():
    send(IP(dst=H)/ICMP(), verbose=0)

def null_scan():  send(IP(dst=H)/TCP(dport=TCP_PORT, flags=""), verbose=0)
def xmas_scan():  send(IP(dst=H)/TCP(dport=TCP_PORT, flags="FPU"), verbose=0)
def synfin():     send(IP(dst=H)/TCP(dport=TCP_PORT, flags="SF"), verbose=0)
def big_icmp():   send(IP(dst=H)/ICMP()/Raw(b"A"*600), verbose=0)
def syn_burst():
    for _ in range(25):
        send(IP(dst=H)/TCP(sport=RandShort(), dport=TCP_PORT, flags="S"), verbose=0)
def keyword():    normal_tcp(b"username=admin&password=hunter2")

if __name__ == "__main__":
    print("--- Normal traffic ---")
    normal_tcp(); normal_udp(); normal_icmp(); time.sleep(2)
    print("--- Anomalies ---")
    for fn in (null_scan, xmas_scan, synfin, big_icmp, keyword, syn_burst):
        print("Sending", fn.__name__); fn(); time.sleep(2)
    print("Done.")
