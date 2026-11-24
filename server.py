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


Step 4: Write the sniffer (sniffer.py)
This covers the promiscuous mode, BPF filter, pattern detection, and logging deliverables in one file.
#!/usr/bin/env python3
import logging, time, argparse
from collections import defaultdict, deque
from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

parser = argparse.ArgumentParser()
parser.add_argument("-i", "--iface", default="lo")
parser.add_argument("-f", "--filter",
                    default="tcp port 9999 or udp port 9998 or icmp")
args = parser.parse_args()

# ---- Logging: file + console ----
logging.basicConfig(
    filename="alerts.log", level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s")
console = logging.StreamHandler()
console.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
logging.getLogger().addHandler(console)

SYN_WINDOW, SYN_THRESHOLD = 5, 10
syn_times = defaultdict(deque)
KEYWORDS = [b"password", b"passwd", b"secret"]

def summary(pkt):
    ip = pkt[IP]
    proto = "TCP" if TCP in pkt else "UDP" if UDP in pkt else "ICMP" if ICMP in pkt else str(ip.proto)
    sport = pkt.sport if (TCP in pkt or UDP in pkt) else "-"
    dport = pkt.dport if (TCP in pkt or UDP in pkt) else "-"
    return f"{proto} {ip.src}:{sport} -> {ip.dst}:{dport} len={len(pkt)}"

def alert(name, pkt, extra=""):
    logging.warning(f"ALERT [{name}] {summary(pkt)} {extra}")

def analyze(pkt):
    if IP not in pkt:
        return
    logging.info(f"CAPTURED {summary(pkt)}")      # log every packet

    if TCP in pkt:
        flags = int(pkt[TCP].flags)
        if flags == 0:
            alert("TCP NULL SCAN", pkt)
        elif flags & 0x29 == 0x29:                 # FIN+PSH+URG
            alert("TCP XMAS SCAN", pkt)
        elif flags & 0x03 == 0x03:                 # SYN+FIN
            alert("ILLEGAL SYN+FIN", pkt)
        elif flags == 0x02:                        # pure SYN
            src, now = pkt[IP].src, time.time()
            q = syn_times[src]
            q.append(now)
            while q and now - q[0] > SYN_WINDOW:
                q.popleft()
            if len(q) > SYN_THRESHOLD:
                alert("SYN BURST", pkt, f"({len(q)} SYNs in {SYN_WINDOW}s)")
                q.clear()

    if ICMP in pkt and Raw in pkt and len(pkt[Raw].load) > 100:
        alert("OVERSIZED ICMP", pkt, f"payload={len(pkt[Raw].load)} bytes")

    if Raw in pkt:
        payload = bytes(pkt[Raw].load).lower()
        if any(k in payload for k in KEYWORDS):
            alert("CLEARTEXT CREDENTIAL KEYWORD", pkt)

logging.info(f"Sniffer started on {args.iface} | BPF: {args.filter}")
sniff(iface=args.iface, filter=args.filter, prn=analyze,
      promisc=True, store=False)
