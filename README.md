# Packet Sniffer Probe

A basic packet sniffer probe built with Python and Scapy. It captures traffic from a simple client-server application and logs an alert whenever it spots a suspicious packet pattern. Everything runs on the loopback interface (`lo`) of a single Linux machine.

**Team:** Victoria Hofmeister, Evan Tiemann, Lorenzo Buda

## Files

| File | Purpose |
|---|---|
| `sniffer.py` | The sniffer: capture, BPF filtering, pattern detection, logging |
| `server.py` | TCP (port 9999) and UDP (port 9998) echo server |
| `client.py` | Traffic generator: sends normal traffic, then anomalous packets |
| `alerts_demo_run.log` | Log from a full demo run |
| `bpf_*.log` | Logs from the BPF filter tests |

`alerts.log` is created by the sniffer each time it runs and is not tracked in git.

## Requirements

- Ubuntu (tested on 24.04) or another Linux system
- Python 3
- Scapy

```bash
sudo apt update
sudo apt install -y python3-scapy tcpdump
```

## How to run

Open three terminals in the project folder.

**Terminal 1: sniffer** (needs root for raw sockets)
```bash
sudo python3 sniffer.py
```

**Terminal 2: server**
```bash
python3 server.py
```

**Terminal 3: client** (needs root because Scapy sends raw packets)
```bash
sudo python3 client.py
```

The client sends normal TCP, UDP, and ICMP traffic, then each anomaly. Alerts appear in Terminal 1 and are saved to `alerts.log`. To list only the alerts:

```bash
grep ALERT alerts.log
```

## Sniffer options

| Option | Default | Description |
|---|---|---|
| `-i`, `--iface` | `lo` | Interface to sniff on |
| `-f`, `--filter` | `tcp port 9999 or udp port 9998 or icmp` | BPF filter |

Promiscuous mode is enabled. On the loopback interface it has no practical effect, but it matters on a real network interface.

### BPF filter examples

```bash
sudo python3 sniffer.py -f "icmp"
sudo python3 sniffer.py -f "tcp[tcpflags] == 0"
sudo python3 sniffer.py -f "udp and host 127.0.0.1"
sudo python3 sniffer.py -f "udp and host 127.0.0.1 and port 9998"
```

## Detection rules

| Alert | Detection logic |
|---|---|
| TCP NULL SCAN | TCP packet with no flags set |
| TCP XMAS SCAN | FIN, PSH, and URG flags set |
| ILLEGAL SYN+FIN | SYN and FIN flags set together |
| SYN BURST | More than 10 SYN packets from one source within 5 seconds |
| OVERSIZED ICMP | ICMP payload larger than 100 bytes |
| CLEARTEXT CREDENTIAL KEYWORD | Payload contains `password`, `passwd`, or `secret` |

Every captured packet is logged as `CAPTURED`, and each detection is logged as a `WARNING` with the `ALERT` tag.

## Limitations

- Runs only in a controlled lab environment on the loopback interface
- Uses a small set of predefined rules with simple thresholds
- Cannot inspect encrypted traffic

## Notice

The client sends scan-style packets for testing the sniffer. Only run it against your own machine or lab environment.
