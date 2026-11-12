"""Generate a SMALL, SYNTHETIC lab corpus for exercising the signature-validation pipeline.

    pip install scapy            # dev-only dependency, not needed at runtime
    python tools/make_lab_corpus.py [out_dir]

These traces prove the validation machinery works end to end. They are NOT a substitute for real
captured attack/benign traffic: replace/extend app/corpus/{benign,positive/<attack_type>}/ with
your own PCAPs (and keep their SHA-256s - the validation report records them).
"""
import random
import sys
from pathlib import Path

from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, Raw, wrpcap

SERVER = "10.0.0.5"
rnd = random.Random(1337)


def _t(pkts, start=1_700_000_000.0, step=0.05):
    for i, p in enumerate(pkts):
        p.time = start + i * step
    return pkts


def syn_burst(src, port, n=40, step=0.2):
    return _t([Ether() / IP(src=src, dst=SERVER) / TCP(sport=40000 + i, dport=port, flags="S", seq=i) for i in range(n)], step=step)


def port_scan(src, n=60, step=0.05):
    ports = rnd.sample(range(1, 10000), n)
    return _t([Ether() / IP(src=src, dst=SERVER) / TCP(sport=51000, dport=p, flags="S") for p in ports], step=step)


def syn_flood(src, port=80, n=300, step=0.01):
    return _t([Ether() / IP(src=src, dst=SERVER) / TCP(sport=1024 + i, dport=port, flags="S") for i in range(n)], step=step)


def http_exploit(src, marker=b"X-Aegis-Exploit: shellcode-v7-beacon", n=6, port=8080):
    pk = []
    for i in range(n):
        body = b"GET /cgi-bin/run?id=%d HTTP/1.1\r\nHost: t\r\n" % rnd.randint(0, 99999) + marker + b"\r\n\r\n"
        pk.append(Ether() / IP(src=src, dst=SERVER) / TCP(sport=45000 + i, dport=port, flags="PA") / Raw(body))
    return _t(pk, step=0.3)


def benign_web(src, n=8):
    pk = []
    for i in range(n):
        host = rnd.choice(["example.org", "intranet.local", "files.corp"])
        pk.append(Ether() / IP(src=src, dst=SERVER) / TCP(sport=52000 + i, dport=80, flags="PA") /
                  Raw(f"GET /page{i} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\n\r\n".encode()))
    return _t(pk, step=2.0)


def benign_dns(src, n=10):
    return _t([Ether() / IP(src=src, dst=SERVER) / UDP(sport=53000 + i, dport=53) / DNS(rd=1, qd=DNSQR(qname=f"host{i}.corp.local"))
               for i in range(n)], step=1.0)


def benign_ssh_session(src):
    return _t([Ether() / IP(src=src, dst=SERVER) / TCP(sport=50222, dport=22, flags="S"),
               Ether() / IP(src=src, dst=SERVER) / TCP(sport=50222, dport=22, flags="PA") / Raw(b"SSH-2.0-OpenSSH_9.6\r\n")], step=0.3)


def benign_parallel_https(src, n=4):
    return _t([Ether() / IP(src=src, dst=SERVER) / TCP(sport=53000 + i, dport=443, flags="S") for i in range(n)], step=3.0)


def build(out: Path):
    b, p = out / "benign", out / "positive"
    for d in (b, p / "brute_force", p / "port_scan", p / "dos", p / "c2"):
        d.mkdir(parents=True, exist_ok=True)
    wrpcap(str(b / "web_browsing.pcap"), benign_web("198.51.100.20"))
    wrpcap(str(b / "dns_lookups.pcap"), benign_dns("198.51.100.21"))
    wrpcap(str(b / "ssh_admin_session.pcap"), benign_ssh_session("198.51.100.22"))
    wrpcap(str(b / "parallel_https.pcap"), benign_parallel_https("198.51.100.23"))
    for i, src in enumerate(["203.0.113.50", "203.0.113.51", "203.0.113.52"]):
        wrpcap(str(p / "brute_force" / f"ssh_bruteforce_{i}.pcap"), syn_burst(src, 22, n=30 + 10 * i))
        wrpcap(str(p / "port_scan" / f"syn_scan_{i}.pcap"), port_scan(src, n=50 + 10 * i))
        wrpcap(str(p / "dos" / f"syn_flood_{i}.pcap"), syn_flood(src, 80, n=250 + 50 * i))
    wrpcap(str(p / "c2" / "http_beacon_0.pcap"), http_exploit("203.0.113.60", marker=b"X-Aegis-Exploit: shellcode-v7-beacon", n=6, port=8080))
    wrpcap(str(p / "c2" / "http_beacon_1.pcap"), http_exploit("203.0.113.61", marker=b"X-Aegis-Exploit: shellcode-v7-beacon", n=5, port=8080))


if __name__ == "__main__":
    build(Path(sys.argv[1] if len(sys.argv) > 1 else "app/corpus"))
    print("corpus written")
