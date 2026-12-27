import csv
import importlib.util
import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from network_analyzer import DEFAULT_THRESHOLDS, analyze, export_report, make_alerts

CLIENT = "192.0.2.10"
SERVER = "192.0.2.20"
PAIR = (CLIENT, SERVER)


class DetectionTests(unittest.TestCase):
    def test_unique_port_threshold(self):
        self.assertEqual(make_alerts({PAIR: set(range(19))}, {}, DEFAULT_THRESHOLDS), [])
        alerts = make_alerts({PAIR: set(range(20))}, {}, DEFAULT_THRESHOLDS)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "Potential TCP Port Scan")
        self.assertEqual(alerts[0]["source"], CLIENT)
        self.assertEqual(alerts[0]["destination"], SERVER)

    def test_application_rules(self):
        counts = Counter(ftp_failures=5, ftp_password_exposure=1, dns_nxdomain=5, http_404=5)
        rows = make_alerts({}, {PAIR: counts}, DEFAULT_THRESHOLDS)
        self.assertEqual(len(rows), 4)
        self.assertTrue(all(r["source"] == CLIENT and r["destination"] == SERVER for r in rows))
        self.assertEqual({r["severity"] for r in rows}, {"HIGH", "MEDIUM", "LOW"})

    def test_below_threshold(self):
        counts = Counter(ftp_failures=2, dns_nxdomain=4, http_404=4)
        self.assertEqual(make_alerts({}, {PAIR: counts}, DEFAULT_THRESHOLDS), [])

    def test_export(self):
        alerts = make_alerts({PAIR: set(range(20))}, {}, DEFAULT_THRESHOLDS)
        report = {"capture": "synthetic.pcap", "alerts": alerts}
        with tempfile.TemporaryDirectory() as dest:
            jp, cp = export_report(report, dest)
            self.assertEqual(json.loads(jp.read_text()), report)
            with cp.open() as f:
                self.assertEqual(list(csv.DictReader(f)), alerts)


@unittest.skipUnless(importlib.util.find_spec("scapy"), "Scapy not installed")
class PacketTests(unittest.TestCase):
    def test_synthetic_capture(self):
        from scapy.all import Ether, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw, wrpcap

        def packet(src, dst, transport):
            return Ether() / IP(src=src, dst=dst) / transport

        frames = [
            packet(CLIENT, SERVER, TCP(sport=45000, dport=port, flags="S"))
            for port in range(20, 40)
        ]
        frames += [
            packet(SERVER, CLIENT, TCP(sport=21, dport=45000, flags="SA")),
            packet(CLIENT, SERVER, TCP(sport=45000, dport=21, flags="PA") / Raw(b"PASS synthetic-only\r\n")),
            packet(SERVER, CLIENT, TCP(sport=21, dport=45000, flags="PA") / Raw(b"530 Login incorrect.\r\n")),
            packet(CLIENT, SERVER, UDP(sport=46000, dport=53) / DNS(id=123, rd=1, qd=DNSQR(qname="lab.invalid."))),
            packet(SERVER, CLIENT, UDP(sport=53, dport=46000) / DNS(id=123, qr=1, rcode=3, qd=DNSQR(qname="lab.invalid."))),
            packet(SERVER, CLIENT, ICMP(type=3, code=3) /
                   IP(src=CLIENT, dst=SERVER) / UDP(sport=46001, dport=67)),
            packet(CLIENT, SERVER, TCP(sport=47000, dport=80, flags="PA") / Raw(b"HEAD /test HTTP/1.1\r\n\r\n")),
            packet(SERVER, CLIENT, TCP(sport=80, dport=47000, flags="PA") / Raw(b"HTTP/1.1 404 Not Found\r\n\r\n")),
            packet(CLIENT, "192.0.2.30", TCP(dport=443, flags="S")),
        ]
        with tempfile.TemporaryDirectory() as dest:
            path = Path(dest) / "synthetic.pcap"
            wrpcap(str(path), frames)
            report = analyze(path, PAIR, DEFAULT_THRESHOLDS)
        stats = report["statistics"]
        self.assertEqual(stats["total_packets"], 29)
        self.assertEqual(stats["lab_packets"], 28)
        self.assertEqual(stats["initial_syn"], 20)
        self.assertEqual(stats["icmp_port_unreachable"], 1)
        self.assertEqual(stats["ftp_password_exposure"], 1)
        self.assertEqual(stats["dns_nxdomain"], 1)
        self.assertEqual(stats["http_404"], 1)
        self.assertEqual(report["http_methods"], {"HEAD": 1})
        self.assertNotIn("synthetic-only", json.dumps(report))
        self.assertEqual(len(report["alerts"]), 2)


if __name__ == "__main__":
    unittest.main()
