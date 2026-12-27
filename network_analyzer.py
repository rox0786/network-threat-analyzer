#!/usr/bin/env python3
"""Network Threat Analyzer: offline, educational IPv4 packet analysis."""
import argparse
import csv
import ipaddress
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

VERSION = "1.1"
DEFAULT_THRESHOLDS = {"scan": 20, "ftp": 3, "dns": 5, "http": 5}
ALERT_FIELDS = ("severity", "type", "source", "destination", "details", "mitre")
STAT_KEYS = (
    "total_packets", "ipv4_packets", "lab_packets", "initial_syn", "syn_ack",
    "tcp_resets", "ftp_failures", "ftp_success", "ftp_password_exposure",
    "dns_queries", "dns_responses", "dns_nxdomain", "http_requests",
    "http_404", "icmp_port_unreachable",
)
HTTP_REQUEST = re.compile(rb"(?m)^(GET|HEAD|POST|PUT|DELETE|OPTIONS|PATCH) \S+ HTTP/1\.[01]")
HTTP_RESPONSE = re.compile(rb"(?m)^HTTP/1\.[01] ([0-9]{3})")
FTP_CODE = re.compile(rb"(?m)^([0-9]{3})[ -]")
FTP_PASS = re.compile(rb"(?im)^PASS[ \t]+[^\r\n]+")
LIMITATIONS = [
    "Rules use capture-wide thresholds, not time windows.",
    "Application counters inspect individual TCP segments; no stream reassembly or retransmission deduplication.",
    "Only direct IPv4 TCP, UDP and ICMP in the chosen host pair are inspected.",
    "DNS is limited to UDP port 53, FTP to TCP port 21 and plaintext HTTP/1.x to TCP port 80.",
    "Alerts are behavioral indicators, not evidence of compromise or formal severity scores.",
]


def make_alerts(scan_ports, events, thresholds):
    """Turn measured counts into candidate alerts; never store credential values."""
    alerts = []

    def add(severity, kind, pair, details, mitre="N/A"):
        alerts.append(dict(zip(ALERT_FIELDS, (severity, kind, *pair, details, mitre))))

    for pair, ports in sorted(scan_ports.items()):
        if len(ports) >= thresholds["scan"]:
            add("MEDIUM", "Potential TCP Port Scan", pair,
                f"{len(ports)} unique destination ports", "T1046")
    for pair, counts in sorted(events.items()):
        if counts["ftp_failures"] >= thresholds["ftp"]:
            add("MEDIUM", "Repeated FTP Failure Responses", pair,
                f'{counts["ftp_failures"]} FTP 530 responses', "Possible T1110")
        if counts["ftp_password_exposure"]:
            add("HIGH", "Plaintext Credential Exposure", pair,
                "Unencrypted FTP PASS commands detected")
        if counts["dns_nxdomain"] >= thresholds["dns"]:
            add("MEDIUM", "Repeated DNS Resolution Failures", pair,
                f'{counts["dns_nxdomain"]} NXDOMAIN responses', "Requires investigation")
        if counts["http_404"] >= thresholds["http"]:
            add("LOW", "Repeated HTTP 404 Responses", pair,
                f'{counts["http_404"]} HTTP 404 responses', "Requires investigation")
    return alerts


def analyze(file_path, hosts, thresholds):
    """Read a capture one packet at a time; analyze only the two selected hosts."""
    # Lazy import makes help and rule-only tests usable without Scapy installed.
    from scapy.all import PcapReader, IP, TCP, UDP, ICMP, DNS

    stats = Counter(dict.fromkeys(STAT_KEYS, 0))
    protocols, source_ips, destination_ips = Counter(), Counter(), Counter()
    dns_names, dns_codes, http_methods, http_codes = Counter(), Counter(), Counter(), Counter()
    scan_ports, open_ports = defaultdict(set), defaultdict(set)
    events = defaultdict(Counter)
    host_set = set(hosts)

    with PcapReader(str(file_path)) as packets:
        for packet in packets:
            stats["total_packets"] += 1
            if IP not in packet:
                continue
            stats["ipv4_packets"] += 1
            ip = packet[IP]
            src, dst = ip.src, ip.dst
            if {src, dst} != host_set:
                continue

            stats["lab_packets"] += 1
            source_ips[src] += 1
            destination_ips[dst] += 1
            pair, reverse = (src, dst), (dst, src)
            layer = ip.payload

            # Inspect the outer IP payload, not quoted TCP/UDP inside ICMP errors.
            if isinstance(layer, TCP):
                protocols["TCP"] += 1
                sport, dport = layer.sport, layer.dport
                flags = int(layer.flags)
                payload = bytes(layer.payload)

                if (flags & 0x12) == 0x02:
                    stats["initial_syn"] += 1
                    scan_ports[pair].add(dport)
                if (flags & 0x12) == 0x12:
                    stats["syn_ack"] += 1
                    open_ports[src].add(sport)
                if flags & 0x04:
                    stats["tcp_resets"] += 1

                # For responses, attribute the alert to the client -> server pair.
                if sport == 21:
                    codes = FTP_CODE.findall(payload)
                    failures = codes.count(b"530")
                    stats["ftp_failures"] += failures
                    stats["ftp_success"] += codes.count(b"230")
                    events[reverse]["ftp_failures"] += failures
                if dport == 21:
                    exposed = len(FTP_PASS.findall(payload))
                    stats["ftp_password_exposure"] += exposed
                    events[pair]["ftp_password_exposure"] += exposed

                if dport == 80:
                    for method in HTTP_REQUEST.findall(payload):
                        http_methods[method.decode("ascii")] += 1
                        stats["http_requests"] += 1
                if sport == 80:
                    for raw_code in HTTP_RESPONSE.findall(payload):
                        code = raw_code.decode("ascii")
                        http_codes[code] += 1
                        if code == "404":
                            stats["http_404"] += 1
                            events[reverse]["http_404"] += 1

            elif isinstance(layer, UDP):
                protocols["UDP"] += 1
                if 53 in (layer.sport, layer.dport) and isinstance(layer.payload, DNS):
                    dns = layer.payload
                    if dns.qr == 0:
                        stats["dns_queries"] += 1
                        if dns.qdcount and dns.qd:
                            try:
                                question = dns.qd[0]
                                name = question.qname.decode("utf-8", errors="replace").rstrip(".")
                                dns_names[name] += 1
                            except (IndexError, AttributeError, TypeError):
                                stats["dns_question_decode_errors"] += 1
                    else:
                        stats["dns_responses"] += 1
                        code = int(dns.rcode)
                        dns_codes[str(code)] += 1
                        if code == 3:
                            stats["dns_nxdomain"] += 1
                            events[reverse]["dns_nxdomain"] += 1

            elif isinstance(layer, ICMP):
                protocols["ICMP"] += 1
                if layer.type == 3 and layer.code == 3:
                    stats["icmp_port_unreachable"] += 1
            else:
                protocols["OTHER"] += 1

    total = stats["total_packets"]
    return {
        "tool": f"Network Threat Analyzer v{VERSION}",
        "capture": Path(file_path).name,
        "analysis_time_utc": datetime.now(timezone.utc).isoformat(),
        "lab_hosts": list(hosts),
        "statistics": dict(stats),
        "lab_traffic_percentage": round(stats["lab_packets"] / total * 100, 2) if total else 0,
        "protocols": dict(protocols),
        "source_ips": dict(source_ips),
        "destination_ips": dict(destination_ips),
        "scan_ports": {f"{a} -> {b}": sorted(ports) for (a, b), ports in scan_ports.items()},
        "observed_open_tcp_ports": {host: sorted(ports) for host, ports in open_ports.items()},
        "dns_queries": dict(dns_names),
        "dns_response_codes": dict(dns_codes),
        "http_methods": dict(http_methods),
        "http_response_codes": dict(http_codes),
        "thresholds": dict(thresholds),
        "alerts": make_alerts(scan_ports, events, thresholds),
        "limitations": LIMITATIONS,
    }


def display_report(report):
    stats = report["statistics"]
    print(f"\n=== {report['capture']} ===")
    print(f"Total packets: {stats['total_packets']} | Lab packets: {stats['lab_packets']}"
          f" ({report['lab_traffic_percentage']:.2f}%)")
    print("Protocols:", report["protocols"])
    for key in STAT_KEYS[3:]:
        print(f"{key.replace('_', ' ').title()}: {stats[key]}")
    for pair, ports in report["scan_ports"].items():
        print(f"{pair}: {len(ports)} unique TCP destination ports")
    for host, ports in report["observed_open_tcp_ports"].items():
        print(f"SYN-ACK observed on {host}: {ports}")
    print("DNS response codes:", report["dns_response_codes"])
    print("HTTP response codes:", report["http_response_codes"])
    if not report["alerts"]:
        print("No configured detection rules triggered; this does not prove safety.")
    for alert in report["alerts"]:
        print(f"[{alert['severity']}] {alert['type']}: {alert['details']}"
              f" ({alert['source']} -> {alert['destination']})")
    print(f"Alerts: {len(report['alerts'])}")


def export_report(report, output_dir):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    stem = Path(report["capture"]).stem
    json_path = output_dir / f"{stem}_report.json"
    csv_path = output_dir / f"{stem}_alerts.csv"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=ALERT_FIELDS)
        writer.writeheader()
        writer.writerows(report["alerts"])
    return json_path, csv_path


def positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("Threshold must be at least 1.")
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", nargs="?", type=Path,
                        help="PCAP/PCAPNG file; omit to read captures/ in the current directory")
    parser.add_argument("--hosts", nargs=2, type=ipaddress.IPv4Address, required=True,
                        metavar=("CLIENT_IP", "SERVER_IP"), help="Two authorized lab IPv4 addresses")
    parser.add_argument("--output", type=Path, default=Path("reports"))
    for name, default in DEFAULT_THRESHOLDS.items():
        parser.add_argument(f"--{name}-threshold", type=positive_int, default=default)
    args = parser.parse_args()
    hosts = tuple(map(str, args.hosts))
    if hosts[0] == hosts[1]:
        parser.error("Choose two distinct hosts.")
    thresholds = {k: getattr(args, f"{k}_threshold") for k in DEFAULT_THRESHOLDS}
    files = [args.capture] if args.capture else sorted(
        list(Path("captures").glob("*.pcap")) + list(Path("captures").glob("*.pcapng"))
    )
    if not files:
        parser.error("No capture files found. Supply a file or place captures in captures/.")
    print(f"Network Threat Analyzer v{VERSION}")
    print("Offline analysis only. Reports may contain lab IPs and DNS names; keep them private.")
    failed = False
    for path in files:
        if not path.is_file():
            print(f"File not found: {path}")
            failed = True
            continue
        try:
            report = analyze(path, hosts, thresholds)
            display_report(report)
            json_path, csv_path = export_report(report, args.output)
            print(f"Saved: {json_path} and {csv_path}")
        except ImportError:
            print("Scapy is required. Install it with: python -m pip install -r requirements.txt")
            return 1
        except Exception as exc:
            print(f"Analysis failed for {path.name}: {exc}")
            failed = True
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
