# Network Threat Analyzer

**Offline packet analysis and rule-based threat detection with Python and Scapy**

A hands-on cybersecurity portfolio project. It grew out of an authorized Kali Linux and Metasploitable lab covering network protocols, reconnaissance detection and SOC alert triage. The analyzer reads existing captures rather than sending packets or scanning networks.

## What it does

- Processes PCAP and PCAPNG files one packet at a time.
- Filters IPv4 packets to a configurable pair of lab hosts.
- Counts TCP, UDP, ICMP, SYN, SYN-ACK and connection resets.
- Identifies TCP ports that responded with SYN-ACK and potential vertical port scanning.
- Detects FTP 530 failure-related responses, 230 successful login responses and plaintext PASS commands without exporting password values.
- Counts UDP DNS queries, response codes and NXDOMAIN responses.
- Counts plaintext HTTP/1.x request methods, status codes and repeated 404 responses.
- Exports structured JSON reports and CSV alerts.

## Architecture

![Offline network threat analyzer architecture](docs/architecture.png)

The lab consists of Kali Linux (traffic generation and monitoring), Metasploitable (intentionally vulnerable test server), Wireshark (manual validation), and the offline Python analyzer. Keep both virtual machines on an isolated network.

## Installation

**Prerequisites**

- Python 3.10 or newer (`python3 --version` to check)
- `pip` and `venv` (bundled with most Python installs; on Debian/Ubuntu: `sudo apt install python3-venv python3-pip`)
- Git, to clone the repository
- An existing, authorized network capture (`.pcap`/`.pcapng`) if you want to run the analyzer end to end — no root access is required to read one

**1. Clone the repository**

```bash
git clone https://github.com/rox0786/network-threat-analyzer.git
cd network-threat-analyzer
```

**2. Create and activate a virtual environment**

```bash
python3 -m venv .venv
source .venv/bin/activate        # Linux / macOS
.venv\Scripts\activate           # Windows (PowerShell/CMD)
```

**3. Install dependencies**

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

**4. Verify the install**

```bash
python network_analyzer.py --help
python -m unittest discover -s tests -v
```

If `--help` prints usage text and the tests pass (the Scapy-dependent test skips cleanly if Scapy isn't importable on your platform), the install is good.

## Usage

Create a local, git-ignored folder for your own captures — it never gets committed:

```bash
mkdir -p captures
```

Copy a private capture into `captures/`. The IPs below are documentation examples; replace them with the two actual IPv4 addresses in your capture.

```bash
python network_analyzer.py captures/nmap_traffic.pcapng \
  --hosts 192.0.2.10 192.0.2.20
```

To process every PCAP or PCAPNG file in `captures/`:

```bash
python network_analyzer.py --hosts 192.0.2.10 192.0.2.20
```

Results print to the console and save to `reports/`. That folder is also git-ignored by default. Files with the same capture stem overwrite the previous report; use different output directories when comparing runs.

Show all CLI options and adjust thresholds:

```bash
python network_analyzer.py --help
python network_analyzer.py captures/http.pcapng \
  --hosts 192.0.2.10 192.0.2.20 --http-threshold 2
```

## Detection methodology

| Rule | Default threshold | Interpretation |
| --- | ---: | --- |
| Potential TCP Port Scan | 20 distinct destination ports per directional host pair | Repeated initial SYN packets across ports; possible network service discovery (T1046) |
| Repeated FTP Failure Responses | 3 FTP 530 responses per client/server pair | Authentication-related or unauthenticated commands; possible T1110, not proof of guessing |
| Plaintext Credential Exposure | 1 FTP PASS command | Exposure of an unencrypted authentication exchange |
| Repeated DNS Resolution Failures | 5 NXDOMAIN responses per client/server pair | DNS anomaly candidate, not a malware verdict |
| Repeated HTTP 404 Responses | 5 HTTP 404 responses per client/server pair | Possible enumeration, broken links or application errors |

Response-based alerts use client-to-server orientation for the source and destination fields. These thresholds and severity labels are illustrative lab choices, not industry-standard performance benchmarks or CVSS scores.

## Lab validation

The initial implementation (v1.0) generated three alerts, which were checked against the Wireshark capture investigation and the actual CSV output:

| Capture | Verified observation | Alert |
| --- | --- | --- |
| Nmap traffic | 1,000 distinct TCP destination ports | Potential TCP Port Scan — Medium |
| FTP/DNS investigation | Five FTP 530 responses | Repeated FTP Failure Responses — Medium |
| FTP/DNS investigation | Plaintext FTP PASS commands | Plaintext Credential Exposure — High |

Additional packet-level reference findings from the lab:

| Capture type | Total frames | Direct lab IPv4 packets |
| --- | ---: | ---: |
| TCP handshake | 4,906 | 10 |
| UDP and DNS | 7,393 | 9 |
| Application protocols | 10,744 | 482 |
| Nmap | 16,537 | 5,573 |
| FTP/DNS investigation | 15,644 | 77 |
| HTTP investigation | 3,060 | 31 |
| **Total across six captures** | **58,284** | **6,182** |

The Nmap capture contained 2,010 initial SYN packets and 46 SYN-ACK responses, representing 23 distinct responsive TCP ports. The HTTP investigation contained one HTTP 200 response and two HTTP 404 responses, all from HEAD requests. The DNS investigation contained one directly observed NXDOMAIN exchange between the lab hosts.

These reference counts were obtained by inspecting packet headers and relevant payloads; they are not unique-event counts or measures of production detection accuracy.

### Public sample reports

The [sample reports](sample_reports/README.md) contain **redacted, curated evidence** from the previous lab validation. They are not verbatim exports of the new version and contain neither captured credentials nor unrelated browsing data. Example IP addresses are substituted.

### Version 1.1 portfolio edition

This repository includes a revised, standalone edition of the analyzer. It makes the host pair and thresholds configurable, attributes application alerts to the corresponding client/server pair, distinguishes outer ICMP from quoted transport headers, and initializes empty statistics to zero. The command line now requires `--hosts`.

Validation status: the earlier v1.0 was run by the project owner on the Nmap and FTP/DNS captures. The new edition has been checked for Python syntax, CLI behavior, rule logic and report export. **Full Scapy/PCAP execution of v1.1 still requires local testing**; Scapy was not available in the packaging environment.

## Tests

From the repository root:

```bash
python -m unittest discover -s tests -v
```

The dependency-free tests check rule boundaries, host-pair attribution and JSON/CSV export. A synthetic PCAP test runs when Scapy is installed and otherwise skips. No private packet capture is required for the tests.

## Repository layout

```text
Network-Threat-Analyzer/
├── network_analyzer.py
├── requirements.txt
├── .gitignore
├── README.md
├── docs/
│   ├── architecture.png
│   └── architecture.dot
├── sample_reports/
│   ├── README.md
│   ├── nmap_alerts.csv
│   ├── nmap_summary.json
│   ├── ftp_dns_alerts.csv
│   ├── ftp_dns_summary.json
│   └── http_summary.json
└── tests/
    └── test_analyzer.py
```

## Limitations and future improvements

- Offline, selected IPv4 host pair only; no live IDS, IPv6 analysis, machine learning or automated blocking.
- Capture-wide thresholds can produce false positives in long or mixed workloads. Time-windowed detection and baseline monitoring are future improvements.
- Payload matching is segment based. Split messages, duplicate TCP segments, fragmentation or retransmissions can cause undercounts or overcounts.
- TCP SYN-ACK observations indicate responsiveness, not confirmed service identity or vulnerability.
- FTP 530 counts are not counts of unique password attempts. DNS response codes and HTTP errors need contextual validation.
- Encrypted application payloads are not decrypted. Other ports, TCP DNS, TLS, HTTP/2 and HTTP/3 are outside current coverage.
- No incident is confirmed by an alert alone; corroborate with endpoint logs and authorized testing context.

## Ethical use and privacy

Use only captures you own or have permission to analyze. Do not distribute original packet captures, passwords, access tokens, IP mappings or generated reports without reviewing and sanitizing them. Git ignores private captures and reports, but ignore rules do not remove previously tracked files. Inspect staged content before publishing.

## Author

GitHub: [rox0786](https://github.com/rox0786)

Project built as a learning exercise in networking, Python, Wireshark and defensive security analysis.
