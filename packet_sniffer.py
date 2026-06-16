import csv
import sys
from pathlib import Path
from collections import defaultdict
from datetime import datetime

REPORTS_FOLDER = Path("reports")
REPORT_FILE = REPORTS_FOLDER / "packet_report.txt"

SUSPICIOUS_PORTS = {
    "21": "FTP",
    "22": "SSH",
    "23": "Telnet",
    "3389": "RDP",
    "445": "SMB",
    "5900": "VNC"
}

PORT_SCAN_THRESHOLD = 5


def read_packets(csv_file):
    packets = []

    with open(csv_file, "r", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        for row in reader:
            packets.append(row)

    return packets


def analyze_packets(packets):
    alerts = []
    source_ip_connections = defaultdict(int)
    source_ip_ports = defaultdict(set)
    protocol_count = defaultdict(int)

    for packet in packets:
        source_ip = packet.get("source_ip", "")
        destination_ip = packet.get("destination_ip", "")
        destination_port = packet.get("destination_port", "")
        protocol = packet.get("protocol", "")

        source_ip_connections[source_ip] += 1
        source_ip_ports[source_ip].add(destination_port)
        protocol_count[protocol] += 1

        if destination_port in SUSPICIOUS_PORTS:
            service = SUSPICIOUS_PORTS[destination_port]
            alerts.append(
                f"ALERT: Suspicious destination port {destination_port} ({service}) "
                f"from {source_ip} to {destination_ip}"
            )

        if protocol.upper() not in ["TCP", "UDP", "ICMP"]:
            alerts.append(
                f"ALERT: Unusual protocol {protocol} detected from {source_ip} to {destination_ip}"
            )

    for source_ip, ports in source_ip_ports.items():
        if len(ports) >= PORT_SCAN_THRESHOLD:
            alerts.append(
                f"ALERT: Possible port scan from {source_ip}. "
                f"Unique destination ports contacted: {len(ports)}"
            )

    return alerts, source_ip_connections, source_ip_ports, protocol_count


def create_report(packets, alerts, source_ip_connections, source_ip_ports, protocol_count):
    REPORTS_FOLDER.mkdir(exist_ok=True)

    lines = []
    lines.append("PACKET SNIFFER REPORT")
    lines.append("=" * 35)
    lines.append(f"Report created: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("")
    lines.append(f"Total packets analyzed: {len(packets)}")
    lines.append(f"Suspicious alerts found: {len(alerts)}")
    lines.append("")
    lines.append("PROTOCOL SUMMARY")
    lines.append("-" * 35)

    for protocol, count in protocol_count.items():
        lines.append(f"{protocol}: {count}")

    lines.append("")
    lines.append("SOURCE IP CONNECTION SUMMARY")
    lines.append("-" * 35)

    for source_ip, count in sorted(source_ip_connections.items(), key=lambda item: item[1], reverse=True):
        unique_ports = len(source_ip_ports[source_ip])
        lines.append(f"{source_ip}: {count} packets, {unique_ports} unique destination ports")

    lines.append("")
    lines.append("ALERTS")
    lines.append("-" * 35)

    if alerts:
        for alert in alerts:
            lines.append(alert)
    else:
        lines.append("No suspicious traffic detected.")

    report = "\n".join(lines)
    REPORT_FILE.write_text(report, encoding="utf-8")
    return report


def main():
    if len(sys.argv) != 2:
        print("Usage: python packet_sniffer.py sample_packets/sample_traffic.csv")
        sys.exit(1)

    csv_file = Path(sys.argv[1])

    if not csv_file.exists():
        print(f"Error: File not found: {csv_file}")
        sys.exit(1)

    packets = read_packets(csv_file)
    alerts, source_ip_connections, source_ip_ports, protocol_count = analyze_packets(packets)
    report = create_report(packets, alerts, source_ip_connections, source_ip_ports, protocol_count)

    print(report)
    print(f"\nReport saved to: {REPORT_FILE}")


if __name__ == "__main__":
    main()
