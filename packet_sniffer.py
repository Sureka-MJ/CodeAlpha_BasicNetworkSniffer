from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw


def format_payload(raw_bytes: bytes, max_length: int = 60) -> str:
    """Decode printable ASCII characters from raw payload bytes."""
    if not raw_bytes:
        return "None"
    # Replace non-printable bytes with dots (similar to Wireshark's ASCII view)
    printable = "".join(
        chr(b) if 32 <= b <= 126 else "." for b in raw_bytes[:max_length]
    )
    suffix = "..." if len(raw_bytes) > max_length else ""
    return f"{printable}{suffix} ({len(raw_bytes)} bytes)"


def analyze_packet(packet) -> None:
    """Callback executed for every captured packet."""
    # Filter for IPv4 traffic
    if not packet.haslayer(IP):
        return

    timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    ip_layer = packet[IP]
    src_ip = ip_layer.src
    dst_ip = ip_layer.dst

    protocol = "OTHER"
    port_info = ""
    extra_info = ""

    # Identify Transport Layer Protocol
    if packet.haslayer(TCP):
        protocol = "TCP"
        tcp_layer = packet[TCP]
        port_info = f"{tcp_layer.sport} -> {tcp_layer.dport}"
        extra_info = f"Flags: {tcp_layer.flags}"
    elif packet.haslayer(UDP):
        protocol = "UDP"
        udp_layer = packet[UDP]
        port_info = f"{udp_layer.sport} -> {udp_layer.dport}"
    elif packet.haslayer(ICMP):
        protocol = "ICMP"
        icmp_layer = packet[ICMP]
        extra_info = f"Type: {icmp_layer.type} Code: {icmp_layer.code}"

    # Extract Application Layer Payload if present
    payload = "None"
    if packet.haslayer(Raw):
        payload = format_payload(packet[Raw].load)

    print(
        f"[{timestamp}] {protocol:<5} | "
        f"{src_ip:<15} -> {dst_ip:<15} | "
        f"{port_info:<15} | {extra_info}"
    )
    if payload != "None":
        print(f"    └── Payload: {payload}")


def start_sniffer(interface: str = None, packet_count: int = 25, bpf_filter: str = "") -> None:
    """Capture packets on the specified network interface."""
    print(f"[*] Starting sniffer (Count: {packet_count or 'Infinite'}, Filter: '{bpf_filter or 'None'}')...")
    print("-" * 85)
    try:
        sniff(
            iface=interface,
            prn=analyze_packet,
            count=packet_count,
            filter=bpf_filter,
            store=False,  # Prevents memory buildup during long captures
        )
    except PermissionError:
        print("[!] Permission denied: Run with sudo (Linux/macOS) or Administrator (Windows).")
    except KeyboardInterrupt:
        print("\n[*] Capture stopped by user.")


if __name__ == "__main__":
    # Set packet_count=0 to capture continuously until Ctrl+C
    # Examples for bpf_filter: "tcp", "udp port 53", "icmp", "host 8.8.8.8"
    start_sniffer(interface=None, packet_count=25, bpf_filter="")