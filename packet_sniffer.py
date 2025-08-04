from scapy.all import sniff, IP, TCP, UDP, ICMP

def packet_callback(packet):
    if IP in packet:
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        proto = ip_layer.proto

        if proto == 6:
            protocol = "TCP"
        elif proto == 17:
            protocol = "UDP"
        elif proto == 1:
            protocol = "ICMP"
        else:
            protocol = str(proto)

        # Show TCP/UDP ports if present
        ports_info = ""
        if TCP in packet:
            ports_info = f" | Src Port: {packet[TCP].sport} -> Dst Port: {packet[TCP].dport}"
        elif UDP in packet:
            ports_info = f" | Src Port: {packet[UDP].sport} -> Dst Port: {packet[UDP].dport}"

        payload = bytes(ip_layer.payload)
        payload_str = payload[:32].hex() if payload else "<No Payload>"

        print(f"Source: {src_ip} -> Destination: {dst_ip} | Protocol: {protocol}{ports_info} | Payload (hex): {payload_str}")
        print("--- Packet Structure ---")
        packet.show()
        print("------------------------\n")

if __name__ == "__main__":
    print("Starting packet capture... Press Ctrl+C to stop.")
    sniff(prn=packet_callback, store=0) 