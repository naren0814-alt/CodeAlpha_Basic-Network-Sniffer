from scapy.all import sniff, IP, TCP, UDP, Raw
import sys

def packet_callback(packet):
    # 1. Check for IP Layer (Network Layer)
    if IP in packet:
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        proto = ip_layer.proto
        ttl = ip_layer.ttl
        
        # Determine human-readable protocol name
        protocol_name = "UNKNOWN"
        if proto == 6:
            protocol_name = "TCP"
        elif proto == 17:
            protocol_name = "UDP"
        elif proto == 1:
            protocol_name = "ICMP"

        print("\n" + "="*60)
        print(f"[+] NETWORK LAYER (IPv{ip_layer.version})")
        print(f"    Source IP      : {src_ip}")
        print(f"    Destination IP : {dst_ip}")
        print(f"    Protocol       : {protocol_name} (Code: {proto})")
        print(f"    TTL (Hop Limit): {ttl}")

        # 2. Check for Transport Layer
        if TCP in packet and proto == 6:
            tcp_layer = packet[TCP]
            print(f"[+] TRANSPORT LAYER (TCP)")
            print(f"    Source Port    : {tcp_layer.sport}")
            print(f"    Destination Port: {tcp_layer.dport}")
            print(f"    Sequence Number: {tcp_layer.seq}")
            print(f"    Acknowledgment : {tcp_layer.ack}")
            print(f"    Flags          : {tcp_layer.underlayer.sprintf('%TCP.flags%') if hasattr(tcp_layer, 'underlayer') else tcp_layer.flags}")

        elif UDP in packet and proto == 17:
            udp_layer = packet[UDP]
            print(f"[+] TRANSPORT LAYER (UDP)")
            print(f"    Source Port    : {udp_layer.sport}")
            print(f"    Destination Port: {udp_layer.dport}")
            print(f"    Length         : {udp_layer.len}")

        # 3. Check for Application Layer (Payload)
        if packet.haslayer(Raw):
            payload = packet[Raw].load
            print(f"[+] APPLICATION LAYER (Payload)")
            try:
                # Try decoding to UTF-8 to read plaintext strings (like HTTP headers)
                decoded_payload = payload.decode('utf-8', errors='ignore').strip()
                if decoded_payload:
                    # Print first 200 characters neatly indented
                    indented_payload = "\n    ".join(decoded_payload.splitlines()[:5])
                    print(f"    Data (Text):\n    {indented_payload}")
                else:
                    print(f"    Data (Hex): {payload[:30]}")
            except Exception:
                # Fallback to raw bytes representation if decoding totally fails
                print(f"    Data (Bytes): {payload[:30]}")
        
        print("="*60)

def main():
    print("""
  _   _      _                      _       ____        _  __  __Z
 | \ | | ___| |___      _____  _ __| | __  / ___| _ __ (_)/ _|/ _| ___ _ __
 |  \| |/ _ \ __\ \ /\ / / _ \| '__| |/ /  \___ \| '_ \| | |_| |_ / _ \ '__|
 | |\  |  __/ |_ \ V  V / (_) | |  |   <    ___) | | | | |  _|  _|  __/ |
 |_| \_|\___|\__| \_/\_/ \___/|_|  |_|\_\  |____/|_| |_|_|_| |_|  \___|_|
    """)
    print("[-] Initializing sniffer... Listening for packets.")
    print("[-] Press Ctrl+C to safely exit.\n")
    
    try:
        # store=0 ensures packets are processed on the fly and not saved in RAM
        sniff(prn=packet_callback, store=0)
    except KeyboardInterrupt:
        print("\n[!] Sniffer stopped by user. Exiting.")
        sys.exit(0)
    except PermissionError:
        print("\n[!] Access Denied: Please run this script with administrative privileges (sudo / Administrator).")
        sys.exit(1)

if __name__ == "__main__":
    main()
