# Basic Network Sniffer

A Python-based network packet sniffer developed as part of my Cyber Security Internship. This tool captures, decodes, and analyzes live network traffic, breaking down packet headers from the Network, Transport, and Application layers.

## Features
- **Network Layer Analysis:** Extracts IP versions, Source/Destination IPs, Protocols, and Time-to-Live (TTL).
- **Transport Layer Breakdown:** Decodes TCP sequence numbers, acknowledgment numbers, flags, and UDP port mappings.
- **Payload Extraction:** Attempts text-decoding for application layer data (useful for observing plain-text protocols like HTTP/DNS).

## Installation & Usage

1. Clone the repository:
   ```bash
   git clone [https://github.com/YOUR_USERNAME/network-sniffer.git](https://github.com/YOUR_USERNAME/network-sniffer.git)
   cd network-sniffer