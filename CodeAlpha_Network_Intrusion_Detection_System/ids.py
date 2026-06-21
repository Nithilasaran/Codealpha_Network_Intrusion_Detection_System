from scapy.all import sniff, IP
from collections import defaultdict
import time

packet_count = defaultdict(int)

print("===================================")
print("CodeAlpha Network Intrusion Detection System")
print("Monitoring Network Traffic...")
print("===================================")

def detect_intrusion(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src

        packet_count[src_ip] += 1

        print(f"Source IP: {src_ip}")

        if packet_count[src_ip] > 20:
            alert = f"[ALERT] Suspicious activity detected from {src_ip}"

            print(alert)

            with open("alerts.log", "a") as log:
                log.write(alert + "\n")

sniff(prn=detect_intrusion, store=False)