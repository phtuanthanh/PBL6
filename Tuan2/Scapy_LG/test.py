from scapy.all import *

IFACE = r"\Device\NPF_{B902423A-1665-4992-AA15-FC938AF1A161}"

print("Interface list:")
print(get_if_list())

print("\nSending test packet...")
pkt = Ether(dst="ff:ff:ff:ff:ff:ff")/IP(dst="8.8.8.8")/UDP(dport=53)/Raw(load="hello")
sendp(pkt, iface=IFACE, verbose=1)
