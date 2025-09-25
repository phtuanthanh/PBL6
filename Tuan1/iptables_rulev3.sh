#!/bin/bash

echo "[+] Reset tất cả rules hiện có..."
iptables -F
iptables -t mangle -F
iptables -t nat -F
iptables -t raw -F
iptables -X
iptables -t mangle -X
iptables -t nat -X
iptables -t raw -X

# ----------------------------
# NAT Table (không dùng ở đây)
# ----------------------------
iptables -t nat -P PREROUTING ACCEPT
iptables -t nat -P INPUT ACCEPT
iptables -t nat -P OUTPUT ACCEPT
iptables -t nat -P POSTROUTING ACCEPT

# ----------------------------
# MANGLE Table - Packet filtering
# ----------------------------

# 1: Drop invalid packets
iptables -t mangle -A PREROUTING -m conntrack --ctstate INVALID -j DROP

# 2: Drop new TCP not SYN
iptables -t mangle -A PREROUTING -p tcp ! --syn -m conntrack --ctstate NEW -j DROP

# 3: Drop suspicious MSS
iptables -t mangle -A PREROUTING -p tcp -m conntrack --ctstate NEW -m tcpmss ! --mss 536:65535 -j DROP

# 4: Drop bogus TCP flags
for flags in \
  "FIN,SYN,RST,PSH,ACK,URG NONE" "FIN,SYN FIN,SYN" "SYN,RST SYN,RST" "FIN,RST FIN,RST" \
  "FIN,ACK FIN" "ACK,URG URG" "ACK,FIN FIN" "ACK,PSH PSH" \
  "ALL ALL" "ALL NONE" "ALL FIN,PSH,URG" "ALL SYN,FIN,PSH,URG" "ALL SYN,RST,ACK,FIN,URG"; do
    iptables -t mangle -A PREROUTING -p tcp --tcp-flags $flags -j DROP
done

# 5: Block spoofed IP
for ip in "224.0.0.0/3" "169.254.0.0/16" "192.0.2.0/24" \
          "0.0.0.0/8" "240.0.0.0/5"; do
    iptables -t mangle -A PREROUTING -s $ip -j DROP
done
iptables -t mangle -A PREROUTING -s 127.0.0.0/8 ! -i lo -j DROP

# 6: Drop all fragmented packets
iptables -t mangle -A PREROUTING -f -j DROP

# ----------------------------
# FILTER Table
# ----------------------------

# Default policies
iptables -P INPUT DROP
iptables -P FORWARD ACCEPT
iptables -P OUTPUT ACCEPT

# ============================
# ALLOW FIRST
# ============================

# 7: Loopback
iptables -A INPUT -i lo -j ACCEPT

# 8: Established/related
iptables -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT

# 9: SSH – luôn mở (ưu tiên số 1)
iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW -j ACCEPT

# ============================
# ICMP (Ping)
# ============================
echo 1 > /proc/sys/net/ipv4/icmp_echo_ignore_broadcasts
iptables -A INPUT -p icmp -m limit --limit 20/s --limit-burst 50 -j ACCEPT
iptables -A INPUT -p icmp -j DROP

# ============================
# DoS / Flood protections
# ============================

# 10: SYN Flood – dùng recent, không dùng SYNPROXY (tránh chặn SSH)
iptables -A INPUT -p tcp --syn -m recent --name synflood --set
iptables -A INPUT -p tcp --syn -m recent --name synflood --update --seconds 10 --hitcount 50 -j DROP

# 11: Limit RST packets
iptables -A INPUT -p tcp --tcp-flags RST RST -m limit --limit 5/s --limit-burst 5 -j ACCEPT
iptables -A INPUT -p tcp --tcp-flags RST RST -j DROP

# 12: Limit concurrent connections per IP
iptables -A INPUT -p tcp -m connlimit --connlimit-above 50 -j REJECT --reject-with tcp-reset

# 13: Limit new connections globally
iptables -A INPUT -p tcp -m conntrack --ctstate NEW -m limit --limit 100/s --limit-burst 50 -j ACCEPT
iptables -A INPUT -p tcp -m conntrack --ctstate NEW -j DROP

# 14: Chống LAND Attack
IP_RPI="10.10.16.4"
iptables -A INPUT -s $IP_RPI -d $IP_RPI -j DROP  

# 15: Port scanning protection
iptables -N port-scanning
iptables -A INPUT -j port-scanning
iptables -A port-scanning -p tcp --tcp-flags SYN,ACK,FIN,RST RST -m limit --limit 1/s --limit-burst 2 -j RETURN
iptables -A port-scanning -j DROP

# 16: Logging
iptables -A INPUT -m limit --limit 5/m -j LOG --log-prefix "IPTables-Dropped: " --log-level 4

ip6tables -A INPUT -i eth0 -s fe80::a26d:40be:1318:c596 -j DROP
ip6tables -A FORWARD -i eth0 -s fe80::a26d:40be:1318:c596 -j DROP

# 17: Hiển thị trạng thái
iptables -L -n -v

