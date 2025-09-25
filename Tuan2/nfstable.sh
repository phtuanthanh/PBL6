#!/bin/bash
nft flush ruleset

nft add table inet filter

# Chain cho traffic đi vào máy
nft add chain inet filter input { type filter hook input priority 0 \; policy accept \; }

# Block IPv6 nguồn cụ thể
nft add rule inet filter input ip6 saddr fe80::a26d:40be:1318:c596 drop

# Block MAC cụ thể
nft add rule inet filter input ether saddr 2c:58:b9:8b:4c:6a drop

echo "[+] Rules applied successfully."
nft list ruleset

