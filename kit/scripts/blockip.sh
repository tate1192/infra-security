#!/usr/bin/env bash
# Hizli IP bloklama / kaldirma.
#   sudo bash blockip.sh <IP|CIDR> [--add|--remove]
# Ornek: sudo bash blockip.sh 91.92.47.0/24 --add
# Ban kalicidir (ufw + fail2ban); geri almak icin ayni komutu --remove ile calistir.
# Kanit once basilir (bu IP gercekten bize mi vuruyor?).
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "root gerekli"; exit 1; }
IP=${1:?kullanim: blockip.sh <IP|CIDR> [--add|--remove]}; shift || true
ACTION=--add
while [[ $# -gt 0 ]]; do case $1 in --add|--remove) ACTION=$1 ;; esac; shift; done

if [[ $ACTION == --add ]]; then
  echo "== kanit: $IP (nginx) =="
  grep -F -- "$IP " /var/log/nginx/access.log 2>/dev/null | tail -5 || echo "  (nginx access log'da yok)"
  echo "  toplam istek: $(grep -cF -- "$IP " /var/log/nginx/access.log 2>/dev/null || echo 0)"
  echo "== kanit: $IP (auth) =="
  grep -F -- "$IP " /var/log/auth.log 2>/dev/null | tail -3 || echo "  (auth.log'da yok)"

  echo "== ufw deny $IP =="
  ufw insert 1 deny from "$IP" comment "manual block $(date +%F)" || ufw deny from "$IP"
  for j in nginx-probe nginx-botsearch sshd; do
    fail2ban-client status "$j" >/dev/null 2>&1 && fail2ban-client set "$j" banip "$IP" >/dev/null 2>&1 && echo "  fail2ban[$j] ban: $IP"
  done
  echo "aktif kurallar:"; ufw status | grep -F -- "$IP"
else
  ufw delete deny from "$IP" || true
  for j in nginx-probe nginx-botsearch sshd; do
    fail2ban-client status "$j" >/dev/null 2>&1 && fail2ban-client set "$j" unbanip "$IP" >/dev/null 2>&1 && echo "  fail2ban[$j] unban: $IP"
  done
  echo "kaldirildi: $IP"
fi
