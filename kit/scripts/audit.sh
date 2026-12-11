#!/usr/bin/env bash
# VPS denetimi - SALT OKUNUR. Hicbir sey degistirmez.
# Kullanim: sudo bash audit.sh [--out rapor.md]
# Cikti: bolum bolum PASS / WARN / FAIL satirlari.
set -uo pipefail

OUT=""
if [[ ${1:-} == "--out" && -n ${2:-} ]]; then OUT=$2; exec > >(tee "$OUT") 2>&1; fi

say() { printf '\n=== %s ===\n' "$*"; }
ok()   { printf 'PASS  %s\n' "$*"; }
warn() { printf 'WARN  %s\n' "$*"; }
bad()  { printf 'FAIL  %s\n' "$*"; }

say HOST
hostnamectl 2>/dev/null | sed -n '1,6p' || { hostname; uname -a; }
. /etc/os-release 2>/dev/null && printf 'OS: %s %s (support: %s)\n' "$NAME" "$VERSION_ID" "${SUPPORT_URL:-?}"
uptime | tr -s ' '

say DINLEYEN PORTLAR
ss -tlnp 2>/dev/null | awk 'NR==1 || /LISTEN/'
PUB=$(ss -tlnH 2>/dev/null | awk '{print $4}' | grep -vE '^(127\.|\[::1\]|\[::ffff:127\.)' | grep -oE '[0-9]+$' | sort -un | tr '\n' ' ')
echo "Dinlenen (loopback haric) portlar: ${PUB:-yok}"

say FIREWALL
if command -v ufw >/dev/null; then
  ufw status verbose 2>/dev/null | sed -n '1,25p'
  ufw status 2>/dev/null | grep -q "Status: active" && ok "ufw aktif" || bad "ufw KAPALI"
  for p in 10000 3306 5432 6379 9200 11211; do
    ufw status 2>/dev/null | grep -q "^$p" && warn "port $p ufw'de acik (gerekiyorsa kisitla)"
  done
else warn "ufw yok (nftables/iptables kullaniyor olabilir)"; fi

say SSH
if command -v sshd >/dev/null; then
  T=$(sshd -T 2>/dev/null)
  grep -qi '^passwordauthentication no' <<<"$T" && ok "parola girisi kapali" || bad "PasswordAuthentication yes"
  grep -qi '^permitrootlogin no\|^permitrootlogin prohibit-password\|^permitrootlogin without-password' <<<"$T" && ok "root anahtarla" || warn "PermitRootLogin $(grep -i '^permitrootlogin' <<<"$T" | awk '{print $2}')"
  grep -iE '^(maxauthtries|logingracetime|port) ' <<<"$T"
fi
ls /etc/ssh/sshd_config.d/ 2>/dev/null && ok "sshd drop-in destekli" || warn "sshd_config.d yok -> baz disi sistem (Ubuntu <24.04 / Debian <13) ya da eksik Include"
for h in /root /home/*; do
  f="$h/.ssh/authorized_keys"; [[ -f $f ]] && printf '  %-40s %s anahtar  izin %s\n' "$f" "$(grep -c '^ssh-' "$f")" "$(stat -c %a "$f")"
done
awk -F: '$3>=1000 && $3<65534 {print "  kullanici: " $1}' /etc/passwd
grep -E '^(sudo|adm|www-data)' /etc/group | cut -d: -f1,4 | sed 's/^/  grup: /'

say FAIL2BAN
if command -v fail2ban-client >/dev/null; then
  fail2ban-client -V 2>/dev/null | head -1
  fail2ban-client status 2>/dev/null | sed -n '/Jail list/p'
  for j in $(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr -d '\t' | tr ',' ' '); do
    fail2ban-client status "$j" 2>/dev/null | awk -v j="$j" '/Currently banned|Total banned/{gsub(/^[|\t `-]+/,""); printf "  %-18s %s\n", j, $0}'
  done
  fail2ban-client status 2>/dev/null | grep -q nginx && ok "nginx jail aktif" || bad "nginx jail YOK (web taramasi banlanmiyor)"
  b=$(grep -hE '^\s*bantime' /etc/fail2ban/jail.local /etc/fail2ban/jail.d/*.conf 2>/dev/null | head -1 | awk '{print $NF}')
  echo "  etkin bantime: ${b:-varsayilan (10m)}"
else bad "fail2ban yok"; fi

say NGINX
if command -v nginx >/dev/null; then
  nginx -v 2>&1
  nginx -t 2>&1 | tail -2
  nginx -T 2>/dev/null | grep -cE '^\s*return 444' | sed 's/^/  444 kurali (aktif): /'
  nginx -T 2>/dev/null | grep -cE '^\s*limit_req_zone' | sed 's/^/  limit_req_zone (aktif): /'
  nginx -T 2>/dev/null | grep -cE '^\s*listen [^;]*default_server' | sed 's/^/  default_server (aktif): /'
  nginx -T 2>/dev/null | grep -cE '^\s*proxy_set_header X-Forwarded-For' | sed 's/^/  X-Forwarded-For: /'
  echo "  vhostlar:"; nginx -T 2>/dev/null | grep -h 'server_name' | tr -s ' ' | sort -u | sed 's/^/   /'
  for l in /var/log/nginx/access.log; do [[ -f $l ]] && printf '  %s: %s satir\n' "$l" "$(wc -l <"$l")"; done
  nginx -T 2>/dev/null | grep -qE '^\s*log_format' && { echo "  ozel log_format:"; nginx -T 2>/dev/null | grep -E '^\s*log_format' | head -3; } || echo "  log format: varsayilan combined (fail2ban uyumlu)"
else warn "nginx yok"; fi

say "TRAFIK (bugunun ilk 10 IP)"
LOG=/var/log/nginx/access.log
[[ -f $LOG ]] && zcat -f "$LOG" | awk '{print $1}' | sort | uniq -c | sort -rn | head -10
echo "  en cok 404 alan 10 IP:"
[[ -f $LOG ]] && awk '$9==404{print $1}' "$LOG" | sort | uniq -c | sort -rn | head -10
echo "  en cok istenen scan yollari:"
[[ -f $LOG ]] && awk '$9 ~ /^(400|403|404|444)$/ {print $7}' "$LOG" | cut -d'?' -f1 | sort | uniq -c | sort -rn | head -10
echo "  SSH basarisiz giris (bugun): $(grep -c 'Failed password' /var/log/auth.log 2>/dev/null || echo ?)"

say YAMA / EOL
if command -v apt-get >/dev/null; then
  n=$(apt-get -s upgrade 2>/dev/null | grep -c '^Inst')
  echo "  bekleyen paket: ${n:-?}"
  sec=$(apt-get -s upgrade 2>/dev/null | grep '^Inst' | grep -ci security)
  echo "  guvenlik guncellemesi: ${sec:-0}"
  [[ ${sec:-0} -gt 0 ]] && bad "$sec guvenlik paketi bekliyor" || ok "guvenlik paketi bekleyen yok"
  echo "  son apt list guncellemesi: $(stat -c %y /var/lib/apt/periodic/update-success-stamp 2>/dev/null || echo 'bilinmiyor')"
fi
# Baz: Ubuntu 24.04+ / Debian 13+ (bkz. ana README). Alti = destek disi, FAIL.
case "${ID:-}" in
  ubuntu)
    [ "$(printf '24.04\n%s\n' "${VERSION_ID:-0}" | sort -V | head -1)" != "24.04" ] \
      && bad "Ubuntu ${VERSION_ID:-?} baz alti (<24.04) - tasima borcu" \
      || ok "Ubuntu ${VERSION_ID:-?} baz surum (>=24.04)" ;;
  debian)
    maj=${VERSION_ID%%.*}
    if [ "${maj:-0}" -lt 13 ] 2>/dev/null; then
      bad "Debian ${VERSION_ID:-?} baz alti (<13) - tasima borcu"
    else
      ok "Debian ${VERSION_ID:-?} baz surum (>=13)"
    fi ;;
  *) warn "baz tanimi disinda dagitim: ${ID:-?} ${VERSION_ID:-?}" ;;
esac

say TLS / SERTIFIKA
for c in /etc/letsencrypt/live/*/fullchain.pem; do
  [[ -f $c ]] || continue
  d=$(openssl x509 -enddate -noout -in "$c" | cut -d= -f2)
  days=$(( ( $(date -d "$d" +%s) - $(date +%s) ) / 86400 ))
  [[ $days -lt 14 ]] && bad "$(dirname "$c") sona eriyor: $days gun" || ok "$(basename "$(dirname "$c")"): $days gun"
done
systemctl list-timers 2>/dev/null | grep -i certbot | sed 's/^/  /'

say YEDEK / DISK
df -h / /var 2>/dev/null | awk 'NR==1||/\//'
[[ -d /var/backups ]] && du -sh /var/backups 2>/dev/null
ls -lt /root/*.tar.gz /root/*.tgz /var/backups/*.gz 2>/dev/null | head -5
crontab -l 2>/dev/null | sed 's/^/  cron: /'
ls /etc/cron.d 2>/dev/null | sed 's/^/  cron.d: /'

say OZET
echo "Yukaridaki FAIL satirlari oncelik listesidir."
echo "Sonraki adim: scripts/apply.sh (dry-run) -> incele -> --apply"
