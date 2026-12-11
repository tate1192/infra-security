#!/usr/bin/env bash
# Kabul kriterleri kontrolu. Cikis kodu = basarisiz kontrol sayisi.
# Kullanim: sudo bash verify.sh
set -uo pipefail
f=0
chk() { # chk "aciklama" kosul_komutu...
  local d=$1; shift
  if "$@" >/dev/null 2>&1; then printf 'PASS  %s\n' "$d"; else printf 'FAIL  %s\n' "$d"; f=$((f+1)); fi
}
chk "ufw aktif ve default deny"        bash -c 'ufw status verbose | grep -q "Status: active" && ufw status verbose | grep -q "Default: deny (incoming)"'
chk "10000/tcp kapali (eski Webmin)"     bash -c '! ufw status | grep -qE "^10000"'
chk "22 limitli veya kisitli"          bash -c 'ufw status | grep -qE "^22/tcp +(LIMIT|ALLOW +[0-9])"'
chk "ssh parola kapali"                bash -c 'sshd -T | grep -qi "^passwordauthentication no"'
chk "root parola kapali"               bash -c 'sshd -T | grep -qiE "^permitrootlogin (no|prohibit-password|without-password)"'
chk "nginx config gecerli"             nginx -t
chk "blocklist kurulu"                test -f /etc/nginx/snippets/blocklist.conf
chk "blocklist vhostlara include"       bash -c 'miss=$(grep -L "blocklist.conf" /etc/nginx/sites-enabled/* 2>/dev/null | grep -v 00-default-deny); [ -z "$miss" ] || { echo "eksik: $miss" >&2; exit 1; }'
chk "default-deny vhost aktif"          bash -c 'test -e /etc/nginx/sites-enabled/00-default-deny.conf && grep -q "return 444" /etc/nginx/sites-available/00-default-deny.conf'
chk "limit_req_zone aktif"              bash -c 'nginx -T | grep -qE "^[[:space:]]*limit_req_zone"'
chk "fail2ban calisiyor"               systemctl is-active fail2ban
chk "nginx-botsearch jail"             bash -c 'fail2ban-client status | grep -q nginx-botsearch'
chk "nginx-probe jail"                 bash -c 'fail2ban-client status | grep -q nginx-probe'
chk "sshd jail"                        bash -c 'fail2ban-client status | grep -qE "(^|[[:space:],]) *sshd"'
chk "recidive jail"                    bash -c 'fail2ban-client status | grep -q recidive'
chk "bantime >= 1 gun"                 bash -c 'python3 - <<EOF
import configparser,glob,sys
c=configparser.ConfigParser(strict=False,inline_comment_prefixes=None)
c.read(["/etc/fail2ban/jail.conf"])
for p in sorted(glob.glob("/etc/fail2ban/jail.d/*.conf"))+["/etc/fail2ban/jail.local"]:
    try: c.read([p])
    except Exception: pass
b=c.get("DEFAULT","bantime",fallback="10m")
sys.exit(0 if b.endswith(("d","w","mo","y")) else 1)
EOF'
# 00-default-deny default_server oldugu icin Host'suz istek 444 alir; gercek vhost
# adiyla sor, yoksa kontrol her zaman FAIL verir.
chk "nginx 80'de cevap veriyor"        bash -c 'host=$(grep -hE "^[[:space:]]*server_name[[:space:]]" /etc/nginx/sites-enabled/* 2>/dev/null | awk "{print \$2}" | tr -d ";" | grep -vE "^_$|^$" | head -1); code=$(curl -s -o /dev/null -m 5 -w "%{http_code}" -H "Host: ${host:-localhost}" http://127.0.0.1/ || true); case "$code" in 2*|3*) exit 0;; *) echo "http_code=$code host=${host:-yok}" >&2; exit 1;; esac'

echo "---"
[[ $f -eq 0 ]] && echo "TUM KONTROLLER GECTI" || echo "$f kontrol BASARISIZ"
exit $f
