#!/usr/bin/env bash
# KURU PROVA: /etc/nginx ve /etc/fail2ban kopyasi uzerinde tum dosya donusumlerini
# calistirir, production'a HICBIR SEY yazmaz. Farklari gosterir.
#
#   sudo bash rehearse.sh            -> kopya olustur, donusumleri uygula, diff bas
#   sudo bash rehearse.sh --clean    -> eski prova dizinlerini sil
set -Eeuo pipefail
[[ ${1:-} == "--clean" ]] && { rm -rf /tmp/vps-rehearse.*; echo "temizlendi"; exit 0; }
[[ $EUID -eq 0 ]] || { echo "root gerekli (kopyalar 0600 dosyalar iceriyor)"; exit 1; }

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CONF=$(cd "$HERE/../conf" && pwd)
TOOL=$CONF/tools/harden_fs.py
W=$(mktemp -d /tmp/vps-rehearse.XXXXXX)
ROOT=$W/root
mkdir -p "$ROOT/etc"
cp -aL /etc/nginx    "$ROOT/etc/nginx"
cp -aL /etc/fail2ban "$ROOT/etc/fail2ban" 2>/dev/null || { mkdir -p "$ROOT/etc/fail2ban"; }
cp -a  /etc/ssh/sshd_config "$ROOT/etc/sshd_config"
echo "prova dizini: $ROOT"

echo; echo "=== donusumler ==="
python3 "$TOOL" default-server-strip --root "$ROOT"
python3 "$TOOL" stock-default-disable --root "$ROOT"
python3 "$TOOL" blocklist-include   --root "$ROOT"
python3 "$TOOL" fail2ban-defaults   --file "$ROOT/etc/fail2ban/jail.local"
python3 "$TOOL" fail2ban-append     --jail-local "$ROOT/etc/fail2ban/jail.local" --file "$CONF/fail2ban/jail.local.append"
python3 "$TOOL" sshd-apply          --file "$CONF/sshd/00-hardening.conf" --target "$ROOT/etc/sshd_config"

echo; echo "=== fail2ban konfig testi (kopya uzerinde) ==="
mkdir -p "$ROOT/etc/fail2ban/filter.d"
cp "$CONF"/fail2ban/filter.d/nginx-probe.conf "$ROOT/etc/fail2ban/filter.d/"
fail2ban-client -c "$ROOT/etc/fail2ban" -t 2>&1 | tail -3
echo "--- nginx-probe filtresi gercek access log'a karsi ---"
fail2ban-regex /var/log/nginx/access.log "$CONF/fail2ban/filter.d/nginx-probe.conf" 2>&1 \
  | grep -E "^Lines:|regular expression" || echo "  (log okunamadi)"

echo; echo "=== farklar (sadece ilk satirlar) ==="
diff -ru /etc/nginx    "$ROOT/etc/nginx"    2>/dev/null | grep -E '^(---|\+\+\+|[+-][^+-])' | head -60 || true
echo "--- fail2ban/jail.local"
diff -u /etc/fail2ban/jail.local "$ROOT/etc/fail2ban/jail.local" 2>/dev/null | head -40 || true
echo "--- sshd_config"
diff -u /etc/ssh/sshd_config "$ROOT/etc/sshd_config" | head -40 || true

echo; echo "=== nginx -t (izole prefix: gercek vhost metni ile sozdizimi dogrulamasi) ==="
P=$W/nginx
mkdir -p "$P/sites-enabled" "$P/snippets" "$P/conf.d" "$P/logs"
cp "$ROOT"/etc/nginx/sites-enabled/* "$P/sites-enabled/" 2>/dev/null || true
cp "$ROOT"/etc/nginx/snippets/*     "$P/snippets/"      2>/dev/null || true
cp "$ROOT"/etc/nginx/conf.d/*       "$P/conf.d/"        2>/dev/null || true
# yeni dosyalar (blocklist, limits) production'da apply.sh kurar; provada da ekle
cp "$CONF"/nginx/snippets/*.conf    "$P/snippets/"      2>/dev/null || true
cp "$CONF"/nginx/conf.d/*.conf      "$P/conf.d/"        2>/dev/null || true
# stok include dosyalari prefix'e (fastcgi.conf vb. prefix-goreli include edilir)
cp /etc/nginx/fastcgi.conf /etc/nginx/fastcgi_params /etc/nginx/uwsgi_params \
   /etc/nginx/scgi_params /etc/nginx/koi-utf /etc/nginx/koi-win /etc/nginx/win-utf "$P/" 2>/dev/null || true
# production log yollarina dokunmamak icin access_log satirlarini temizle
sed -i 's|^[[:space:]]*access_log .*|    # access_log stripped for rehearsal|' "$P"/sites-enabled/* 2>/dev/null || true
cat > "$P/nginx.conf" <<EOF
worker_processes 1;
error_log $P/logs/error.log warn;
pid $P/logs/nginx.pid;
events { worker_connections 128; }
http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    access_log off;
    include $P/conf.d/*.conf;
    include $P/sites-enabled/*;
}
EOF
if nginx -t -p "$P" -c "$P/nginx.conf" 2>&1 | tail -5; then :; fi
echo; echo "=== duman testi: blocklist gercekten 444 veriyor mu (127.0.0.1:18080) ==="
mkdir -p "$P/www"
echo OK > "$P/www/index.html"
cat > "$P/smoke.conf" <<EOF
worker_processes 1;
error_log $P/logs/smoke-error.log warn;
pid $P/logs/smoke.pid;
events { worker_connections 64; }
http {
    include /etc/nginx/mime.types;
    access_log off;
    client_body_temp_path $P/logs/body;
    proxy_temp_path $P/logs/proxy;
    fastcgi_temp_path $P/logs/fastcgi;
    uwsgi_temp_path $P/logs/uwsgi;
    scgi_temp_path $P/logs/scgi;
    server {
        listen 127.0.0.1:18080;
        server_name smoke.local;
        root $P/www;
        include $P/snippets/blocklist.conf;
        location / { try_files \$uri \$uri/ =404; }
    }
}
EOF
# nginx worker www-data olarak calisir; mktemp dizini 0700 oldugu icin izin ver
chmod 755 "$W" "$P"
chmod -R a+rX "$P/www" "$P/snippets"
nginx -p "$P" -c "$P/smoke.conf" 2>"$P/logs/smoke-start.err" && sleep 1
chk() {
  code=$(curl -s -o /dev/null -w '%{http_code}' -m 3 "http://127.0.0.1:18080$1" 2>/dev/null || true)
  [[ $code == 000 || -z $code ]] && code=CLOSED
  printf '  %-28s -> %s  (beklenen %s)\n' "$1" "$code" "$2"
}
chk /                                  200
chk /index.html                        200
chk /.env                              CLOSED
chk /boaform/admin/formLogin           CLOSED
chk /wp-login.php                      CLOSED
chk /xmlrpc.php                        CLOSED
chk /.git/config                       CLOSED
chk "/.env?x=1"                        CLOSED
chk /.well-known/acme-challenge/test   404
chk /favicon.ico                       404
nginx -p "$P" -c "$P/smoke.conf" -s stop 2>/dev/null || true
echo "  (CLOSED = 444, nginx baglantiyi cevapsiz kapatti)"

echo; echo "Incele: diff -ru /etc/nginx $ROOT/etc/nginx | less"
echo "Temizle: bash $HERE/rehearse.sh --clean"
