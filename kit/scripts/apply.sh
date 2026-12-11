#!/usr/bin/env bash
# Katmanli VPS sertlestirme uygulayicisi.
#
#   sudo bash apply.sh                      -> DRY-RUN: sadece ne yapacagini yazar
#   sudo bash apply.sh --apply              -> hepsini uygular
#   sudo bash apply.sh --apply --step nginx -> tek katman (firewall|nginx|fail2ban|ssh)
#   sudo bash apply.sh --admin-ip 88.x.x.x  -> YALNIZ fail2ban ignoreip (ufw kurali yazilmaz)
#   sudo bash apply.sh --admin-ip IP --app-port 8069 -> ek olarak port kisitli ufw kurali
#   sudo bash apply.sh --apply --login-path /web/login -> login-limit'i vhost'lara baglar (tekrarlanabilir)
#
# Dosya donusumleri conf/tools/harden_fs.py icinde (idempotent, --root ile test edilebilir).
# Ayni donusumleri once kopya uzerinde gormek icin: sudo bash rehearse.sh
# Yedek: /root/vps-hardening-<tarih>/   Geri alma: yedekten kopyala + reload
set -Eeuo pipefail

MODE=dry
STEP=all
ADMIN_IP=""
APP_PORT=""
LOGIN_PATHS=()
while [[ $# -gt 0 ]]; do
  case $1 in
    --apply) MODE=apply ;;
    --dry-run) MODE=dry ;;
    --step) STEP=${2:?}; shift ;;
    --admin-ip) ADMIN_IP=${2:?}; shift ;;
    --app-port) APP_PORT=${2:?}; shift ;;
    --login-path) [[ ${2:-} == /* ]] || { echo "--login-path / ile baslamali: ${2:-}"; exit 2; }; LOGIN_PATHS+=("$2"); shift ;;
    -h|--help) sed -n '2,/^set -Eeuo pipefail/p' "$0" | sed '$d'; exit 0 ;;
    *) echo "bilinmeyen arg: $1"; exit 2 ;;
  esac; shift
done
case $STEP in all|firewall|nginx|fail2ban|ssh) ;; *) echo "gecersiz --step"; exit 2 ;; esac
[[ $EUID -eq 0 ]] || { echo "root gerekli (sudo)"; exit 1; }

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CONF=$(cd "$HERE/../conf" && pwd)
TOOL=$CONF/tools/harden_fs.py
BACKUP=/root/vps-hardening-$(date +%Y%m%d-%H%M%S)

# Fail fast: `set -e` only works if the helpers do not swallow errors. A plain
# `[[ $MODE == apply ]] && cmd` would also abort the dry-run (the test returns 1).
run()     { printf '  + %s\n' "$*"; if [[ $MODE == apply ]]; then "$@"; fi; }
py()      { printf '  + harden_fs.py %s\n' "$*"; if [[ $MODE == apply ]]; then python3 "$TOOL" "$@"; fi; }
write()   { printf '  > %s  <- %s\n' "$1" "$(basename "$2")"; if [[ $MODE == apply ]]; then install -m 644 "$2" "$1"; fi; }
banner()  { printf '\n### %s\n' "$*"; }

# Gercek SSH portunu oku: 22 varsayip yanlis portu acmak = oturumu kesmek.
# NOT: burada `awk ... {print $2; exit}` KULLANILMAZ. `set -o pipefail` + erken
# cikan tuketici = sshd SIGPIPE (rc=141) alir ve `set -e` betigi ilk satirda,
# hicbir sey yazdirmadan oldurur. END blogu tum ciktiyi okur, SIGPIPE olmaz.
SSH_PORT=$(sshd -T 2>/dev/null | awk '/^port /{p=$2} END{if (p != "") print p}')
SSH_PORT=${SSH_PORT:-22}

if [[ $MODE == apply ]]; then
  mkdir -p "$BACKUP"
  cp -a /etc/nginx "$BACKUP/" 2>/dev/null || true
  cp -a /etc/fail2ban "$BACKUP/" 2>/dev/null || true
  cp -a /etc/ssh/sshd_config "$BACKUP/" 2>/dev/null || true
  ufw status numbered > "$BACKUP/ufw-before.txt" 2>/dev/null || true
  echo "yedek: $BACKUP"
else
  echo "*** DRY-RUN (uygulamak icin --apply) ***"
fi

# ---------------------------------------------------------------- firewall
do_firewall() {
  banner "L1 firewall (ufw)"
  if [[ $SSH_PORT != 22 ]]; then
    echo "  = sshd portu $SSH_PORT (sshd -T); once bu portu aciyoruz"
  fi
  run ufw default deny incoming
  run ufw default allow outgoing
  run ufw allow 80/tcp
  run ufw allow 443/tcp
  run ufw limit "$SSH_PORT"/tcp
  # 10000/tcp (Webmin) eski bir referans sunucudan kalan kural; yeni kurulumda
  # yoksa hicbir sey yapmaz. Baska bir panel portu aciksa elle kapatilir.
  ufw status | grep -qE '^10000' && run ufw delete allow 10000/tcp
  # --admin-ip TEK BASINA ufw kurali YAZMAZ: yalniz fail2ban ignoreip'e girer.
  # Sabit IP + port varsa scoped kural eklenir; IP dinamikse per-IP kural anlamsiz
  # (bkz. vps/ufw.md), erisim SSH tuneli ya da ters proxy ile verilir.
  if [[ -n $ADMIN_IP && -n $APP_PORT ]]; then
    run ufw allow from "$ADMIN_IP" to any port "$APP_PORT" proto tcp
  elif [[ -n $ADMIN_IP ]]; then
    echo "  = --admin-ip $ADMIN_IP yalniz fail2ban ignoreip icin kullanildi; ufw kurali yazilmadi"
    echo "    (port kisitli kural istiyorsan: --admin-ip $ADMIN_IP --app-port <port>)"
  fi
  run ufw --force enable
  if [[ $MODE == apply ]]; then echo; ufw status verbose | sed -n '1,20p'; fi
}

# ------------------------------------------------------------------- nginx
do_nginx() {
  banner "L3 nginx (blocklist + default-deny + limit_req)"
  # mkdir dry-run'da da calisirsa "hicbir seye dokunma" sozu bozulur; yalniz apply'da.
  if [[ $MODE == apply ]]; then mkdir -p /etc/nginx/snippets /etc/nginx/conf.d; fi
  write /etc/nginx/conf.d/00-limits.conf              "$CONF/nginx/conf.d/00-limits.conf"
  write /etc/nginx/snippets/blocklist.conf            "$CONF/nginx/snippets/blocklist.conf"
  write /etc/nginx/snippets/login-limit.conf          "$CONF/nginx/snippets/login-limit.conf"
  write /etc/nginx/sites-available/00-default-deny.conf "$CONF/nginx/sites-available/00-default-deny.conf"
  printf '  > sites-enabled/00-default-deny.conf (symlink)\n'
  [[ $MODE == apply ]] && ln -sfn /etc/nginx/sites-available/00-default-deny.conf /etc/nginx/sites-enabled/00-default-deny.conf

  if [[ $MODE == apply && ! -f /etc/ssl/certs/ssl-cert-snakeoil.pem ]]; then
    echo "  ! snakeoil sertifikasi yok -> 443 default_server devre disi (apt-get install -y ssl-cert)"
    sed -i 's/^\([[:space:]]*listen .*443 ssl default_server;\)/#\1/' /etc/nginx/sites-available/00-default-deny.conf
  fi

  py default-server-strip --root /
  py stock-default-disable --root /
  py blocklist-include --root /
  # Login limiti opt-in: --login-path verilmezse hicbir vhost'a dokunulmaz.
  # Verilirse (Odoo'da /web/login) exact blok ya doldurulur ya location / govdesi
  # kopyalanarak olusturulur (ciplak exact blok proxy_pass'i golgeler, login 404 olur).
  for lp in "${LOGIN_PATHS[@]+"${LOGIN_PATHS[@]}"}"; do
    py login-limit-include --root / --path "$lp"
  done

  echo "  + nginx -t"
  if [[ $MODE == apply ]]; then
    if nginx -t; then systemctl reload nginx; echo "  + nginx reload OK"
    else echo "  ! nginx -t BASARISIZ -> geri al: cp -a $BACKUP/nginx/* /etc/nginx/ && nginx -t"; return 1; fi
  fi
}

# ---------------------------------------------------------------- fail2ban
do_fail2ban() {
  banner "L4 fail2ban (nginx jails + recidive + uzun bantime)"
  write /etc/fail2ban/filter.d/nginx-probe.conf "$CONF/fail2ban/filter.d/nginx-probe.conf"
  if [[ ! -f /etc/fail2ban/jail.local ]]; then
    printf '  > /etc/fail2ban/jail.local olusturuluyor\n'
    [[ $MODE == apply ]] && { touch /etc/fail2ban/jail.local; chmod 644 /etc/fail2ban/jail.local; }
  fi
  py fail2ban-defaults --file /etc/fail2ban/jail.local ${ADMIN_IP:+--admin-ip "$ADMIN_IP"}
  py fail2ban-append --jail-local /etc/fail2ban/jail.local --file "$CONF/fail2ban/jail.local.append"
  # recidive, fail2ban'in kendi log dosyasini okur. logtarget SYSLOG/journal ise
  # dosya bossa jail sessizce olu kalir -> fail2ban.local [Definition]'a dosyayi sabitle.
  # (Geri alma: $BACKUP/fail2ban altindaki eski fail2ban.local/fail2ban.conf.)
  py fail2ban-log-file --file /etc/fail2ban/fail2ban.local

  echo "  + fail2ban-client -t && restart"
  if [[ $MODE == apply ]]; then
    fail2ban-client -t || { echo "  ! konfig hatasi -> $BACKUP/fail2ban ile karsilastir"; return 1; }
    systemctl restart fail2ban; sleep 2
    fail2ban-client status | sed -n '/Jail list/p'
  fi
}

# --------------------------------------------------------------------- ssh
do_ssh() {
  banner "L2 SSH (parola kapali, root anahtarla)"
  # Root'un yaninda sudo kullanicisinin anahtari da sayilir; satir
  # "command=...,no-pty ssh-ed25519 AAA..." gibi secenekle baslayabilir.
  KEYS=""
  for f in /root/.ssh/authorized_keys ${SUDO_USER:+/home/$SUDO_USER/.ssh/authorized_keys}; do
    [[ -f $f ]] || continue
    if grep -qE '(^|[[:space:]])ssh-(rsa|ed25519|dss|ecdsa)[[:space:]]' "$f"; then KEYS=$f; break; fi
  done
  if [[ -z $KEYS ]]; then
    echo "  ! /root/.ssh veya sudo kullanicisinin authorized_keys'inde anahtar YOK ->"
    echo "    parolayi kapatmak oturumu keser. ATLANDI."
    return 1
  fi
  echo "  = $KEYS icinde $(grep -cE '(^|[[:space:]])ssh-(rsa|ed25519|dss|ecdsa)[[:space:]]' "$KEYS") anahtar bulundu"
  if grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d' /etc/ssh/sshd_config; then
    # 00-: sshd ilk degeri kullanir; 50-cloud-init.conf (bulut imajlarinda yaygin)
    # "PasswordAuthentication yes" yaziyorsa 99- ile kurulan dosya ezilir.
    write /etc/ssh/sshd_config.d/00-hardening.conf "$CONF/sshd/00-hardening.conf"
  else
    echo "  = Include yok (baz disi sistem) -> legacy fallback: sshd_config dogrudan duzenlenir"
    py sshd-apply --file "$CONF/sshd/00-hardening.conf" --target /etc/ssh/sshd_config
  fi
  echo "  + sshd -t && systemctl reload ssh"
  if [[ $MODE == apply ]]; then
    sshd -t || { echo "  ! sshd -t BASARISIZ -> cp -a $BACKUP/sshd_config /etc/ssh/sshd_config"; return 1; }
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || systemctl restart ssh
    sshd -T | grep -Ei '^(passwordauthentication|permitrootlogin|maxauthtries|allowtcpforwarding)'
    # Etkin config'i assert et: config dosyasina yazmak yetmiyor, drop-in ezilebiliyor.
    if ! sshd -T | grep -qi '^passwordauthentication no'; then
      echo "  ! ETKIN CONFIG PAROLA KABUL EDIYOR - drop-in ezildi (50-cloud-init.conf?)"
      echo "    /etc/ssh/sshd_config.d/ altindaki dosyalari ve 'sshd -T' ciktisini kontrol et."
      return 1
    fi
    if ! sshd -T | grep -qiE '^permitrootlogin (no|prohibit-password|without-password)'; then
      echo "  ! ETKIN CONFIG root parolasina izin veriyor (permitrootlogin)"; return 1
    fi
    echo "  ! BU OTURUMU KAPATMA; once yeni terminalde anahtarli giris test et."
  fi
}

case $STEP in
  all)      do_firewall; do_nginx; do_fail2ban; do_ssh ;;
  firewall) do_firewall ;;
  nginx)    do_nginx ;;
  fail2ban) do_fail2ban ;;
  ssh)      do_ssh ;;
esac

banner "SONUC"
if [[ $MODE == apply ]]; then
  bash "$HERE/verify.sh" || true
  echo "yedek: $BACKUP"
else
  echo "dry-run bitti. Once kuru prova: sudo bash $HERE/rehearse.sh"
  echo "uygulamak icin: sudo bash $0 --apply [--admin-ip <senin-ip>]"
fi
