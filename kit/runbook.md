# Runbook — olay müdahale ve periyodik bakım

## A. "Şu IP saldırıyor" bildirimi geldi

1. Önce gerçekten bize mi vuruyor, doğrula (abuseipdb raporu başka sunucudan olabilir):

       grep -F "<IP>" /var/log/nginx/access.log /var/log/auth.log | tail -20
       grep -c "^<IP>" /var/log/nginx/access.log

   Hiç satır yoksa: savunma değişikliği GEREKMEZ. Aynı /16'dan gelen komşuları kontrol et:

       grep -oE "^91\.92\.[0-9]+\.[0-9]+" /var/log/nginx/access.log | sort | uniq -c | sort -rn | head

2. Log'da varsa, davranışı sınıflandır: path taraması mı, POST denemesi mi, 200 aldı mı?
   200 aldıysa içerik ifşa olmuş olabilir -> B bölümüne geç.

3. Kalıcı çözüm sırası: `scripts/blockip.sh <IP>` (anlık) -> fail2ban jail'inde
   kalıp var mı (yoksa `conf/fail2ban/filter.d/nginx-probe.conf`'a ekle) ->
   `/16` bloğu ısrarcıysa crowdsec/Cloudflare katmanı.

## B. Şüpheli erişim / olası sızma

1. Kanıt topla, silme: `tar czf /root/incident-$(date +%F).tgz /var/log/nginx /var/log/auth.log /var/log/fail2ban.log`
2. Webshell ara (son 7 günde değişen php/sh dosyaları):

       find /var/www /home -type f \( -name '*.php' -o -name '*.sh' \) -mtime -7 -printf '%TY-%Tm-%Td %p\n' | sort

3. Yeni kullanıcı / SSH anahtarı / cron:

       awk -F: '$3>=1000 && $3<65534 {print $1, $3, $7}' /etc/passwd
       grep -rn "authorized_keys\|no-agent-forwarding" /root/.ssh /home/*/.ssh 2>/dev/null
       crontab -l; ls -la /etc/cron.d /var/spool/cron/crontabs 2>/dev/null

4. Süreç ve ağ: `ss -tpn`, `ps auxf --sort=-%cpu | head -20`, `lsof -i -n -P | grep ESTAB`
5. Madencilik/relay belirtisi: yüksek CPU, 25/587 dışa bağlantı, `postfix` kuyruğu.
6. Karar: temizle -> parola/anahtar rotasyonu -> yedekten dön. Şüphe varsa VPS'i
   ağdan izole et (ufw default deny outgoing), sonra incele.

## C. Kilitlendim (SSH kapandı)

1. VPS panelinden VNC/konsol aç (planın 5. adımı bu yüzden en sonda).
2. `vi /etc/ssh/sshd_config` -> `PasswordAuthentication yes` geçici olarak aç,
   `systemctl restart ssh` (Ubuntu 24.04+ / Debian 13+ servis adi `ssh`).
3. `ssh-keygen -lf ~/.ssh/authorized_keys` çıktısını VPS'teki
   `/root/.ssh/authorized_keys` ile karşılaştır; izinler 700/600 olmalı.
4. Sorun `AllowUsers`/`Match` bloğu ise `sshd -T -C user=root,host=x,addr=1.2.3.4` ile test et.

## D. Kaza ile kendini banladın

    fail2ban-client set <jail> unbanip <IP>     # örn: nginx-probe
    ufw delete deny from <IP>                   # ufw kuralıysa

Kendi IP'ni `jail.local` içindeki `ignoreip` satırına ekle (apply.sh bunu korur).

## E. Periyodik bakım (kopyala-çalıştır)

    # haftalık
    fail2ban-client status | sed -n 's/.*Jail list:\s*//p'
    for j in $(fail2ban-client status | sed -n 's/.*Jail list:[[:space:]]*//p' | tr -d '\t' | tr ',' ' '); do
      echo "$j: $(fail2ban-client status $j | awk '/Currently banned/{print $NF}')"
    done
    apt-get -s upgrade | grep -c '^Inst'      # bekleyen paket sayısı
    for c in /etc/letsencrypt/live/*/fullchain.pem; do openssl x509 -enddate -noout -in "$c"; done

    # aylık: yedek geri yükleme tatbikatı (ayrı sunucuda veya /tmp'de)
    # yıllık: /etc/os-release + Ubuntu EOL takvimi karşılaştır
