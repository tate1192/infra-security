# nginx + TLS (ters proxy)

## Yapı

```
internet :80/:443 → nginx → 127.0.0.1:<odoo portu>   (veya UFW ile tek IP'ye kısıtlı <port>)
```

Odoo'nun `proxy_mode = True` olması şart: olmadan `X-Forwarded-Proto` yok sayılır,
Odoo kendini http sanır ve üretilen linkler/çerezler bozulur.

## Site iskeleti (`/etc/nginx/sites-available/<site>.conf`)

```nginx
server {
    listen 80;
    server_name <domain>;

    # ACME http-01: bu location 301'den ÖNCE gelmeli, yoksa yenileme kırılır.
    location /.well-known/acme-challenge/ { root /var/www/certbot; }
    location / { return 301 https://$host$request_uri; }
}

server {
    listen 443 ssl;
    # HTTP/2 baz dağılıma göre değişir (`http2 on;` yalnız nginx >= 1.25.1'de var):
    # - Ubuntu 24.04 (nginx 1.24.0): bu satırı SİL, üstteki satırı
    #   `listen 443 ssl http2;` yap. Aksi halde `[emerg] unknown directive "http2"`.
    # - Debian 13 (nginx 1.26): bu satırı AÇ, `listen 443 ssl;` kalsın.
    # http2 on;
    server_name <domain>;

    server_tokens off;

    ssl_certificate     /etc/letsencrypt/live/<domain>/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/<domain>/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;

    # HSTS'i doğrudan 1 yıl + includeSubDomains ile başlatma; önce düşük max-age.
    add_header Strict-Transport-Security "max-age=300" always;
    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options SAMEORIGIN always;

    client_max_body_size 64m;          # Odoo ek/yükleme sınırı ile aynı olmalı
    proxy_read_timeout   1200s;        # uzun rapor/export; odoo.conf limit_time_real ile aynı
    proxy_send_timeout   1200s;

    location / {
        proxy_pass http://127.0.0.1:8069;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host  $host;
        proxy_redirect off;
    }

    # Odoo 19 bus sadece websocket ile çalışır (/websocket); polling yedeği yok.
    # Bu blok yoksa bildirim/chat/gerçek-zamanlı güncellemeler sessizce ölür.
    location /websocket {
        proxy_pass http://127.0.0.1:8069;
        proxy_http_version 1.1;
        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host       $host;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 1200s;
    }
}
```

`.well-known` dışındaki gizli yolları, bilinen tarama yollarını ve `.env`/`.sql`
gibi dosyaları 444'e çevirmek için ayrı bir snippet kullanılır (blocklist); o
snippet her `server{}` bloğuna include edilir ve ACME yolunu asla kapatmaz.

## Sertifika

```bash
certbot certonly --webroot -w /var/www/certbot -d <domain>   # vhost zaten elle yazıldıysa
certbot renew --dry-run                                      # yenileme provası
systemctl list-timers certbot.timer                          # otomatik yenileme
```

- 80 portu ACME için açık kalır; kapatılırsa `http-01` yenilemesi kırılır (DNS-01'e geçilir).
- `certbot --nginx` vhost'u kendi yazar/bozar: elle yazılmış 443 bloğu varsa
  `--webroot` tercih edilir. Yenileme sonrası reload `--deploy-hook`'a bağlı;
  hook yoksa `systemctl reload nginx` eklenir.

## Denetim

```bash
nginx -t                                  # config syntax
openssl s_client -connect <domain>:443 -servername <domain> </dev/null 2>/dev/null | openssl x509 -noout -dates
curl -sI https://<domain> | head -5        # HSTS/301 doğru mu
```

İçerideki Odoo portuna dışarıdan erişilemediğini ayrıca doğrula:
`curl -m 5 http://<sunucu-ip>:8069/web/login -o /dev/null -w '%{http_code}\n'` → bağlantı kurulmamalı.

## Tuzaklar

- `proxy_pass` ile `Host` başlığı geçmezse Odoo yanlış DB'ye düşer (`dbfilter` bunu yakalar).
- `client_max_body_size` düşükse büyük ek yüklemesi 413 verir; Odoo tarafındaki
  `web.max_file_size` ile birlikte ayarlanır.
- Uzun süren PDF/export isteği 504 ile düşerse `proxy_read_timeout` artırılır;
  Odoo tarafındaki `limit_time_real` ile tutarlı olmalı.
- nginx `root` olarak çalışır; `privkey.pem` izinleri 640 + `ssl-cert` grubu olmalı,
  world-readable bırakmak TLS anahtarını sunucudaki her kullanıcıya açar.
- **`add_header` mirası**: bir `location` içinde herhangi bir `add_header` yazıldığı
  an server seviyesindekiler (HSTS, nosniff, X-Frame-Options) o location'da
  düşer. Güvenlik başlıklarını `include` edilen tek bir snippet'te tut, her
  location'da tekrar kullan.
- HTTP/2 biçimi baz dağıtıma bağlıdır: `listen 443 ssl http2;` Ubuntu 24.04
  (nginx 1.24.0) için doğru biçimdir; Debian 13 (nginx 1.26, >= 1.25.1) için
  deprecated'tir, orada `listen 443 ssl;` + `http2 on;` kullanılır. Ters yönde
  tuzak daha serttir: `http2 on;` Ubuntu 24.04'teki 1.24'te hiç yoktur, `nginx -t`
  `unknown directive "http2"` ile patlar. İskelet bu yüzden satırı yorumlu veriyor;
  kurulumda dağıtımına göre birini seç.
- HSTS `includeSubDomains` + 1 yıl geri dönüşü zor bir karar: alt alan adları
  https değilse site kırılır. Önce `max-age=300` ile dene, sonra artır.
- `/web/login` için `limit_req` (nginx limit_req_zone) yoksa Odoo parola
  denemeleri yalnız uygulama katmanında yavaşlatılır; fail2ban sadece SSH'ı
  görüyorsa bu yol açık kalır.
