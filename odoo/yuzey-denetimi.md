# Odoo yüzey denetimi — dışarıya ne açık

## Beklenen yüzey

| Servis | Dinlediği yer | Erişim |
|---|---|---|
| `<odoo>.service` (üretim DB) | `127.0.0.1:<port>` tercih edilir; `0.0.0.0` ise UFW'de tek IP | yönetici / ters proxy |
| Odoo test/demo instance'ları | `127.0.0.1:<port>` | yalnız localhost → SSH tüneli |
| PostgreSQL | `127.0.0.1:5432` | yalnız localhost |
| nginx / ters proxy | `0.0.0.0:80,443` | herkese açık |
| SSH | `0.0.0.0:22` (veya özel port) | herkese açık, key-only + fail2ban |

Kural: **Odoo portu internete `Anywhere` açılmaz.** Tercih sırası: (1) `127.0.0.1` + ters
proxy, (2) `127.0.0.1` + SSH tüneli, (3) `0.0.0.0` + UFW'de tek IP (en zayıf, yine de
`Anywhere`'den iyidir).

## Denetim komutları

```bash
# gerçekten dinleyenler
ss -tlnp | awk 'NR==1 || /LISTEN/'
# UFW ile çelişki var mı
ufw status verbose
# Odoo'nun kendi ayarları (parola satırı gizlenir)
grep -E '^(db_host|db_port|http_interface|http_port|list_db|dbfilter|proxy_mode|workers)' /opt/*/odoo.conf
sed -nE 's/^(admin_passwd|db_password)[[:space:]]*=.*/\1 = <redacted>/p' /opt/*/odoo.conf
# dosya izinleri
stat -c '%a %U:%G %n' /opt/*/odoo.conf
# DB yetkileri
sudo -u postgres psql -Atc "select rolname, rolsuper, rolcreatedb, rolcreaterole from pg_roles where rolcanlogin"
```

## Sık görülen açıklar / düzeltmeler

- `list_db = True` üretimde açık kalmış: DB adları dışarıya listelenir. `list_db = False`,
  erişim gerekiyorsa `dbfilter` ile host sabitlenir.
- Odoo portu `0.0.0.0` dinliyor ve koruma yalnız UFW kuralında → tek katman savunma.
  `http_interface = 127.0.0.1` ile portu localhost'a bağla, ters proxy/tünel kullan.
  (`http_port` yalnız port numarasıdır; "127.0.0.1:8069" yazılırsa Odoo açılmaz.)
- `admin_passwd` (master password) düz metin: dosya izni `640`, sahibi servis kullanıcısı.
  Repoya/nota yazılmaz.
- PostgreSQL `pg_hba.conf`: `local` satırları `peer`, `127.0.0.1/32` ve `::1/128`
  satırları `scram-sha-256` olmalı. `trust`/`md5` satırı, `0.0.0.0/0` ya da sunucunun
  kendi dış IP'sine izin veren `host` satırı varsa kaldırılır.
- Test/demo DB'leri üretim sunucusunda tutuluyorsa ayrı makineye taşınır: aynı Odoo
  kullanıcısıyla erişilen her DB, üretim verisine giden bir yoldur.
- `workers`/`max_cron_threads` ayarlanmamışsa tek süreç tüm istekleri taşır; ağır rapor
  isteği tüm sistemi kilitler (DoS yüzeyi).

## Yeni Odoo kurarken

1. `db_host = 127.0.0.1`, PostgreSQL `listen_addresses = 'localhost'`.
2. `odoo.conf` içinde `list_db = False`, `dbfilter` host'u sabitler.
3. `http_port` localhost'a bağlanır; erişim nginx ya da SSH tüneli.
4. UFW'de port **gerekmiyorsa açılmaz**; açılıyorsa `Anywhere` değil, tek IP.
5. Yedek: `pg_dump` şifreli hedefe + `data_dir` (filestore) ayrı; yedek dosyası repoya girmez.
