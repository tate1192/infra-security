# Yeni Odoo kurulumu — güvenlik listesi

## Konfig

- [ ] Baz sürümler: Odoo 19+ ve işletim sistemi Ubuntu 24.04+ / Debian 13+.
      Altı bu listenin konusu değildir (17/18'e özgü `xmlrpc_*` gibi notlar
      yalnız "neden yok" açıklamasıdır).
- [ ] `odoo.conf` izni `640`, sahibi servis kullanıcısı (`stat -c '%a %U:%G'`)
- [ ] `admin_passwd` tahmin edilemez ve **repoda değil**
- [ ] `list_db = False`
- [ ] `dbfilter = ^<db>_.*$` (host bazlı ya da DB adı deseni)
- [ ] `http_interface = 127.0.0.1` + `http_port = <port>` (arayüz ile port ayrı seçenek;
      `http_port` içine "127.0.0.1:8069" yazılırsa Odoo açılmaz) ya da UFW'de tek IP'ye kısıtlı
- [ ] `proxy_mode = True` (nginx arkasında) + `X-Forwarded-Proto` başlığı geçiyor
- [ ] XML-RPC/JSON-RPC ayrı port değil: Odoo 19'da `xmlrpc_interface`/`xmlrpc_port`
      seçeneği yok (17/18'de `http_interface`/`http_port` alias'ıydı); RPC yüzeyi
      `http_interface` + ters proxy ile kısıtlanır
- [ ] `without_demo = True` (üretim DB'sinde demo veri yok)
- [ ] `data_dir` ayrı disk/bölüm; filestore yedek kapsamında

## PostgreSQL

- [ ] `listen_addresses = 'localhost'`, `port 5432` sadece 127.0.0.1
- [ ] `pg_hba.conf`: `host all all 127.0.0.1/32 scram-sha-256` dışında `trust`/`md5` satırı yok
- [ ] Odoo rolü süper kullanıcı değil: `select rolsuper from pg_roles where rolname='odoo'` → `f`
- [ ] DB oluşturma yetkisi yalnız gerekliyse (`createdb`) verilir

## Yüzey

- [ ] `ss -tlnp`: Odoo portu nerede dinliyor, UFW kuralı ile aynı mı
- [ ] Dışarıdan erişim testi: `curl -m 5 http://<ip>:<port>/web/login` → bağlantı yok
- [ ] `/web/database/manager` kapalı (`list_db=False` sonrası 404/redirect beklenir)
- [ ] nginx: TLS 1.2+, HSTS, `client_max_body_size` Odoo limitiyle aynı
- [ ] Odoo'da "Developer mode" üretimde kapalı; teknik kullanıcılar sınırlı

## Servis

- [ ] systemd unit `restart=always`, ayrı kullanıcı (`odoo`), `NoNewPrivileges=true`,
      `ProtectSystem=strict` + yazılabilir yollar (`data_dir`, `logs`)
- [ ] Log rotasyonu: `logrotate` ya da Odoo `logfile` boyut sınırı
- [ ] Cron worker'lar Odoo içinde; sistem cron'unda DB parolası yok

## Yedek / geri dönüş

- [ ] `pg_dump -Fc` + filestore, şifreli hedefe, günlük
- [ ] Geri yükleme provası yapıldı (başka bir DB adına restore → Odoo açılıyor mu)
- [ ] Yedekten geri dönme süresi yazıldı (dakika cinsinden)
