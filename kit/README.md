# VPS Güvenlik Planı

Tek bir VPS'i (Ubuntu 24.04+ / Debian 13+, nginx, fail2ban, ufw) fırsatçı bot
trafiğine ve kimlik bilgisi hırsızlığına karşı sertleştirmek için katmanlı plan.
Odoo proxy'si arkasındaki kurulumlar için ek notlar sonda (Odoo 19+).

Yazıldığı tarih: 2026-12-10. Tehdit modeli §1'deki loglar tarihsel referans
ölçümdür: tek bir eski üretim sunucusu (Ubuntu 18.04.6, nginx 1.14.0,
fail2ban 0.10.2; sunucu kimliği bu repoda yok). O dönemki tuzakların bir kısmı
(§5) baz dışı sürümlere özgüdür ve orada "tarihi not" olarak işaretlidir;
desteklenen hedefler Ubuntu 24.04+ / Debian 13+ ve Odoo 19+'dur.

## 1. Tehdit modeli (gerçek loglardan)

Bu sunuculara gelen trafik üç sınıfa ayrılıyor; üçü de farklı savunma ister:

| Sınıf | Örnek (log kanıtı) | Ne arıyor | Savunma |
|---|---|---|---|
| Kimlik bilgisi hasadı | 91.92.47.27 / 91.92.47.134: `GET /.env`, `/cgi-bin/.env`, `/mailgun/sendemail`, `POST /boaform/admin/formLogin` | .env, secret, git, router paneli | nginx'te 444 + nginx-probe jail |
| SSH brute-force | 219.622 başarısız giriş, 21.510 ban (33 gün) | root parolası | key-only SSH + long bantime + recidive |
| Kaynak taraması / flood | 91.92.40.12: 20 x `GET /`; 123 x `/boaform/...` | canlı hedef, zafiyetli eklenti | limit_req + botsearch jail + edge (Cloudflare/CrowdSec) |

Kritik gözlem: saldırgan tek IP değil filo kullanıyor. Aynı gün 91.92.40.78/.79/.80/.81
(178–194 istek), 91.92.40.12, 91.92.47.134 görüldü. Tek IP'yi ufw'ye yazmak
kozmetik; kalıcı çözüm kalıp eşleştirme + paylaşılan istihbarat (CrowdSec/Cloudflare).

Saldırganın hedefi kripto madencilik, webshell ve mail relay (spam) kazanmak.
Bu yüzden "siteyi kırmak" değil, "erişim kazanmak" odaklıdırlar: yama + erişim
kısıtı en yüksek getirili iki iş.

## 2. Katman modeli

L0 Envanter ve görünürlük — ne dinliyor, ne açık, ne eski?
L1 Firewall (ufw/nftables) — sadece 80/443/22, 22 rate-limitli
L2 SSH sertleştirme — parola kapalı, root anahtarla
L3 Uygulama katmanı (nginx) — bilinmeyen Host 444, tarama kalıbı 444, rate-limit
L4 Otomatik ban (fail2ban) — nginx logları dahil, uzun bantime, recidive
L5 Paylaşılan istihbarat (CrowdSec / Cloudflare WAF) — rotasyonlu IP filosunu ilk istekte kes
L6 Yaşam döngüsü — yama, EOL taşıma, yedek, izleme, olay müdahalesi

Sıra önemli: L5/L6 olmadan da L0–L4 tek başına trafiğin %95'ini keser.
L5'i L1–L4 kurulmadan tek başına kurmak, nginx bouncer'ı olmayan bir kurulumda işe yaramaz.

## 3. Uygulama sırası ve kabul kriterleri

| # | Adım | Süre | Risk | Kabul kriteri (verify.sh) |
|---|---|---|---|---|
| 1 | L0 denetim: `scripts/audit.sh` | 2 dk | yok (salt-okunur) | Rapor üretildi, açık portlar listelendi |
| 2 | L1 firewall | 5 dk | düşük | ufw default deny; 10000 (eski Webmin) kapalı; SSH portu limitli |
| 3 | L3 nginx blocklist + default-deny | 10 dk | orta (`nginx -t`) | `nginx -T` içinde `return 444` var, site hâlâ 200 |
| 4 | L4 fail2ban jails | 10 dk | düşük | Jail list: sshd, nginx-botsearch, nginx-probe, recidive |
| 5 | L2 SSH key-only | 10 dk | **yüksek** (kilitlenme) | `sshd -T`: passwordauthentication no |
| 6 | L5 CrowdSec veya Cloudflare | 1 saat | orta | Bouncer kararı düşüyor / WAF logu akıyor |
| 7 | L6 EOL taşıma + izleme | planlı iş | yüksek | OS destekli sürüm, yedek testi geçti |

Adım 5'i en sona bırakmanın nedeni: yanlış yapılandırma oturumu keser ve
düzeltmek için konsol (VPS paneli) gerekir. Önce `ssh -o PubkeyAuthentication=yes`
ile anahtar girişinin çalıştığını doğrula, ikinci bir terminal açık tut.

## 4. Dosya haritası

    README.md                     bu plan
    runbook.md                    olay müdahale + periyodik bakım
    conf/sshd/00-hardening.conf   sshd sertleştirme drop-in'i (baz: 00- öneki,
                                  50-cloud-init.conf'u ezmemek için; Include yoksa legacy fallback)
    conf/fail2ban/jail.local.append   eklenecek jail tanımları (DEFAULT'a dokunmaz)
    conf/fail2ban/filter.d/nginx-probe.conf   tarama kalıbı filtresi
    conf/nginx/conf.d/00-limits.conf          limit_req_zone tanımları
    conf/nginx/snippets/blocklist.conf        scanner path -> 444
    conf/nginx/sites-available/00-default-deny.conf   bilinmeyen Host -> 444
    conf/tools/harden_fs.py       dosya dönüşümleri (idempotent, --root ile test edilebilir;
                                  login-limit-include ve fail2ban-log-file dahil)
    conf/tools/test_harden_fs.py  dönüşümlerin regresyon testleri (stdlib unittest)
    scripts/audit.sh              salt-okunur denetim raporu
    scripts/apply.sh              katmanlı uygulama (varsayılan dry-run)
    scripts/rehearse.sh           kuru prova: kopya üzerinde dönüşüm + nginx -t + duman testi
    scripts/verify.sh             kabul kriterleri kontrolü
    scripts/blockip.sh            elle hızlı ban / kaldır

Akış: `audit.sh` (ne var?) → `rehearse.sh` (ne değişecek, kırılır mı?) →
`apply.sh` dry-run → `apply.sh --apply` → `verify.sh` (oldu mu?).

Login limiti varsayılan olarak **bağlanmaz**: snippet kurulur, ama vhost'lara
`location = <yol>` bloğunu yalnız açıkça istersen eklersin —
`apply.sh --apply --login-path /web/login` (Odoo; PHP için `/wp-login.php`).
Bağlantı iki şekilde olur: exact `location = <yol>` zaten varsa include içine
yazılır; yalnız `location /` varsa `proxy_pass` gövdesi kopyalanarak exact blok
oluşturulur (yalnız limit içeren çıplak blok `location /`'i gölgeler, login'i
404 yapar). İkisi de yoksa vhost atlanır ve raporlanır.

## 4.1 Bu plan nasıl doğrulandı (gerçek çıktılar)

Referans sunucuda (18 vhost, 662 satır bugünkü access log) kuru prova:

    default_server kaldirildi: default
    blocklist include eklendi: 18 vhost (CRLF dosyalar dahil)
    jail guncellendi: nginx-botsearch, nginx-limit-req, recidive / eklendi: nginx-probe
    fail2ban konfig testi: OK
    nginx-probe filtresi: 662 satırın 139'u eşleşti (0 yanlış pozitif: 200 dönen yol yok)
    nginx -t (dönüştürülmüş gerçek vhost'lar): syntax ok
    duman testi (127.0.0.1:18080): / → 200, /index.html → 200,
      /.env, /boaform/..., /wp-login.php, /xmlrpc.php, /.git/config, /.env?x=1 → CLOSED (444),
      /.well-known/acme-challenge/test → 404 (bloklanmıyor)
    ikinci geçiş: "değişiklik yok" (idempotent)

## 5. Tuzaklar (bu planı yazarken doğrulananlar)

- **fail2ban okuma sırası**: `jail.conf` -> `jail.d/*.conf` -> `jail.local`
  (`jail.d/*.local` en son). `jail.local` geç okunur, yani `jail.d/` içine
  yazdığın `bantime` EZİLİR. Bu yüzden `[DEFAULT]` değişiklikleri `jail.local`
  içinde yapılmalı (`apply.sh` bunu idempotent şekilde yapar). Ayrıca aynı
  dosyada ikinci bir `[DEFAULT]` bölümü configparser hatası verir — append
  dosyası sadece jail içerir.
- **Baz sürümlerde `sshd_config.d/` her zaman vardır** (Ubuntu 24.04+ /
  Debian 13+, OpenSSH 9.x). Tarihi not: 18.04'te drop-in yoktu ve dosya
  sessizce yok sayılırdı; o yüzden `sshd -T` ile etkin değeri doğrulama hâlâ
  şart ve `apply.sh`'ta Include yoksa devreye giren legacy fallback yolu
  yalnız baz dışı sistemler içindir (destek iddiası yok).
- **Drop-in adı `00-` ile başlar**: sshd ilk bulduğu değeri kullanır, drop-in'ler
  alfabetik okunur. Bulut imajlarındaki `50-cloud-init.conf` (`PasswordAuthentication yes`)
  `99-` ile kurulan dosyayı ezer; sertleştirme yazılmış görünür ama etkin olmaz.
  `apply.sh` bu yüzden hem `00-hardening.conf` kurar hem de sonunda `sshd -T`
  üzerinden `passwordauthentication no` assert eder.
- **`AllowTcpForwarding local`**: dokümanların erişim modeli (`ssh -N -L`) buna
  dayanır; `no` yazılırsa tünel `administratively prohibited` ile düşer. Dinamik
  (-D) ve ters (-R) tunel yine kapalı kalır.
- **`default_server` tek olabilir**: yeni 00-default-deny vhost'u eklemeden önce
  eski `sites-available/default` içindeki `default_server` kaldırılmalı, yoksa
  nginx "conflicting server name" / "duplicate default server" uyarır.
- **`location` bloğu `http{}` seviyesine konamaz**; blocklist'i her vhost'un
  `server{}` bloğuna include etmek gerekir (`apply.sh` yapar).
- **`.well-known/acme-challenge` asla 444'lenmemeli**, yoksa certbot yenilemesi kırılır.
  443 için default_server'da sertifika şart (snakeoil yeterli, sadece handshake için).
- **nginx access log'u `combined` formatında olmalı** ki fail2ban `<HOST> ... "GET /path HTTP/1.1" 404`
  kalıbı eşleşsin. Özel `log_format` kullanan vhost'ta jail sessizce hiçbir şey yakalamaz.
- **`jail.local` içindeki `# [DEFAULT]` yorum satırı tuzağı**: `"".partition("[DEFAULT]")`
  yorumdaki örneği yakalar, anahtarlar `[INCLUDES]`'in üstüne düşer ve fail2ban
  "File contains no section headers" ile açılmaz. Bölüm başlığı `^\[DEFAULT\]$`
  ile aranmalı (harden_fs.py böyle yapar; `fail2ban-client -c <dir> -t` ile doğrulandı).
- **Stok `jail.local` bu jail'leri zaten (kapalı halde) içerir**; "başlık varsa atla"
  mantığı bantlamayı sessizce kapalı bırakır. Bölüm gövdesi template ile değiştirilir.
- **CRLF vhost dosyaları**: `open()` varsayılan newline çevirisi tüm dosyayı yeniden
  yazar (odoo_v12/13/14/15 CRLF). `newline=""` ile okunup yazılmalı.
- **`sites-enabled/` içine bırakılan `*.bak` kopyası yüklenir** (include'da uzantı filtresi yok).
  Yedekler `/etc/nginx/.vps-backup/` altına yazılır.
- **Vhost ile yedek aynı inode olabilir (hardlink)**: yerinde yazmak yedeği de bozar.
  `harden_fs.py` geçici dosya + `os.replace()` ile yazar.
- **Bazı vhost'larda zaten `location ^~ /.well-known/acme-challenge/` var**; snippet'e
  aynı location'ı koymak "duplicate location" ile `nginx -t`'yi kırar. Snippet bilerek
  ACME location'ı tanımlamaz, sadece `.well-known`'i dışarıda bırakır.
- **Python baz sürümü 3.12+** (Ubuntu 24.04'te 3.12, Debian 13'te 3.13):
  modern sözdizimi (`list[str]`, `X | None`) çalışır. `harden_fs.py`'nin
  type-comment stili ve elle bölüm bölme yaklaşımı tarihi 3.6 dönemi
  kısıtlarından kalma; yeni kodda modern sözdizimi kullanılabilir, eskisi
  de baz sürümlerde sorunsuz çalışır.
- **sshd `Match` bloğu**: `Match` satırından sonra gelen direktifler yalnız o eşleşme
  için geçerlidir. Eksik anahtarları dosya sonuna eklemek, sshd_config `Match` ile
  bitiyorsa sertleştirmeyi tek kullanıcıya yazar (sessizce etkisiz). `harden_fs.py`
  eksik anahtarları ilk `Match` satırının **üstüne** ekler.
- **`recidive` logtarget tuzağı**: recidive, fail2ban'in kendi log'unu okur.
  Dağıtım `fail2ban.conf` içinde `logtarget = SYSLOG` (journal) diyorsa
  `/var/log/fail2ban.log` boş kalır ve jail sessizce hiç ateşlemez.
  `apply.sh` bu yüzden `harden_fs.py fail2ban-log-file` ile
  `/etc/fail2ban/fail2ban.local` `[Definition]` bölümüne
  `logtarget = /var/log/fail2ban.log` yazar (eski değer yedekte durur) ve
  `verify.sh` etkin hedefi `fail2ban-client get logtarget` ile assert eder.
  Aynı bölümde `dbpurgeage` yoksa 604800 eklenir: recidive `findtime = 1d`
  ister, varsayılan `dbpurgeage = 1d` tam sınırda kalırdı.
- **CRLF vhost'ta ekleme**: `\{[ \t]*\r?$` gibi bir desen `\r`'ı eşleşmeye katar ve
  ardından `\r\n` eklenirse `\r\r\n` + LF-only satır oluşur. Desen lookahead
  (`(?=[ \t]*\r?$)`) kullanır; satır sonları korunur.

## 5.1 Testler

```bash
python3 -m unittest discover -s conf/tools -p "test_*.py" -v   # 13 test, fixture üzerinde
```

Testler üç davranışı kilitler: `Match` öncesine ekleme, CRLF koruma (vhost + sshd),
ikinci geçişte dosyaların byte-identical kalması (idempotency).

## 6. Odoo arkasındaki VPS için ek notlar

- nginx `proxy_set_header X-Forwarded-For` ve `proxy_mode = True`; fail2ban
  nginx logundaki gerçek istemci IP'sini görür (127.0.0.1 değil).
- `/web/database/manager` ve `list_db = False`, `dbfilter` zorunlu; `/web/login`'e
  `limit_req` (5r/m, burst 3).
- XML-RPC/JSON-RPC ayrı port değil: Odoo 17/18'de `xmlrpc_interface`/`xmlrpc_port`
  `http_interface`/`http_port` alias'ıydı, Odoo 19'da tamamen kaldırıldı
  (`grep -n xmlrpc odoo/odoo/tools/config.py` → 0). Yani JSON-RPC yüzeyi HTTP portuyla
  aynı: korumak için `http_interface = 127.0.0.1` (doküman: `odoo/odoo.conf.example`).
- Cloudflare kullanılırsa `set_real_ip_from` + `real_ip_header CF-Connecting-IP`,
  aksi halde tüm banlar Cloudflare IP'sine yazılır ve site kapanır.

## 7. Bakım takvimi

Günlük: fail2ban banned sayısı, nginx 5xx, disk (>%85 uyarı).
Haftalık: `apt list --upgradable`, cert süresi, `lastb | wc -l` trendi.
Aylık: yedek geri yükleme testi (felaket kurtarma tatbikatı), jail istatistiği.
Yıllık/planlı: OS EOL takvimi. Baz altı sürüm (Ubuntu <24.04, Debian <13)
taşıma borcudur — `audit.sh` bunu FAIL olarak raporlar.
