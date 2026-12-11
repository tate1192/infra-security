# infra-security

VPS ve Odoo kurulumlarının güvenlik tarafı: sertleştirme (hardening) config'leri,
erişim matrisi şablonu, denetim listeleri ve runbook'lar.

**Bu repoya giren:** config şablonları, sistem notları, checklist'ler, hangi tür servisin
nasıl açılması gerektiği, neden böyle karar verildiği.

**Girmeyen:** sunucu IP'si, müşteri/proje adı, DB adı, domain, özel anahtar, parola,
API token, müşteri verisi. Yer tutucu kullanılır: `<sunucu-ip>`, `<yonetici-ip>`,
`<domain>`, `<db-adi>`. Gerçek envanter bu repoda tutulmaz, ayrı private bir yerde durur.
`.gitignore` bunu zorlaştırır ama garanti etmez — commit öncesi `git diff` okunur.

## Yapı

| Yol | İçerik |
|---|---|
| `vps/ssh.md` | SSH sertleştirme: key-only, root, port, `sshd -T` ile doğrulama |
| `vps/ufw.md` | UFW varsayılanları ve port kuralları (kim, nereden) |
| `vps/fail2ban.md` | jail.local: sshd + recidive, ignoreip |
| `odoo/odoo.conf.example` | Üretim Odoo config şablonu (parolasız; yorumlar kendi satırında) |
| `odoo/nginx-tls.md` | Ters proxy + TLS + websocket + ACME akışı, sertifika yenileme |
| `odoo/yuzey-denetimi.md` | Odoo'nun dışarıya açtığı yüzey ve kısıt kuralları |
| `checklists/yeni-vps.md` | Sıfır VPS'i yayına alma listesi |
| `checklists/yeni-odoo.md` | Yeni Odoo kurulumu/DB'si için güvenlik listesi |
| `runbook/erisim-matrisi.md` | Erişim matrisi şablonu + periyodik kontrol komutları |
| `kit/` | Çalıştırılabilir sertleştirme kiti (audit → rehearse → apply → verify) + daemon config şablonları |

## Baz sürümler

Bu repo yalnız şu tabana göre yazılır ve test edilir; altı destek dışıdır
(`audit.sh` baz altı sürümü FAIL olarak raporlar):

| Katman | Baz |
|---|---|
| İşletim sistemi | Ubuntu 24.04 LTS+ / Debian 13+ |
| Odoo | 19+ |
| Türetilen kilit noktalar | Ubuntu 24.04: nginx 1.24, Python 3.12, OpenSSH 9.6 · Debian 13: nginx 1.26, Python 3.13 |

Baz altı sistemde (ör. Ubuntu 22.04, Debian 12) config'ler elle uygulanabilir
ama davranış garanti edilmez; kit'teki legacy fallback yolları yalnız bu
durumda devreye girer, destek iddiası taşımaz.

## Nasıl kullanılır

1. İlgili dosyayı kopyala, `<...>` yer tutucularının **hepsini** gerçek değerle değiştir.
   Yer tutucu bırakılan yapılandırma açılmaz: Odoo config parse hatası verir,
   `ufw` "Bad source address" der, fail2ban geçersiz `ignoreip` ile jail'i kaldırmaz.
2. Uygulamadan önce doğrula: `sshd -t`, `nginx -t`, `fail2ban-client -t`.
3. SSH adımını en sona bırak ve ikinci bir oturum açık tut (kilitlenme riski).
4. Kapanış: `ss -tlnp` + `ufw status verbose` çıktısındaki her dinleyici
   `runbook/erisim-matrisi.md` tablosunda karşılığını bulmalı.

Config dosyalarında satır içi yorum kullanılmaz: Odoo config'i ve fail2ban/ini
dosyaları yalnız satır başındaki `;`/`#` yorumunu atar; `key = value  ; not`
yazılırsa not değerin parçası olur.

## Temel kabuller

Sunucudan bağımsız, her kurulumda geçerli:

- Gelen trafik varsayılan **deny**; yalnız gerekli port açık.
- SSH yalnız anahtarla; parola kapalı; fail2ban `sshd` + `recidive` açık.
- Uygulama portları `Anywhere` değil: ya tek IP, ya `127.0.0.1` + ters proxy / SSH tüneli.
- PostgreSQL yalnız `127.0.0.1`; Odoo `db_host = 127.0.0.1`.
- Odoo'da `list_db = False`, `dbfilter` host/DB'yi sabitler, `proxy_mode = True`.
- Yedek şifreli ve ayrı hedefte; geri yükleme bir kez denenmeden yedek sayılmaz.

Bir sunucunun gerçek değerleri (IP, port, domain, DB adları) `runbook/erisim-matrisi.md`
şablonuna yazılmaz; private envanterde tutulur, tabloya yalnız rol ve gerekçe yazılır.
