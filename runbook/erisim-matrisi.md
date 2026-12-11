# Erişim matrisi (şablon)

Her satır: bir servis, nerede dinlediği, kimin erişebildiği ve **gerekçesi**.
`ss -tlnp` ve `ufw status verbose` ile çelişen satır yanlıştır; önce tabloyu düzelt.

Bu dosya şablondur: gerçek IP, port, domain, DB adı yazılmaz (private envanterde durur).
Sunucu başına bir kopya tutulacaksa o kopya private repoda tutulur.

## Sunucu: `<sunucu-adi>` — rol: `<rol>`

| Servis | Adres:port | Erişim | Gerekçe |
|---|---|---|---|
| SSH | `0.0.0.0:<port>` | herkes (yalnız anahtar) | fail2ban `sshd` |
| nginx http | `0.0.0.0:80` | herkes | ACME + 301 https |
| nginx https | `0.0.0.0:443` | herkes | ters proxy |
| `<odoo>.service` | `127.0.0.1:<port>` | ters proxy / tünel | üretim DB |
| Odoo test instance | `127.0.0.1:<port>` | SSH tüneli | test |
| PostgreSQL | `127.0.0.1:5432` | localhost | scram-sha-256 |
| `<diğer>` | — | — | — |

Tünel örneği (localhost portuna erişmek için):

```bash
ssh -N -L <port>:127.0.0.1:<port> <kullanici>@<sunucu-ip>
# tarayıcıda: http://127.0.0.1:<port>
```

Yönetici IP'si dinamik (ISS havuzu) ise tabloda `from <ip>` satırı **bulunmaz**: port
internete kapalı kalır, erişim yalnız tünel/tanımlı ters proxy ile olur. Sabit IP
kuralı yazıldığında adres bir sonraki oturumda değişir ve panel erişimi sessizce kesilir.
Kilitlenme kurtarma: sağlayıcı konsolu (VNC/serial) → `fail2ban-client set sshd unbanip <ip>`.

## Sunucu envanteri

| Sunucu | Rol | Erişim modeli | Sorumlu | Envanter kaydı |
|---|---|---|---|---|
| `<sunucu-adi>` | `<rol>` | key-only SSH + UFW deny | `<isim>` | private repoda |

Yeni satır eklerken gerekçeyi yaz: "neden bu port açık". Gerekçesiz açık port, ilk
denetimde kapatılacak ilk şeydir.

## Periyodik kontrol (aylık)

```bash
ss -tlnp | awk 'NR==1 || /LISTEN/'         # tabloda olmayan dinleyici var mı
ufw status numbered                         # beklenmedik ALLOW satırı
fail2ban-client status                      # jail'ler ayakta mı
sudo -u postgres psql -Atc "select rolname from pg_roles where rolcanlogin"
lastb | head -20                            # başarısız giriş denemeleri
journalctl -u ssh --since '-7 days' | grep -c 'Failed password'
stat -c '%a %U:%G %n' /opt/*/odoo.conf      # config izinleri
certbot renew --dry-run                     # sertifika yenileme provası
```
