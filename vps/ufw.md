# UFW — port kuralları

## Varsayılan

```
ufw default deny incoming
ufw default allow outgoing
ufw logging low          # "Logging: on" değil; açık komut
```

Kural: **önce hizmeti localhost'a bağla, sonra portu aç.** Uygulama `0.0.0.0`'da
dinliyorsa UFW tek savunma hattı olur; bir yanlış `ufw allow` doğrudan internete açar.

## Tipik kural seti

Sunucuya özel değerler yer tutucu; gerçek IP/port private envanterde.
Aşağıdaki `<port>`/`<yonetici-ip>` satırı örnektir — ufw yer tutucuyu kabul etmez
(`ERROR: Bad source address`), kopyalarken gerçek değerle değiştir ya da satırı atla.

```
22/tcp    ALLOW IN  Anywhere                 # ssh (key-only + fail2ban)
80/tcp    ALLOW IN  Anywhere                 # ACME http-01 + http->https
443/tcp   ALLOW IN  Anywhere                 # ters proxy (https)
# örnek: ufw allow from <yonetici-ip> to any port <port> proto tcp
```

Not: `ufw allow from <ip>` **port belirtmezse tüm portları** açar; uygulama
portunu kısıtlarken `to any port <port> proto tcp` ekle.

Kurallar:

- Uygulama/Odoo portları **asla `Anywhere`** değil. Yönetici IP'si sabit değilse (mobil,
  CGNAT): portu `127.0.0.1`'e bağla, erişimi SSH tüneli ile ver:
  `ssh -N -L <port>:127.0.0.1:<port> <kullanici>@<sunucu-ip>`
- **IP her bağlantıda değişiyorsa (ISS dinamik havuz) `from <ip>` kuralı YAZILMAZ.**
  Sabitlenen adres bir sonraki oturumda eskir: panel erişimi kesilir, fail2ban
  `ignoreip` yanıltıcı olur. Bu durumda port hiç açılmaz; erişim yalnız tünel ya da
  ters proxy. Tünel için sshd tarafında `AllowTcpForwarding local` gerekir
  (`vps/ssh.md`), `no` ise tünel `administratively prohibited` ile düşer.
  Kit de aynı kuralı uygular: `apply.sh --admin-ip <ip>` tek başına ufw kuralı
  yazmaz, yalnız fail2ban `ignoreip`'e girer; port kısıtlı kural için
  `--admin-ip <ip> --app-port <port>` gerekir.
- Uygulama `0.0.0.0:<port>` dinliyorsa güvenlik tamamen UFW kuralına bağlıdır. Sunucuya
  ikinci bir arayüz/IP eklenirse kural yanlış arayüzü koruyor olabilir — `ss -tlnp | grep <port>`.
- 80 açık kalmalı: kapatılırsa ACME `http-01` yenilemesi kırılır (DNS-01'e geçilmedikçe).

## Denetim

```bash
ufw status verbose                 # kural listesi
ufw status numbered                # silmek için numara
ss -tlnp | awk 'NR==1 || /LISTEN/' # gerçek dinleyiciler + process
```

İki çıktı çelişirse: dinleyen bir servis var ama UFW'de kuralı yok → ya iç ağdan
erişiliyor ya da açık kalmış. `journalctl -u ufw` ve `/var/log/ufw.log` ile bak.

## Tuzaklar

- Kural silerken numara kayar: `ufw status numbered` → tek tek `ufw delete <no>`,
  her silmeden sonra listeyi yeniden al.
- IPv6 satırlarını unutmak: `Anywhere` kuralı `Anywhere (v6)` olarak ayrı satır üretir.
  `ufw allow` her ikisini ekler, `ufw delete` de ikisini silmeyi gerektirir.
- Docker kurulu sunucuda UFW tek başına yetmez: Docker kendi iptables zincirini yazar,
  port yayınlarken UFW'yi baypas eder. Container portu ayrıca (`DOCKER-USER` zinciri)
  kısıtlanır.
- Kural değişikliğini uzak oturumda yaparken 22'yi kapatma sırası: yeni portu **önce**
  aç → doğrula → eski kuralı sonra sil.
