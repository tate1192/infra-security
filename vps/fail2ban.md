# fail2ban

## Etkin yapılandırma (`/etc/fail2ban/jail.local`)

Kanonik değerler `kit/conf/fail2ban/jail.local.append` + `kit/conf/tools/harden_fs.py`
varsayılanlarıdır; aşağıdaki tablo onları yansıtır. Elle kurulumda bu bloğu
kopyalarken değerleri kit ile aynı tut, iki kaynak ayrışmasın.

```ini
[DEFAULT]
bantime  = 1d
findtime = 1h
maxretry = 5
# ignoreip'i MUTLAKA gerçek IP ile doldur: fail2ban yer tutucuyu geçersiz IP sayar
# ve jail açılmaz. Örnek (kopyalarken yorumdan çıkar):
# ignoreip = 127.0.0.1/8 ::1 <yonetici-IP>

# sshd kendi değerlerini yazmıyorsa DEFAULT'u miras alır (1d / 1h / 5).
[sshd]
enabled  = true
port     = 22
backend  = auto

# Tarama yapan IP: 2 deneme -> 1 gün; tekrarında recidive devralır.
[nginx-probe]
enabled  = true
maxretry = 2
findtime = 10m
bantime  = 2d

[recidive]
enabled  = true
bantime  = 1w
findtime = 1d
maxretry = 3
```

`ignoreip` KRİTİK: yöneticinin çıkış IP'si burada değilse, üç yanlış denemeden sonra
sunucudan kilitlenirsin. IP değişiyorsa (mobil/CGNAT) alternatif: `/etc/fail2ban/jail.d/`
içinde `ignoreip`'e hostname yazmak çalışmaz — IP gerekir; o zaman SSH'ta
`Match Address` ile ayrı bir port/anahtar ya da `bantime.increment` ile kısa ban tercih edilir.

## Durum kontrolü

```bash
fail2ban-client status            # jail listesi
fail2ban-client status sshd       # failed / banned / total
fail2ban-client status recidive
fail2ban-client banned            # tüm ban'lar
```

Doğrulama: `fail2ban-client status sshd` çıktısında `Failed` sayacı artıyor mu,
`Currently banned` listesi dolu mu; `recidive` için `fail2ban-client -d | grep -A5 recidive`
ile filtrenin gerçekten okuduğu log hedefi görülür.

## Tuzaklar

- `recidive` için `backend = auto` sorun çıkarabilir: journal tabanlı jail'de
  `_SYSTEMD_UNIT=fail2ban.service` filtresi beklenmeyen eşleşmeler üretir. Ban sayısı
  0 kalıyorsa `fail2ban-client -d | grep recidive` ile filtre eşleşmesini oku.
- `recidive` `logpath = /var/log/fail2ban.log` varsayar; dağıtımda `logtarget = SYSLOG`
  ise jail hiç ateşlemez. `grep -r logtarget /etc/fail2ban/` ile kontrol et; değilse
  `jail.local` içinde `[recidive]` altına `backend = auto` + journal ya da doğru logpath yaz.
- Jail bloklarını elle eklerken dosyada ikinci bir `[DEFAULT]` bölümü oluşturmayın
  ("File contains no section headers" ile fail2ban açılmaz); DEFAULT anahtarları
  mevcut bölümün içinde güncellenir.
- Saat dilimi: `findtime`/`bantime` sunucu saatine göre. `timedatectl` UTC ise log
  satırlarıyla karşılaştırırken karışır — UTC'de bırakmak tercih edilir.
- Ban listesini temizlemek: `fail2ban-client set sshd unbanip <ip>`. Kendini ban'ladıysan
  konsoldan (VNC/sağlayıcı paneli) gir, SSH'tan giremezsin.
- Kural değiştirdikten sonra `fail2ban-client reload`, sonra `status <jail>` ile
  **yeni** değerleri oku; config dosyasını okumak yetmez.
