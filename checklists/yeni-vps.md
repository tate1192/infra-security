# Yeni VPS — yayına alma listesi

Sırayla; her adımda "doğrulama" komutu çalıştırılmadan sonrakine geçilmez.

## 1. İlk giriş (sağlayıcı konsolu veya parola)

- [ ] Baz sürüm doğrulandı (`cat /etc/os-release`): Ubuntu 24.04+ / Debian 13+.
      Altıysa kurulumu durdur — destek dışı tabana hardening yazılmaz, önce taşı.
- [ ] `apt update && apt -y upgrade`
- [ ] Saat dilimi/saat: `timedatectl set-timezone Europe/Istanbul` (log karşılaştırması için
      UTC de kabul; seçilen değer README'ye yazılır)
- [ ] Sunucu adı: `hostnamectl set-hostname <ad>`

## 2. Kullanıcı ve SSH

- [ ] Yönetici public anahtarı `~/.ssh/authorized_keys`'e (root ve/veya sudo kullanıcı)
- [ ] **Önce** yeni oturumda anahtarla giriş testi, **sonra** sertleştirme: `vps/ssh.md`
- [ ] `sshd -T` ile: `passwordauthentication no`, `permitrootlogin without-password`
- [ ] `sudo` politikası bilinçli: `NOPASSWD` mi, parola mı

## 3. Güvenlik duvarı

- [ ] `ufw default deny incoming`, `ufw default allow outgoing`
- [ ] `ufw allow 22/tcp` (port değişecekse yeni port önce)
- [ ] `ufw enable` → `ufw status verbose` çıktısı README tablosuna işlenir
- [ ] Hizmet portları `Anywhere` değil; ya tek IP ya localhost + tünel

## 4. fail2ban

- [ ] `apt -y install fail2ban`
- [ ] `jail.local`: `sshd` + `recidive`, `ignoreip` içinde **yöneticinin çıkış IP'si**
- [ ] `fail2ban-client status sshd` → jail aktif, failed sayacı artıyor
- [ ] Kendi IP'ni ignoreip'e eklemeden `enable` yapma

## 5. Yedek ve izleme

- [ ] Yedek hedefi ayrı makine/obje depolama; şifreli (`age`/`gpg`), repoya girmez
- [ ] Yedek geri yükleme **bir kez denenir** — denenmemiş yedek yok sayılır
- [ ] Disk/uptime uyarısı (zamanlanmış kontrol veya uptime servisi)
- [ ] otomatik güvenlik güncellemesi: `unattended-upgrades` açık mı

## 6. Kapanış

- [ ] `ss -tlnp` çıktısındaki her dinleyici `runbook/erisim-matrisi.md`'de karşılığını bulur
- [ ] Bulunmayan her dinleyici için: kapat, localhost'a bağla ya da gerekçesini yaz
- [ ] README'deki "Referans kurulum" tablosu bu sunucuyla güncellenir
