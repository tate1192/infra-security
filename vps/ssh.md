# SSH sertleştirme

## Kural

- Yalnız anahtar ile giriş. `PasswordAuthentication no`, `KbdInteractiveAuthentication no`.
- `PermitRootLogin without-password` (= anahtar var, parola yok). Root'u tamamen kapatmak
  isteniyorsa ayrı bir sudo kullanıcısı şart; o kullanıcı yoksa root anahtarla girer.
- Özel anahtar **sunucuda durmaz**, sadece yöneticinin makinesinde (`~/.ssh/vps_key`).
  Sunucuda `authorized_keys` içinde public anahtar durur.
- Port 22'de kalıyor; port değiştirmek tarama gürültüsünü azaltır ama gerçek koruma
  sağlamaz (fail2ban + key-only zaten var). Değiştirilecekse fail2ban jail portu da
  güncellenmeli, yoksa ban'lar yanlış porta bakar.

## Doğrulama (tahmin değil, etkin config)

```bash
sshd -T | grep -Ei '^(permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|port|maxauthtries|allowusers)'
```

Beklenen (mevcut sunucu, 2026-12):

```
port 22
maxauthtries 3
permitrootlogin without-password
pubkeyauthentication yes
passwordauthentication no
kbdinteractiveauthentication no
```

## Kurulum sırası (kilitlenmemek için)

1. Önce public anahtarı `authorized_keys`'e ekle, **yeni oturumda** anahtarla giriş yap.
2. Sonra `/etc/ssh/sshd_config.d/10-hardening.conf` yaz:
   ```
   PasswordAuthentication no
   KbdInteractiveAuthentication no
   PermitRootLogin without-password
   MaxAuthTries 3
   ```
3. `sshd -t` ile syntax, `systemctl reload ssh`. Mevcut oturumu **kapatma**;
   ikinci terminalden yeniden bağlanıp doğrula.
4. Parola artık kullanılmıyor: `passwd -l root` ile hesabın parolasını kilitle
   (parola girilemez hale gelir, anahtar girişi etkilenmez). `sudo` parolası
   gerekiyorsa `NOPASSWD` politikası bilinçli seçilir; `sudo` kullanıcısının
   parolasını kilitlemek onun sudo hakkını da bitirir.
5. İsteğe bağlı sıkılaştırma (kilitlenme riski yok): `AllowGroups ssh-users` ya da
   `AllowUsers <kullanici>` ile giriş yapabilecek hesapları daralt,
   `LoginGraceTime 20` ekle. Uygulamadan sonra `sshd -T` ile doğrula.

## Tuzaklar

- `pubkeyauthentication yes` görünürken `AuthorizedKeysFile` farklı bir yolu gösteriyor
  olabilir; `sshd -T | grep authorizedkeysfile` ile bak.
- UFW 22'yi kapatıp yeni portu açmayı unutmak = sunucudan düşmek. Port değişimi tek
  oturumda `ufw allow <yeni>` → `reload` → doğrula → `ufw delete allow 22` sırasıyla.
- `without-password` eski sözdizimi; yeni sshd `prohibit-password` ile aynı anlamda.
  Ubuntu 24.04'te ikisi de kabul edilir; `sshd -T` çıktısındaki gerçek değere bakılır.
- **Drop-in sırası**: `sshd_config` başındaki `Include sshd_config.d/*.conf` ilk değeri
  kazandırır; bulut sağlayıcısının `50-cloud-init.conf` dosyası `PasswordAuthentication yes`
  yazıyorsa alfabetik sırada önce gelen `10-hardening.conf` kazanır. Yine de gerçek
  değeri `sshd -T` ile doğrula, dosya sırasına güvenme.
- **`Match` bloğu tuzağı**: sshd `Match` satırından sonra gelen direktifleri yalnız o
  eşleşme için uygular. Eksik anahtarları dosyanın sonuna ekleyen script, dosya `Match`
  ile bitiyorsa sertleştirmeyi o bloğun içine yazar (sessizce etkisiz kalır). Yeni
  satırları ilk `^Match` satırının **üstüne** ekle, sonra `sshd -T` ile kontrol et.
- **`AllowTcpForwarding`**: erişim matrisindeki `ssh -N -L <port>:127.0.0.1:<port>`
  tüneli bu ayara bağlıdır. `local` bırak (yerelden tünel açılır, `-D`/`-R` kapalı);
  `no` yazarsan tüm port erişimini ters proxy'ye taşı ve
  `runbook/erisim-matrisi.md`'deki tünel satırlarını güncelle.
