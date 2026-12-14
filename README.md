# trafikci

Linux'ta süreçlerin TCP ve UDP trafiğini PID, süreç adı ve cgroup kimliğiyle
izleyen terminal uygulaması. Rust 2024, ratatui ve Aya ile yazılmıştır.
İlk hedef Arch/CachyOS ve BTF etkin Linux 7.x çekirdekleridir.

## Özellikler

- TCP ve UDP soket çağrılarından IPv4/IPv6 gönderim ve alım sayaçları,
  ölçülen zaman aralığına göre bayt/saniye ve izleme oturumu toplamları.
- TUI'de indirme, yükleme veya toplam trafiğe göre sıralama, PID/ad/cgroup
  filtresi, seçili süreç için iki sparkline ve yardım ekranı.
- Otomasyon için NDJSON (her satır bir örnek), tek örnek ve sınırlı örnek sayısı.
  Demo modu aynı TUI ve JSON yollarını yapay sayaçlarla root olmadan çalıştırır.
- TOML'den süreç başına ve koşullu egress limit planı, saf Rust token bucket ve
  mevcut bir cgroup v2'ye deneysel egress bağlantısı. **Paketlere hız sınırı
  henüz uygulanmıyor.**

## Kurulum

Userspace için en az Rust 1.98, eBPF için nightly, `rust-src` ve `bpf-linker`
gerekir. Aşağıdaki komutlar geliştirici hesabıyla çalışır. Rustup kullanılıyorsa
komutlarının ve kullanıcı düzeyinde kurulan linker'ın PATH'te olduğundan emin olun.

```sh
rustup toolchain install nightly --component rust-src
cargo install bpf-linker --locked
cargo build --locked
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
```

`cargo build` Aya'nın derleme betiğiyle eBPF ELF nesnesini de derler ve
`target/debug/trafikci` içine gömer. Canlı mod için BTF
(`/sys/kernel/btf/vmlinux`), eBPF tracing/fentry/fexit desteği ve ilgili
TCP/UDP fonksiyonlarının çekirdekte bulunması gerekir. Egress iskeleti için
cgroup v2 ve cgroup BPF desteği de gerekir.

Alım kancaları Linux 7.0 imzalarını esas alır. `tcp_recvmsg`, `udp_recvmsg`
ve `udpv6_recvmsg` işlevlerinde `flags`, `sock`, `msghdr` ve `size_t` sonrasında
gelen dördüncü parametredir. Diğer çekirdeklerde de bu parametre sırası gerekir.

## Kullanım

```sh
target/debug/trafikci --demo
target/debug/trafikci --demo --json --once
target/debug/trafikci --demo --json --samples 3 --interval-ms 500 \
  --config docs/config.example.toml
```

| Tuş | İşlev |
| --- | --- |
| ↑/↓, `j`/`k`, Home/End | Süreç seç |
| `/`, Enter, Esc | Filtreyi düzenle, uygula veya temizle |
| `s` | İndirme, yükleme ve toplam sıralaması arasında geçiş yap |
| `?`, F1 | Yardımı aç veya kapat |
| `q`, Ctrl+C | Çık |

JSON'da `source` alanı `ebpf` veya `demo` değerini alır. Her örnek,
`elapsed_ms`, `interval_ms` ve `processes` alanlarını içerir. Süreç kayıtları
`pid`, `comm`, `cgroup_id`, `start_boottime_ns`, iki bayt sayacı, iki
bayt/saniye değeri ve `planned_egress_bytes_per_sec` alanını içerir.
Planlanmış limit yoksa alanın değeri `null` olur. İlk JSON satırı bir
ölçüm aralığı tamamlandıktan sonra yazılır.

### Root ile canlı deneme

Önce normal kullanıcıyla derleyin ve Güvenlik bölümündeki kurulum adımını
uygulayın. Aşağıdaki komutları **root kabuğundan** çalıştırın. İkinci komut
on saniye boyunca birer saniyelik örnek yazdırır.

```sh
/usr/local/bin/trafikci
/usr/local/bin/trafikci --json --samples 10
```

İlk JSON örneğinde TCP alım ve gönderim hızlarını doğrulamak için depo
kökünde, normal kullanıcıyla bir loopback sunucusu başlatın.

```sh
python3 -m http.server 8765 --bind 127.0.0.1
```

Başka bir normal kullanıcı terminalinde istekleri ölçüm boyunca tekrarlayın.

```sh
while curl --noproxy '*' --fail --silent --show-error \
  --output /dev/null http://127.0.0.1:8765/Cargo.lock; do
  sleep 0.2
done
```

İstekler sürerken root kabuğunda tek bir üç saniyelik örnek alın.

```sh
/usr/local/bin/trafikci --json --once --interval-ms 3000
```

JSON satırında `source` değeri `ebpf` olmalı. En az bir `curl` kaydında
`rx_bytes` ve `rx_bytes_per_sec`, sunucunun `python3` kaydında ise
`tx_bytes` ve `tx_bytes_per_sec` sıfırdan büyük olmalı. `curl` HTTP isteğini
gönderdiği için `tx_bytes` ve `tx_bytes_per_sec` alanları da pozitif
olmalı. Deneme bitince istek döngüsünü ve sunucuyu Ctrl+C ile durdurun.

Bağlama iskeletini denemek için aşağıdaki komutu root kabuğunda, yolu var olan
bir cgroup v2 diziniyle değiştirerek çalıştırın.

```sh
/usr/local/bin/trafikci --json --once \
  --attach-cgroup /sys/fs/cgroup/YERINE_MEVCUT_DIZIN
```

### Planlanan limit yapılandırması

Varsayılan yol `$XDG_CONFIG_HOME/trafikci/config.toml` veya
`$HOME/.config/trafikci/config.toml`.
[Örnek yapılandırma](docs/config.example.toml), Steam için 1.000.000 B/s egress
limiti ve Discord çalışırken diğer süreçler için 250.000 B/s egress limiti
planlar. `limits` anahtarları ve `priority.comm` değerleri Linux `comm`
alanına uyması için ilk 15 bayta kırpılır. Örneğin `chromium-browser`,
`chromium-browse` ile eşleşir. Kırpma çok baytlı bir UTF-8 karakterinin
ortasına denk gelirse kesik karakter `�` olarak yorumlanır. ASCII harf
büyüklüğü göz ardı edilir.
Birden fazla limit geçerliyse en düşük değer kullanılır. Öncelikli çalışan
süreçler diğer öncelik kurallarının arka plan sınırından muaftır ve kendilerine
ait açık limitler geçerli kalır. Değerler pozitif tam sayı ve bayt/saniye
cinsindendir. Planlanan limitler JSON'da ve seçili süreç panelinde "planlanan
egress ... (uygulanmıyor)" olarak görünür; paketlere hız sınırı henüz uygulanmaz.

## Mimari

- `crates/trafikci-ebpf` başarılı TCP ve UDP gönderim/alım çağrılarını Aya
  fexit programlarıyla sayar. UDPv6 sarmalayıcısındaki IPv4 çağrılarını ayrı
  saymamak için bir fentry programı kullanır. Sayaç tablosu CPU başına değer
  tutar ve LRU ile en fazla 8192 süreç/cgroup çifti barındırır.
- `crates/trafikci-common` eBPF ve userspace arasında sayaç yerleşimini paylaşır.
  PID yeniden kullanımını ayırmak için süreç liderinin başlama zamanı kimliğe
  dahil edilir. Cgroup değiştiren bir PID, her cgroup için ayrı satır alır.
- `crates/trafikci` içinde `source/kernel.rs`, BTF alan ofsetlerini çözer,
  Aya programlarını bağlar ve CPU sayaçlarını toplar. Hız hesabı, sıralama ve
  filtre `model.rs`, TOML politika çözümleme `config.rs`, token bucket
  `token_bucket.rs` içindedir. Bunlar çekirdeğe erişim gerektirmeden test edilir.

Sayaçların birimi soket çağrılarının başarılı dönüşlerindeki payload baytlarıdır.
Paket başlıkları, yeniden iletimler, `MSG_PEEK` ve hata kuyruğu okumaları
toplamlara dahil edilmez. `MSG_TRUNC` kullanan UDP alımında çağrı datagramın
uzunluğunu döndürebilir. Çekirdekte bu fonksiyonları atlayan yollar ölçüm dışında
kalır. Sayaçlar süreçlere çekirdekteki çağrı bağlamına göre atanır. 30 saniye
hareketsiz kalan satırlar gizlenir. Yoğun süreç değişimlerinde LRU tahliyesi
toplam geçmişini kısaltabilir. Okuma sırasında süreç girdileri haritadan
atılırsa bazı süreçler örneklemede görünmeyebilir. Tek bir örnekte satırın
kaybolması, sürecin kapandığını veya o aralıkta trafik üretmediğini göstermez.
Bu örneklemeler kesin trafik muhasebesi için uygun değildir. `RUST_LOG=debug` ve `--json`
ile çekirdek okuması sırasında doğrudan tespit edilen eksik girdiler günlüğe
yazılır.

## Güvenlik

Root yetkisiyle çalıştıracağınız ikiliyi normal kullanıcıların yazamadığı
bir dizine kurun. Güvendiğiniz derleme çıktısını kurmak için aşağıdaki
komutu depo kökünden çalıştırın.

```sh
sudo install -m 755 -o root -g root target/debug/trafikci /usr/local/bin/trafikci
```

Root oturumunda mutlak bir `$XDG_CONFIG_HOME` ayarlı değilse varsayılan
yapılandırma yolu root hesabının `$HOME` dizinine göre çözülür. Kendi
yapılandırmanızı kullanmak için `--config /mutlak/yol/config.toml` verin.

Canlı mod sistem genelinde süreç adlarını ve trafik hacimlerini gösterebilir.
Paket içeriği saklanmaz. Uygulama program veya harita pinlemez. Çekirdek
bağlantıları süreç ömrüyle sınırlıdır. Cgroup seçeneği mevcut dizini kullanır,
süreç taşımaz ve paketlere geçiş izni verir. `--attach-cgroup` ile kök
cgroup'a (`/sys/fs/cgroup`) bağlanmak tüm sistemin egress trafiğini
etkileyebilir. Denemede kapsamı ilgili alt cgroup ile sınırlayın.

[Lisans](LICENSE-MIT) MIT veya [Apache-2.0](LICENSE-APACHE).
[Geliştirme planı](docs/YOL_HARITASI.md).
