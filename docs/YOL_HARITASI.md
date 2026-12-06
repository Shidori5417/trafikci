# Yol haritası

## Faz 1 · Sayaçlar

- [x] TCP ve UDP fentry/fexit programları, süreç/cgroup kimliği ve CPU sayaçları
- [x] Userspace örnekleme, hız hesabı, NDJSON ve root gerektirmeyen demo
- [ ] Yetkili ortamda TCP ve UDP için IPv4/IPv6 sayaçlarını gerçek trafikle
  karşılaştırma. IPv4 eşlemeli IPv6 UDP, çok iş parçacıklı süreçler ve sık
  PID yeniden kullanımı dahil

## Faz 2 · Terminal arayüzü

- [x] Trafik tablosu, sıralama, filtre, seçili süreç geçmişi ve yardım
- [x] Demo ile çizim ve klavye testleri

## Faz 3 · Trafik sınırlama

- [x] TOML süreç limitleri ve süreç çalışırken devreye giren öncelik kuralları
- [x] Saf Rust token bucket mantığı ve birim testleri hazır. `trafikci` ikilisi
  token bucket'ı henüz kullanmıyor.
- [x] Var olan cgroup v2 dizini için isteğe bağlı, geçişe izin veren egress bağlantısı
- [ ] Seçili PID için cgroup yaşam döngüsü ve soket cgroup üyeliği doğrulaması
- [ ] Egress limitinin çekirdeğe aktarılması ve eşzamanlı token bucket durumu
- [ ] Paket düşürme ile kuyruklayarak şekillendirme seçeneklerinin ölçülmesi
- [ ] Uygulanan limitin ve sayaçların TUI ile JSON'da gösterilmesi
