# AGENTS.md

- Kullanıcı belgeleri ve commit mesajları Türkçe yazılır.
- Çalışma alanı Rust edition 2024 kullanır. eBPF ve userspace arasındaki
  `repr(C)` veri düzeni `trafikci-common` içinde tutulur.
- Aya yükleme, cgroup dosya tanıtıcıları ve canlı sayaç okuma
  `trafikci/src/source/kernel.rs` sınırında kalır. Hız, sıralama, TOML
  ve token bucket mantığının testleri root gerektirmez.
- Yeni `unsafe` bloklarında geçerlilik koşullarını bir `SAFETY` yorumunda
  açıklayın. Kernel programlarındaki yardımcı çağrı ve harita türlerini,
  gerektiğinde ELF bölümünü inceleyerek doğrulayın.
- Değişiklikten sonra `cargo fmt --all -- --check`, `cargo build`,
  `cargo test` ve `cargo clippy --all-targets -- -D warnings` çalıştırın.
- eBPF kodunu hedefinde lint'lemek için `rustup component add clippy --toolchain nightly`
  ile nightly Clippy'yi kurun ve aşağıdaki komutu çalıştırın. Yetkili canlı
  deneme adımları README'dedir.

  ```sh
  cargo +nightly clippy -p trafikci-ebpf --target bpfel-unknown-none -Z build-std=core -- -D warnings
  ```
