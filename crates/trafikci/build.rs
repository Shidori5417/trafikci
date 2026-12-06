fn main() -> aya_build::Result<()> {
    println!("cargo::rerun-if-changed=../trafikci-common");
    println!("cargo::rerun-if-changed=../../Cargo.lock");

    aya_build::build_ebpf(
        [aya_build::Package {
            name: "trafikci-ebpf",
            root_dir: "../trafikci-ebpf",
            ..Default::default()
        }],
        aya_build::Toolchain::default(),
    )
}
