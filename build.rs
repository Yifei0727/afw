fn main() {
    #[cfg(feature = "ebpf")]
    {
        let pkg = aya_build::Package {
            name: "afw-ebpf",
            root_dir: "afw-ebpf",
            ..Default::default()
        };
        aya_build::build_ebpf([pkg], aya_build::Toolchain::default()).expect(
            "构建 afw-ebpf 失败（需安装 rustup nightly + rust-src 与 bpf-linker，或使用 --no-default-features 构建无 eBPF 版本）",
        );
    }
}
