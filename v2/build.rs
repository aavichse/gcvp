fn main() -> std::io::Result<()> {
    // Without these, Cargo reruns this script whenever any file in the package changes,
    // including the binaries the Makefile writes to bin/.
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=vp.proto");
    println!("cargo:rerun-if-changed=tetragon.proto");
    let mut config = tonic_prost_build::Config::new();
    config.protoc_executable(protoc_bin_vendored_linux_x86_64::protoc_bin_path());
    // Ordered maps, so counters are always listed in the same order.
    config.btree_map(["."]);
    tonic_prost_build::configure().compile_with_config(
        config,
        &["vp.proto", "tetragon.proto"],
        &["."],
    )
}
