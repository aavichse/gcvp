fn main() -> std::io::Result<()> {
    let mut config = tonic_prost_build::Config::new();
    config.protoc_executable(protoc_bin_vendored_linux_x86_64::protoc_bin_path());
    tonic_prost_build::configure().compile_with_config(config, &["tetragon.proto"], &["."])
}
