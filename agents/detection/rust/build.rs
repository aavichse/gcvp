fn main() -> std::io::Result<()> {
    let mut config = tonic_prost_build::Config::new();
    config.protoc_executable(protoc_bin_vendored_linux_x86_64::protoc_bin_path());
    config.type_attribute(".vp.v1", "#[derive(serde::Serialize, serde::Deserialize)]");
    for message in ["InstanceReport", "IncidentData"] {
        config.field_attribute(
            format!(".vp.v1.{message}.extended_info"),
            r#"#[serde(with = "crate::grpc::extended_info")]"#,
        );
    }
    tonic_prost_build::configure().compile_with_config(
        config,
        &["tetragon.proto", "vp.proto"],
        &["."],
    )
}
