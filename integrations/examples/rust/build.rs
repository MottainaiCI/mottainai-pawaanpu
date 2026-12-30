fn main() -> Result<(), Box<dyn std::error::Error>> {
    let api = "../../../api/proto";
    let files = ["control/session", "control/workspace", "control/execution", "events/logs"]
        .map(|n| format!("{api}/v1/{n}.proto"));
    tonic_build::configure()
        .build_server(false)
        .compile_protos(&files, &[api.to_string()])?;
    Ok(())
}
