// Execute a command on a runtime (it requires protoc):
//
//   PAWAANPU_CERT=alice.crt PAWAANPU_KEY=alice.key PAWAANPU_CA=ca.crt \
//     cargo run -- build1.example.org -- make --version
use std::env;
use std::io::Write;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use tonic::Request;

pub mod common {
    tonic::include_proto!("mottainai.pawaanpu.v1.common");
}
pub mod control {
    tonic::include_proto!("mottainai.pawaanpu.v1.control");
}
pub mod events {
    tonic::include_proto!("mottainai.pawaanpu.v1.events");
}

use control::execution_service_client::ExecutionServiceClient;
use control::session_service_client::SessionServiceClient;
use control::workspace_service_client::WorkspaceServiceClient;
use events::{log_message::Message, log_service_client::LogServiceClient};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

async fn connect(host: &str, port: &str) -> Result<Channel> {
    let read = |n: &str| -> Result<Vec<u8>> { Ok(std::fs::read(env::var(n)?)?) };
    let name = env::var("PAWAANPU_SERVER_NAME").unwrap_or_else(|_| host.to_string());
    let tls = ClientTlsConfig::new()
        .domain_name(name)
        .ca_certificate(Certificate::from_pem(read("PAWAANPU_CA")?))
        .identity(Identity::from_pem(read("PAWAANPU_CERT")?, read("PAWAANPU_KEY")?));
    Ok(Endpoint::from_shared(format!("https://{host}:{port}"))?.tls_config(tls)?.connect().await?)
}

struct Session {
    id: String,
    tokens: Vec<control::PlaneToken>,
}

impl Session {
    // Every plane has its own token.
    fn request<T>(&self, plane: common::Plane, message: T) -> Result<Request<T>> {
        let token = self.tokens.iter().find(|t| t.plane == plane as i32).ok_or("token not available")?;
        let mut r = Request::new(message);
        r.metadata_mut().insert("x-pawaanpu-session", self.id.parse()?);
        r.metadata_mut().insert("x-pawaanpu-token", token.token.parse()?);
        Ok(r)
    }
}

async fn execute(s: &Session, channel: Channel, events: Channel, ws: &str, command: Vec<String>) -> Result<i32> {
    let start = control::StartRequest { workspace_id: ws.to_string(), command, ..Default::default() };
    let x = ExecutionServiceClient::new(channel)
        .start(s.request(common::Plane::Control, start)?)
        .await?
        .into_inner()
        .execution
        .ok_or("execution missing")?;
    let logs = events::StreamExecutionLogsRequest { execution_id: x.id, follow: true, ..Default::default() };
    let mut stream = LogServiceClient::new(events)
        .stream_execution_logs(s.request(common::Plane::Events, logs)?)
        .await?
        .into_inner();
    while let Some(m) = stream.message().await? {
        match m.message {
            Some(Message::Chunk(c)) => std::io::stdout().write_all(&c.data)?,
            Some(Message::End(e)) => return Ok(e.exit_code),
            _ => {}
        }
    }
    Err("stream interrupted".into())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    let ports = env::var("PAWAANPU_PORTS").unwrap_or_else(|_| "8443,8444,8445".into());
    let ports: Vec<&str> = ports.split(',').collect();
    let channel = connect(&args[1], ports[0]).await?;
    let events = connect(&args[1], ports[2]).await?;
    let open = control::OpenSessionRequest { client_name: "rust-example".into(), protocol_version: "1.0".into(), ttl: None };
    let o = SessionServiceClient::new(channel.clone()).open_session(open).await?.into_inner();
    let s = Session { id: o.session.ok_or("session missing")?.id, tokens: o.tokens };

    let mut workspaces = WorkspaceServiceClient::new(channel.clone());
    let create = control::CreateWorkspaceRequest { name: "rust".into(), ..Default::default() };
    let ws = workspaces
        .create_workspace(s.request(common::Plane::Control, create)?)
        .await?
        .into_inner()
        .workspace
        .ok_or("workspace missing")?
        .id;
    let code = execute(&s, channel, events, &ws, args[3..].to_vec()).await;
    let destroy = control::DestroyWorkspaceRequest { workspace_id: ws, force: true };
    workspaces.destroy_workspace(s.request(common::Plane::Control, destroy)?).await?;
    std::process::exit(code?)
}
