// Execute a command on a runtime. The definitions are loaded from api/proto,
// without generated code:
//
//   npm install && PAWAANPU_CERT=alice.crt PAWAANPU_KEY=alice.key PAWAANPU_CA=ca.crt \
//     npx tsx example.ts build1.example.org -- make --version
import * as grpc from "@grpc/grpc-js";
import * as loader from "@grpc/proto-loader";
import { readFileSync } from "node:fs";

const api = new URL("../../../api/proto", import.meta.url).pathname;
const definition = loader.loadSync(
  ["session", "workspace", "execution"].map((n) => `v1/control/${n}.proto`).concat("v1/events/logs.proto"),
  { includeDirs: [api], keepCase: true, longs: String, enums: String, defaults: true, oneofs: true },
);
const v1 = (grpc.loadPackageDefinition(definition) as any).mottainai.pawaanpu.v1;

const [host, , ...command] = process.argv.slice(2);
const env = process.env;
const ports = (env.PAWAANPU_PORTS ?? "8443,8444,8445").split(",");
const credentials = grpc.credentials.createSsl(
  readFileSync(env.PAWAANPU_CA!), readFileSync(env.PAWAANPU_KEY!), readFileSync(env.PAWAANPU_CERT!));
const options: grpc.ChannelOptions = env.PAWAANPU_SERVER_NAME ? { "grpc.ssl_target_name_override": env.PAWAANPU_SERVER_NAME } : {};

const metadata: Record<string, grpc.Metadata> = {};

function call(client: any, method: string, request: object, meta = metadata.PLANE_CONTROL ?? new grpc.Metadata()): Promise<any> {
  return new Promise((resolve, reject) =>
    client[method](request, meta, { deadline: Date.now() + 30_000 }, (err: grpc.ServiceError | null, answer: any) => (err ? reject(err) : resolve(answer))));
}

const control = `${host}:${ports[0]}`;
const sessions = new v1.control.SessionService(control, credentials, options);
const opened = await call(sessions, "OpenSession", { client_name: "typescript-example", protocol_version: "1.0" });
for (const t of opened.tokens) { // A token for every plane.
  metadata[t.plane] = new grpc.Metadata();
  metadata[t.plane].set("x-pawaanpu-session", opened.session.id);
  metadata[t.plane].set("x-pawaanpu-token", t.token);
}
const workspaces = new v1.control.WorkspaceService(control, credentials, options);
const ws = (await call(workspaces, "CreateWorkspace", { name: "typescript" })).workspace.id;
try {
  const executions = new v1.control.ExecutionService(control, credentials, options);
  const x = (await call(executions, "Start", { workspace_id: ws, command })).execution.id;
  const logs = new v1.events.LogService(`${host}:${ports[2]}`, credentials, options);
  process.exitCode = 1;
  for await (const m of logs.StreamExecutionLogs({ execution_id: x, follow: true }, metadata.PLANE_EVENTS)) {
    if (m.chunk) (m.chunk.stream === "LOG_STREAM_STDERR" ? process.stderr : process.stdout).write(m.chunk.data);
    if (m.end) process.exitCode = m.end.exit_code;
  }
  logs.close();
  executions.close();
} finally {
  await call(workspaces, "DestroyWorkspace", { workspace_id: ws, force: true });
  workspaces.close();
  sessions.close();
}
