#!/usr/bin/env python3
"""Execute a command on a runtime with the bindings created by generate.sh.

    PAWAANPU_CERT=alice.crt PAWAANPU_KEY=alice.key PAWAANPU_CA=ca.crt \\
        ./example.py build1.example.org -- make --version
"""
import hashlib
import os
import sys

import grpc

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "gen"))

from v1.common import identity_pb2  # noqa: E402
from v1.control import (execution_pb2, execution_pb2_grpc, session_pb2, session_pb2_grpc,  # noqa: E402
                        transfer_pb2, transfer_pb2_grpc, workspace_pb2, workspace_pb2_grpc)
from v1.common import capabilities_pb2  # noqa: E402
from v1.data import archive_pb2, file_pb2_grpc  # noqa: E402
from v1.events import logs_pb2, logs_pb2_grpc  # noqa: E402

PLANES = {identity_pb2.PLANE_CONTROL: 8443, identity_pb2.PLANE_DATA: 8444, identity_pb2.PLANE_EVENTS: 8445}


def read(name):
    with open(os.environ[name], "rb") as f:
        return f.read()


class Client:
    """A connection and a token for every plane."""

    def __init__(self, host):
        cred = grpc.ssl_channel_credentials(read("PAWAANPU_CA"), read("PAWAANPU_KEY"), read("PAWAANPU_CERT"))
        ports = [int(p) for p in os.environ.get("PAWAANPU_PORTS", "8443,8444,8445").split(",")]
        options = []
        if os.environ.get("PAWAANPU_SERVER_NAME"):
            options.append(("grpc.ssl_target_name_override", os.environ["PAWAANPU_SERVER_NAME"]))
        self.channels = {plane: grpc.secure_channel(f"{host}:{port}", cred, options) for plane, port in zip(PLANES, ports)}
        s = session_pb2_grpc.SessionServiceStub(self.channels[identity_pb2.PLANE_CONTROL]).OpenSession(
            session_pb2.OpenSessionRequest(client_name="python-example", protocol_version="1.0"), timeout=10)
        self.session = s.session.id
        # For the sessions longer than expires_at call RenewSession with renew_token.
        self.tokens = {t.plane: t.token for t in s.tokens}

    def metadata(self, plane, *more):
        return [("x-pawaanpu-session", self.session), ("x-pawaanpu-token", self.tokens[plane]), *more]

    def control(self, method, request):
        return method(request, timeout=30, metadata=self.metadata(identity_pb2.PLANE_CONTROL))

    def write_file(self, workspace, path, content):
        """Prepare on the control plane, send on the data plane."""
        p = self.control(transfer_pb2_grpc.TransferControlServiceStub(self.channels[identity_pb2.PLANE_CONTROL]).PrepareUpload,
                         transfer_pb2.PrepareUploadRequest(workspace_id=workspace, destination=path, kind=transfer_pb2.TRANSFER_KIND_FILE,
                                                           compression=capabilities_pb2.COMPRESSION_NONE))

        def chunks():
            for i in range(0, len(content), p.chunk_size):
                yield archive_pb2.UploadChunk(data=content[i:i + p.chunk_size])
            # Without the trailer the file isn't published.
            yield archive_pb2.UploadChunk(trailer=archive_pb2.Trailer(sha256=hashlib.sha256(content).hexdigest(), size=len(content)))

        return file_pb2_grpc.FileTransferServiceStub(self.channels[identity_pb2.PLANE_DATA]).UploadFile(
            chunks(), metadata=self.metadata(identity_pb2.PLANE_DATA, ("x-pawaanpu-transfer", p.transfer.id),
                                             ("x-pawaanpu-transfer-token", p.transfer_token)))


def main():
    host, command = sys.argv[1], sys.argv[3:]
    c = Client(host)
    control = c.channels[identity_pb2.PLANE_CONTROL]
    workspaces = workspace_pb2_grpc.WorkspaceServiceStub(control)
    ws = c.control(workspaces.CreateWorkspace, workspace_pb2.CreateWorkspaceRequest(name="python")).workspace.id
    try:
        c.write_file(ws, "hello.txt", b"hello from Python\n")
        x = c.control(execution_pb2_grpc.ExecutionServiceStub(control).Start,
                      execution_pb2.StartRequest(workspace_id=ws, command=command)).execution.id
        stream = logs_pb2_grpc.LogServiceStub(c.channels[identity_pb2.PLANE_EVENTS]).StreamExecutionLogs(
            logs_pb2.StreamExecutionLogsRequest(execution_id=x, follow=True), metadata=c.metadata(identity_pb2.PLANE_EVENTS))
        for m in stream:  # After an interruption repeat with offset=m.next_offset.
            kind = m.WhichOneof("message")
            if kind == "chunk":
                out = sys.stderr if m.chunk.stream == logs_pb2.LOG_STREAM_STDERR else sys.stdout
                out.buffer.write(m.chunk.data)
                out.flush()
            elif kind == "end":
                return m.end.exit_code
        return 1
    finally:
        c.control(workspaces.DestroyWorkspace, workspace_pb2.DestroyWorkspaceRequest(workspace_id=ws, force=True))


if __name__ == "__main__":
    sys.exit(main())
