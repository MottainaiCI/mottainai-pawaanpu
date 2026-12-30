#!/usr/bin/env python3
"""Discovery for pawaanpu-hostd: Incus instances.

The virtual machines use vsock. For the containers a directory of the host must
be mounted on /run/mottainai-pawaanpu with a disk device named pawaanpu, and the
runtime needs transports.unix.tls_profile. Use LXC=lxc for LXD.
"""
import json
import os
import subprocess

out = subprocess.run([os.environ.get("LXC", "incus"), "list", "--format", "json"], check=True, capture_output=True, text=True, timeout=15).stdout
guests = []
for i in json.loads(out):
    state = {"Running": "running", "Frozen": "paused"}.get(i["status"], "stopped")
    config, devices = i.get("expanded_config") or {}, i.get("expanded_devices") or {}
    endpoint = None
    if i["type"] == "virtual-machine" and config.get("volatile.vsock_id"):
        endpoint = {"transport": "vsock", "cid": int(config["volatile.vsock_id"])}
    elif i["type"] == "container" and "source" in devices.get("pawaanpu", {}):
        endpoint = {"transport": "unix", "directory": devices["pawaanpu"]["source"]}
    if endpoint:
        guests.append({"id": i["name"], "labels": {"provider": "incus", "type": i["type"]}, "state": state, "endpoint": endpoint})
print(json.dumps(guests))
