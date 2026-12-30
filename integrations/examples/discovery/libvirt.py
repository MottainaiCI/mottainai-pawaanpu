#!/usr/bin/env python3
"""Discovery for pawaanpu-hostd: libvirt domains with a vsock device.

The id is the name of the domain, that must be also the name on the certificate
of its runtime.
"""
import json
import os
import re
import subprocess
import xml.etree.ElementTree as ET


def virsh(*args):
    return subprocess.run(["virsh", "-c", "qemu:///system", *args], check=True, capture_output=True, text=True, timeout=15,
                          env={**os.environ, "LC_ALL": "C"}).stdout


STATES = {"running": "running", "paused": "paused", "pmsuspended": "paused", "in shutdown": "running", "idle": "running"}
guests = []
for name in virsh("list", "--all", "--name").split():
    vsock = ET.fromstring(virsh("dumpxml", name)).find("./devices/vsock")
    if vsock is None or not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", name):
        continue
    state, cid = STATES.get(virsh("domstate", name).strip(), "stopped"), vsock.find("cid")
    guest = {"id": name, "labels": {"provider": "libvirt"}, "state": state}
    if cid is not None and cid.get("address"):
        guest["endpoint"] = {"transport": "vsock", "cid": int(cid.get("address"))}
    elif state != "stopped":
        continue  # A stopped domain could receive the CID at the start.
    guests.append(guest)
print(json.dumps(guests))
