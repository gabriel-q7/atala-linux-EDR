#!/usr/bin/env python3
"""Synthetic sensor for the CLI end-to-end test.

Connects to a collector socket and sends a Hello, three synthetic events,
Stats and Goodbye using the atala-sensor wire format (u32 little-endian
length + JSON). Loads nothing and needs no privileges. The second event's
process name contains an ANSI escape to check terminal sanitizing.

Usage: fake_sensor.py SOCKET_PATH
"""
import json
import socket
import struct
import sys
import time


def send(sock, message):
    data = json.dumps(message).encode()
    sock.sendall(struct.pack("<I", len(data)) + data)


def connect(path):
    for _ in range(100):
        sock = socket.socket(socket.AF_UNIX)
        try:
            sock.connect(path)
            return sock
        except OSError:
            sock.close()
            time.sleep(0.1)
    sys.exit("collector socket did not appear")


def main():
    sock = connect(sys.argv[1])
    caps = {
        "kernel_release": "test", "kernel_supported": True, "btf": False,
        "tracefs": None, "tracefs_unreadable": None, "tracepoints": [],
        "unprivileged_bpf_disabled": None, "lockdown": None,
        "capabilities": {"bpf": False, "perfmon": False, "sys_admin": False},
        "euid": 0,
    }
    send(sock, {"type": "hello", "body": {
        "protocol": 1, "sensor_version": "fake", "sources": ["process_exec", "network"],
        "capabilities": caps}})
    now = time.time_ns()

    def proc(comm):
        return {"pid": 4242, "tid": 4242, "uid": 1000, "gid": 1000, "comm": comm,
                "ppid": 1, "parent_source": "fork"}

    events = [
        {"kind": "process_exec", "path": "/usr/bin/true", "path_truncated": False},
        {"kind": "net_connect", "local_addr": "127.0.0.1", "local_port": 40000,
         "remote_addr": "127.0.0.1", "remote_port": 9},
        {"kind": "process_exit"},
    ]
    for i, data in enumerate(events, start=1):
        comm = "fake\x1b[31m" if i == 2 else "fake"
        send(sock, {"type": "event", "body": {
            "seq": i, "time_unix_ns": now + i, "boot_ns": i, "process": proc(comm), "data": data}})
    send(sock, {"type": "stats", "body": {
        "ring_drops": 5, "records_read": 3, "decode_errors": 0, "queue_drops": 1,
        "events_sent": 3, "lineage_entries": 0, "lineage_overflow": 0}})
    send(sock, {"type": "goodbye", "body": {"reason": "fake done"}})
    sock.close()


if __name__ == "__main__":
    main()
