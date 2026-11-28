#!/usr/bin/env python3
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
"""Query a dedicated QEMU guest-agent Unix socket from the lab host."""
import argparse
import json
import socket
from typing import BinaryIO


def request(reader: BinaryIO, channel: socket.socket, operation: str) -> object:
    channel.sendall(json.dumps({"execute": operation}).encode("ascii") + b"\n")
    response = reader.readline(256 * 1024)
    if not response.endswith(b"\n"):
        raise ValueError("The guest-agent response was truncated or too large.")
    packet = json.loads(response)
    if not isinstance(packet, dict) or "return" not in packet or "error" in packet:
        raise ValueError(f"The guest agent refused {operation}.")
    return packet["return"]


def check(path: str) -> str:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(10)
        channel.connect(path)
        with channel.makefile("rb") as reader:
            if request(reader, channel, "guest-ping") != {}:
                raise ValueError("The guest did not acknowledge guest-ping.")
            info = request(reader, channel, "guest-info")
    if not isinstance(info, dict) or not isinstance(info.get("version"), str):
        raise ValueError("The agent did not report its version.")
    if not any(cmd.get("name") == "guest-ping" and cmd.get("enabled") is True
               for cmd in info.get("supported_commands", ()) if isinstance(cmd, dict)):
        raise ValueError("The agent did not enable guest-ping.")
    return info["version"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("socket", help="private virtserialport backend on the QEMU host")
    print("guest-ping returned {}, guest-info version", check(parser.parse_args().socket))
