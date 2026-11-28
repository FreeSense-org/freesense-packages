"""Run the real package hooks and port scripts against isolated local fixtures."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import os
from pathlib import Path
import subprocess
import unittest


class OptionalPortTests(unittest.TestCase):
    def run_script(self, name):
        root = Path(__file__).resolve().parents[1]
        if os.name == "nt":
            command = ["docker", "run", "--rm", "--pull=never", "--network", "none",
                       "-v", f"{root}:/package:ro", "-w", "/package", "php:8.6.0-cli"]
        else:
            command = []
        subprocess.run([*command, "sh", f"tests/{name}"], cwd=root, check=True)

    def test_qemu_guest_agent_lifecycle(self):
        self.run_script("qemu_guest_agent.sh")

    def test_adguardhome_supported_and_mismatched_binaries(self):
        self.run_script("adguardhome_abi.sh")
