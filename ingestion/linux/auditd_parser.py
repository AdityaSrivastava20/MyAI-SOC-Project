"""Linux auditd EXECVE/SYSCALL log parser."""

from __future__ import annotations

import re
from typing import Any

from ingestion import normalize_event

SUSPICIOUS_CMD_TOKENS = ("curl ", "wget ", "| bash", "| sh", "nc -e", "chmod +x", "/tmp/", "python -c")


def parse_auditd_log(line: str) -> dict[str, Any]:
    """Parse a Linux auditd line and flag suspicious command executions."""
    cmd_match = re.search(r'cmd="?([^"]+)"?', line)
    uid_match = re.search(r"uid=(\S+)", line)
    cmd = cmd_match.group(1) if cmd_match else line.strip()
    is_suspicious = any(tok in cmd.lower() for tok in SUSPICIOUS_CMD_TOKENS)
    return normalize_event({
        "source_type": "linux_auditd",
        "username": uid_match.group(1) if uid_match else None,
        "command": cmd,
        "event_type": "suspicious_command" if is_suspicious else "process_exec",
        "message": line.strip(),
    })
