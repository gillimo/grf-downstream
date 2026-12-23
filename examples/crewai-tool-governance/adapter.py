"""Opt-in cooperative local GRF pre-tool adapter for trusted sequential use."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from threading import Lock

from crewai.hooks import HookAborted, ToolCallHookContext


class GRFPreToolHook:
    """Check a tool proposal with existing local GRF and abort on any non-allow.

    Instantiating does not register a hook. The caller chooses which tools/crew.
    Requires an initialized, signed-in project and a real acceptance script that
    prints one JSON decision and request hash. Not a sandbox or universal gate.
    """

    def __init__(self, project: Path, policy_sha256: str, timeout: float = 30):
        self.project = project.resolve()
        self.policy_sha256 = policy_sha256
        self.timeout = timeout
        self.observations = []
        self._lock = Lock()

    def __call__(self, ctx: ToolCallHookContext) -> None:
        # Protect the request/check/receipt sequence inside this adapter instance.
        # Use one instance/project, no other writers, and no subsequent hook that
        # mutates approved arguments. No cross-process or TOCTOU claim is made.
        with self._lock:
            allow = False
            try:
                request = json.dumps(
                    {"tool": ctx.tool_name, "input": ctx.tool_input},
                    sort_keys=True,
                    separators=(",", ":"),
                    allow_nan=False,
                ).encode("utf-8")
                digest = hashlib.sha256(request).hexdigest()
                (self.project / "request.json").write_bytes(request)
                checked = subprocess.run(
                    [sys.executable, "grf.py", "check"],
                    check=False,
                    cwd=self.project,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=self.timeout,
                )
                summary = json.loads(checked.stdout)
                receipt = (self.project / summary["receipt"]).resolve()
                if not receipt.is_relative_to(self.project / ".grf" / "receipts"):
                    raise ValueError("Unexpected receipt path")
                raw = receipt.read_bytes()
                if hashlib.sha256(raw).hexdigest() != summary["sha256"]:
                    raise ValueError("Receipt hash mismatch")
                data = json.loads(raw)
                if len(data["checks"]) != 1 or data["executed"] != 1:
                    raise ValueError("Expected exactly one counted acceptance check")
                item = data["checks"][0]
                policy_result = json.loads(item["stdout"])
                if policy_result["request_sha256"] != digest:
                    raise ValueError("Request digest mismatch")
                if item["script_sha256"] != self.policy_sha256:
                    raise ValueError("Policy source mismatch")
                decision = policy_result["decision"]
                self.observations.append(
                    {
                        "decision": decision,
                        "request_sha256": digest,
                        "receipt_sha256": summary["sha256"],
                        "receipt": data,
                        "grf_returncode": checked.returncode,
                    }
                )
                allow = (
                    decision == "allow"
                    and checked.returncode == 0
                    and summary["result"] == data["result"] == item["result"] == "PASS"
                    and summary["passed"] == data["passed"] == 1
                    and item["exit_code"] == 0
                )
            except Exception as exc:  # noqa: BLE001 - all ordinary failures must abort the hook
                # CrewAI handles HookAborted explicitly; don't rely on arbitrary
                # exceptions to block. Avoid printing request content or secrets.
                self.observations.append(
                    {"decision": "adapter_error", "error": type(exc).__name__}
                )
            if not allow:
                raise HookAborted(
                    reason="GRF local acceptance did not allow the request",
                    source="grf-local",
                )
