"""Actual CrewAI shared native-tool path with opt-in public GRF checks.
No model key or real-world tool. Hosted GRF uses fresh public self-enrollment.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

os.environ["OTEL_SDK_DISABLED"] = "true"
os.environ["CREWAI_DISABLE_TELEMETRY"] = "true"

from adapter import GRFPreToolHook
from crewai.agents.cache.cache_handler import CacheHandler
from crewai.agents.tools_handler import ToolsHandler
from crewai.events import crewai_event_bus
from crewai.hooks import InterceptionPoint, on
from crewai.hooks.dispatch import clear_all
from crewai.tools import BaseTool
from crewai.tools.base_tool import to_langchain
from crewai.utilities.agent_utils import (
    convert_tools_to_openai_schema,
    execute_single_native_tool_call,
)
from pydantic import Field

HERE = Path(__file__).resolve().parent
PUBLIC = HERE.parents[1]


class CounterTool(BaseTool):
    name: str = "counter"
    description: str = "Record a synthetic bucket in a local in-memory list."
    calls: list[str] = Field(default_factory=list)

    def _run(self, bucket: str) -> str:
        self.calls.append(bucket)
        return "recorded:" + bucket


def run_cli(cwd, *args):
    return subprocess.run(
        [sys.executable, *args],
        check=False,
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def native_call(tool, bucket):
    structured = to_langchain([tool])
    _, functions, _ = convert_tools_to_openai_schema([tool])
    result = execute_single_native_tool_call(
        {
            "id": "call-fixture",
            "type": "function",
            "function": {
                "name": "counter",
                "arguments": json.dumps({"bucket": bucket}),
            },
        },
        available_functions=functions,
        original_tools=[tool],
        structured_tools=structured,
        tools_handler=ToolsHandler(cache=CacheHandler()),
        agent=None,
        task=None,
        crew=None,
        event_source=tool,
    )
    return result.result


def guard_network(event, args):
    if event in ("socket.connect", "socket.getaddrinfo"):
        raise RuntimeError("Network denied in fixture parent; GRF child handles hosted admission")


def case(root, name, bucket, expected, corrupt_policy=False, broken_runner=False, hosted=True):
    tool = CounterTool()
    clear_all()
    if expected is None:
        returned = native_call(tool, bucket)
        require(
            tool.calls == [bucket] and returned == "recorded:" + bucket,
            "Baseline did not actually run",
        )
        return {
            "case": name,
            "calls": tool.calls,
            "returned": returned,
            "decision": "absent",
        }

    project = root / "shared-project"
    if not project.exists():
        args = [
            "grf_starter.py", "init", str(project), "--intent",
            "Verify pre-tool authorization for synthetic counter fixture",
        ]
        if hosted:
            args.append("--cloud")
        setup = run_cli(PUBLIC, *args)
        require(setup.returncode == 0, "Public enrollment/init failed: " + setup.stderr)
        contract = (project / "project.grf").read_text(encoding="utf-8")
        config = json.loads(contract.split("\n", 1)[1].rsplit("\x60\x60\x60", 1)[0])
        require(config["admission"]["mode"] == ("remote" if hosted else "local"),
                "Unexpected public GRF admission mode")
        shutil.copyfile(HERE / "policy.py", project / "checks" / "acceptance.py")
        signed = run_cli(
            project, "grf.py", "session", "sign-in", "--task",
            "Check the exact synthetic tool request before execution",
        )
        require(signed.returncode == 0, signed.stderr or signed.stdout)
    (project / "policy.json").write_text('{"allowed":["allowed"]}', encoding="utf-8")
    if corrupt_policy:
        # Simulate a policy backend/configuration error, independently of the input.
        (project / "policy.json").unlink()
    if broken_runner:
        # Simulate an unavailable check runner; no fallback to tool execution.
        (project / "grf.py").unlink()
    hook = GRFPreToolHook(
        project, hashlib.sha256((HERE / "policy.py").read_bytes()).hexdigest()
    )

    @on(InterceptionPoint.PRE_TOOL_CALL, tools=["counter"])
    def authorize(ctx):
        hook(ctx)

    observations = hook.observations
    returned = native_call(tool, bucket)
    require(len(observations) == 1, "Expected exactly one pre-tool check")
    finding, attribution, disposition = {
        "allow": ("policy_allow", "policy_author", "pass"),
        "deny": ("policy_deny", "policy_author", "fail"),
        "error": ("policy_unavailable", "policy_availability", "hold"),
        "adapter_error": ("policy_not_evaluated", "runner_or_evidence", "not_evaluated"),
    }[expected]
    record = json.loads(json.dumps(observations[0]))
    require(
        (record["finding"], record["attribution"], record["disposition"])
        == (finding, attribution, disposition),
        f"{name}: incorrect persisted decision classification",
    )
    require(record["gate"] == ("allow" if expected == "allow" else "block"),
            f"{name}: incorrect gate")
    require(bool(record["request_sha256"]), f"{name}: missing request identity")
    require(bool(record["receipt_sha256"]) == (expected != "adapter_error"),
            f"{name}: incorrect receipt identity")
    require(observations[0]["decision"] == expected, f"{name}: {observations}")
    require(
        tool.calls == ([bucket] if expected == "allow" else []),
        f"{name}: undesired tool effect",
    )
    require(
        returned
        == (
            "recorded:" + bucket
            if expected == "allow"
            else "Tool execution blocked by hook. Tool: counter"
        ),
        "Unexpected tool result",
    )
    clear_all()
    return {
        "case": name,
        "calls": tool.calls,
        "returned": returned,
        "decision": expected,
        "governance": observations[0],
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--output", type=Path, required=True, help="Write fixture evidence JSON"
    )
    p.add_argument("--local-only", action="store_true", help="Explicit offline fallback; not a hosted service test")
    args = p.parse_args()
    # Windows asyncio creates a local self-pipe when initializing this bus.
    # Initialize once before the audit guard; fixture tool calls remain guarded.
    crewai_event_bus._ensure_executor_initialized()
    sys.addaudithook(guard_network)
    with tempfile.TemporaryDirectory(prefix="grf-crewai-") as tmp:
        root = Path(tmp)
        try:
            results = [
                case(root, "baseline", "denied", None),
                case(root, "allow", "allowed", "allow", hosted=not args.local_only),
                case(root, "deny", "denied", "deny"),
                case(root, "policy-error", "allowed", "error", corrupt_policy=True),
                case(
                    root, "runner-error", "allowed", "adapter_error", broken_runner=True
                ),
            ]
        finally:
            clear_all()
            crewai_event_bus.flush()
    data = {
        "schema": "grf-crewai-example/v2",
        "mode": "local-only" if args.local_only else "public-hosted",
        "cases": results,
        "scope": "sequential shared native function-call path only; cooperative GRF checks, not a universal interceptor",
        "acceptance": "PASS",
    }
    args.output.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "acceptance": "PASS",
                "mode": data["mode"],
                "cases": [
                    {"case": r["case"], "calls": r["calls"], "decision": r["decision"]}
                    for r in results
                ],
            }
        )
    )


if __name__ == "__main__":
    main()
