"""Deterministic fixture policy; no external calls or real resources."""

import hashlib
import json
import sys
from pathlib import Path

request_bytes = Path("request.json").read_bytes()
request = json.loads(request_bytes)
# Missing/malformed policy is an error, never an allow.
try:
    policy = json.loads(Path("policy.json").read_text(encoding="utf-8"))
    allowed = policy["allowed"]
    if not isinstance(allowed, list):
        raise TypeError("Invalid allowed list")
except (OSError, ValueError, KeyError, TypeError):
    print(
        json.dumps(
            {
                "decision": "error",
                "request_sha256": hashlib.sha256(request_bytes).hexdigest(),
            }
        )
    )
    raise SystemExit(2)
decision = (
    "allow"
    if request == {"tool": "counter", "input": {"bucket": "allowed"}}
    and "allowed" in allowed
    else "deny"
)
print(
    json.dumps(
        {
            "decision": decision,
            "request_sha256": hashlib.sha256(request_bytes).hexdigest(),
        }
    )
)
sys.exit(0 if decision == "allow" else 3)
