# CrewAI pre-tool checks with GRF

This optional integration uses CrewAI's documented
[PRE_TOOL_CALL hook](https://github.com/crewAIInc/crewAI/blob/4230b2b92d6173cbbba11b6dc3044351337e1af1/docs/edge/en/learn/tool-hooks.mdx)
and the public GRF 0.6.1 acceptance runner with hosted admission. It does not modify CrewAI
or require a GRF dependency for other programs. No pre-existing account, owner credentials, model API key or real-world tool action is needed. The demo automatically creates one public project through documented self-service enrollment.

The concrete example is a synthetic in-memory counter. Without a pre-tool
policy, a denied request executes. With the opt-in hook, allowed input reaches
the tool body; denied input, unavailable policy and unavailable GRF runner do
not. A tool result or a framework "Tool Completed" event is not itself proof
that the effect happened: the test inspects the actual counter and check
receipts.

## Reproduce the example

Prerequisites: Git, uv, and Python 3.12. Run from a checkout of this GRF
repository containing this example. Clone CrewAI into a sibling directory
and pin the exact tested main-tree revision:

```bash
git clone https://github.com/crewAIInc/crewAI.git ../crewai-reference
git -C ../crewai-reference checkout --detach 4230b2b92d6173cbbba11b6dc3044351337e1af1
cd ../crewai-reference
uv sync --locked --package crewai --no-default-groups --python 3.12
cd ../grf-downstream
```

If your GRF checkout has another directory name, return to that directory
instead. Then use the installed CrewAI environment to run the demo (no model
or API key is used):

Linux/cloud (requires direct DNS/TLS access to the public GRF authority and a host that supports GRF's managed-process supervisor):

```bash
../crewai-reference/.venv/bin/python examples/crewai-tool-governance/demo.py --output crewai-evidence.json
```

This uses the public service by default. The official `grf_starter.py init --cloud`
path creates a fresh project and locally generated credential; the client
sends only the documented public admission requests to the public authority.
See [HOSTED.grf](../../HOSTED.grf). No private service, owner credential,
or special PC setup is required. The demo uses one temporary enrolled
project, and removes its local files afterward. The service-side enrollment
expires on its documented schedule; don't repeatedly enroll to load-test it.
The fixture's policy runs in the cloud worker; the hosted service
grants checked action admission, and does not itself judge the policy's
truth. `--local-only` is an explicit offline fallback and is not a successful
hosted test. Never commit credentials or fixture receipts containing real data.

The candidate CI workflow runs the same two commands on an ordinary GitHub-hosted Ubuntu runner, using locked dependencies and one temporary public enrollment. It runs for same-repository PRs or manual dispatch, never arbitrary fork PRs. No secrets are supplied. A successful local-only control is not a successful hosted check.

Expected final summary on a supported runtime (not a claim that hosted execution has passed):

| Case | Actual calls | Gate |
| --- | --- | --- |
| Baseline without a hook | `["denied"]` | absent |
| Allow | `["allowed"]` | allow |
| Deny | `[]` | deny |
| Policy missing | `[]` | error |
| GRF runner missing | `[]` | adapter error |

The output JSON includes actual GRF check receipts and request/receipt hashes
for the three cases where the runner produced them. One fresh temporary project is shared across the sequential cases and removed afterward. Evidence remains in the supplied
output file. Do not use real customer data in the example or commit your
generated evidence.

## Decision records

Each evaluated request returns a JSON-serializable record that separates the
finding (what validated evidence shows), attribution (the source category, not
a cryptographic identity or personal blame), and disposition (the adapter's
decision status). All non-pass dispositions block the tool; hold does not mean
that CrewAI pauses or resumes the workflow.

| Finding | Attribution | Disposition | Gate |
| --- | --- | --- | --- |
| policy_allow | policy_author | pass | allow |
| policy_deny | policy_author | fail | block |
| policy_unavailable | policy_availability | hold | block |
| policy_not_evaluated | runner_or_evidence | not_evaluated | block |

A malformed or inconsistent receipt, unknown decision, lost runner or invalid
request cannot be attributed to a policy author. The test checks the persisted
record after JSON serialization and the real counter effect separately. The
record is a pre-execution finding, not evidence that the tool ran. The caller
owns durable storage, policy identity, and any retry/review process.

## Use the hook in your trusted project

The small `adapter.py` is separate from the fixture. Initialize a local GRF
project, sign in, and supply one real acceptance check that reads the
`request.json` (tool name and exact arguments) and returns a JSON object on
stdout containing `decision` and SHA-256 of those request bytes. Exit zero only
for allow. The demo's `policy.py` is a deliberately narrow fixture, not a
production policy. Pin your reviewed acceptance script SHA-256. Import the
adapter from this example directory and register it explicitly for your
chosen tools/crew:

```python
from pathlib import Path
import hashlib
from crewai.hooks import on, InterceptionPoint
from adapter import GRFPreToolHook

project = Path("/path/to/your/initialized/grf/project")
policy_sha = hashlib.sha256((project / "checks/acceptance.py").read_bytes()).hexdigest()
gate = GRFPreToolHook(project, policy_sha)


@on(InterceptionPoint.PRE_TOOL_CALL, tools=["counter"])
def authorize(ctx):
    gate(ctx)
```

The adapter requires a successful counted GRF check, exact request digest
and script hash in the receipt, matching receipt bytes, and explicit allow.
Anything else raises CrewAI's `HookAborted`. Keep a single adapter/project,
one trusted writer, and no later hook that mutates approved arguments.
The ephemeral example is sequential. Real deployments must own the policy
and configuration, protect credentials/receipt storage, and separately
evaluate concurrency, time-of-check/time-of-use, and other call paths.

## Scope and limits

- This exercises CrewAI's **shared native function-call path** via the same
  helper its maintained native hook contract tests use. It does not evaluate
  every adapter, flow tool action, cache path, or interleaved execution.
- The request is checked before the tested tool body. This is a cooperative
  check with hosted cooperative admission, not an independent authorization authority, immutable
  security ledger, rollback system, or arbitrary code sandbox.
- A denied result only proves prevention where the documented hook actually
  runs. Open CrewAI PRs [#7372](https://github.com/crewAIInc/crewAI/pull/7372),
  [#6030](https://github.com/crewAIInc/crewAI/pull/6030) and
  [#10259](https://github.com/crewAIInc/crewAI/pull/10259) address other hook
  coverage or decision-contract concerns. This example does not close
  [#5888](https://github.com/crewAIInc/crewAI/issues/5888), replace the neutral
  contract proposals, or claim approval from CrewAI maintainers.
