# GRF downstream

GRF is a public, MIT-licensed client for cooperative project checks, durable task sessions, local evidence receipts and authenticated cloud admission.

## Get started

- [Latest published release](https://github.com/gillimo/grf-downstream/releases/latest): download the client ZIP and matching SHA-256 checksum from the release page.
- [Quickstart](QUICKSTART.grf): use the release's matching quickstart for Python prerequisites, setup, a real acceptance check and task completion.
- [README.grf](README.grf): supported workflows, version-specific requirements and limitations.
- [Hosted admission](HOSTED.grf) and [Security and boundaries](SECURITY.grf): read before adapting the client to a real environment.

Verify the published archive checksum, extract it, and run `python verify_release.py` from the extracted client. Follow the documentation included in that release. A new project's starter acceptance check is intentionally failing until you implement a meaningful application check.

The hosted public service provides cooperative, authenticated admission. This is not a universal command interceptor, OS sandbox, independently verified test oracle, or guarantee of availability. Do not include secrets in local evidence. The public client license does not extend to private service implementation or policies.

## Optional examples

The open [CrewAI pre-tool governance example PR](https://github.com/gillimo/grf-downstream/pull/6) demonstrates one native tool-call path with a synthetic counter. Its source and exact CI run are in the PR, and it may not be included in a published release. This is not a claim of CrewAI endorsement or universal hook coverage.

[Release history](https://github.com/gillimo/grf-downstream/releases) | [License](LICENSE)
