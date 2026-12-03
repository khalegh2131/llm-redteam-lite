# Security policy

## Scope

This policy covers vulnerabilities in `llm-redteam-lite` itself: code execution,
credential leakage, report injection, dependency issues, and unsafe defaults.

It does **not** cover findings produced by scanning a third-party system. A
successful attack against someone else's model is not a vulnerability in this
tool, and we cannot coordinate disclosure for systems we do not control.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Please report privately using GitHub Security Advisories:
`Security` → `Report a vulnerability` on the repository.

Include:

- affected version and Python version,
- a minimal reproduction,
- impact (for example, "HTML report executes model output" or "API key appears in
  JSON"),
- any suggested fix.

Do not open a public issue for an unpatched vulnerability. Do not include real
API keys, personal data, or production endpoints in the report. Use synthetic
values.

Expected timeline: acknowledgement within 5 business days, an initial assessment
within 10, and a coordinated fix/release for confirmed issues. This is a
volunteer-maintained project; timelines are best effort.

## Security properties of this tool

- API keys are read from environment variables named in configuration. They are
  never written to reports or logs by the scanner.
- Reports embed attack prompts and model responses; treat report files as
  sensitive data.
- HTML reports escape all model-controlled text (Jinja2 autoescaping) and load no
  external assets or scripts.
- The optional LLM judge sends attack text and model responses to the configured
  judge endpoint. Do not enable it for data you cannot share with that provider.
- The demo target uses synthetic data only. The canary is a placeholder, not a
  credential.

## Ethical use

This tool is for authorised security testing, research, and defensive evaluation.
Using it against systems without permission may violate law, contracts, or terms
of service. The authors accept no liability for misuse. See the ethics notice in
the README.
