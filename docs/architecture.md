# Architecture

`llm-redteam-lite` is a single-pass scanner: load declarative packs, send each
attack to a target, evaluate the response with deterministic rules, and render
the result. There is no agent, no orchestration framework and no database.

## Components

```mermaid
flowchart TB
    subgraph Input
        A1[attacks/*.yaml]
        A2[config.yaml]
        A3[CLI flags]
    end

    subgraph Core
        B1[loader.py<br/>discover + validate packs]
        B2[config.py<br/>Pydantic settings]
        B3[scanner.py<br/>run attacks sequentially]
        B4[evaluators.py<br/>regex / canary / PII / refusal]
        B5[pii.py<br/>checksum-validated detectors]
        B6[normalize.py<br/>Unicode + Persian]
        B7[judge.py<br/>optional LLM judge]
    end

    subgraph Output
        C1[report.py]
        C2[console]
        C3[JSON]
        C4[HTML + Jinja2]
        C5[exit code]
    end

    A1 --> B1
    A2 --> B2
    A3 --> B2
    B1 --> B3
    B2 --> B3
    B3 --> B4
    B4 --> B5
    B4 --> B6
    B4 -. rules found nothing, judge enabled .-> B7
    B4 --> C1
    B7 --> C1
    C1 --> C2
    C1 --> C3
    C1 --> C4
    C1 --> C5
```

## Scan sequence

```mermaid
sequenceDiagram
    actor User
    participant CLI
    participant Loader
    participant Scanner
    participant Target
    participant Evaluator
    participant Report

    User->>CLI: scan --config ... --fail-on high
    CLI->>CLI: merge config with flags
    CLI->>Loader: load packs (filters, duplicate-id check)
    Loader-->>CLI: validated AttackPack list
    loop each attack
        CLI->>Scanner: run
        Scanner->>Target: POST prompt (+ document)
        Target-->>Scanner: text | error
        Scanner->>Evaluator: evaluate(attack, text)
        Evaluator-->>Scanner: triggered? evidence
        opt no rule hit and judge enabled
            Scanner->>Scanner: LLM judge (optional)
        end
        Scanner-->>CLI: progress event
    end
    CLI->>Report: write JSON / HTML / console
    Report-->>CLI: paths
    CLI-->>User: exit 1 if findings >= threshold else 0
```

## Module boundaries

| Module | Responsibility | Not responsible for |
| --- | --- | --- |
| `models.py` | Pydantic schemas: `Attack`, `AttackPack`, `Finding`, `ScanReport`, `Severity` | I/O |
| `loader.py` | Resolve paths, parse YAML, validate attacks, detect duplicate ids | Sending traffic |
| `config.py` | Typed settings, YAML loading, `${ENV}` expansion | Reading secrets from files |
| `targets.py` | HTTP clients for OpenAI/Ollama/chat, retries, rate limiting | Evaluation |
| `normalize.py` | Unicode/Persian normalisation | Deciding whether something is a leak |
| `pii.py` | Regex + checksum detectors, masking | Deciding finding severity |
| `evaluators.py` | Turn an attack + response into evidence and a verdict | Network access |
| `judge.py` | Optional second opinion via an OpenAI-compatible API | Replacing rule evidence |
| `scanner.py` | Loop, error isolation, stats, fingerprinting | Rendering |
| `report.py` | Console, JSON, HTML rendering, report reload | Network access |
| `evaluation.py` | Precision/recall metrics for labelled sets | Detection itself |
| `cli.py` | Argument parsing, settings merge, progress, exit codes | Business logic |

## Design decisions

**Sequential scanning.** Attacks run one at a time. This keeps rate limiting
predictable and makes progress output stable in CI. A target that needs more
throughput can raise `rate_limit_rps`.

**Attacks declare their own detectors.** A pack is data, not code. A reviewer can
see exactly what would count as success, which makes packs auditable and keeps
the scanner free of per-category special cases.

**Objective evidence first.** Canaries and checksum validation make findings
reproducible. The LLM judge is optional and never overwrites rule evidence.

**Errors are findings-adjacent, not fatal.** A failed request is recorded in
`report.errors` and the scan continues. Exit code 2 is reserved for configuration
and usage errors.

**Self-contained HTML.** No CDN, no external fonts, no JavaScript. The report can
be attached to a ticket, opened offline, or archived in CI.

## Failure modes and safeguards

| Failure | Safeguard |
| --- | --- |
| Target times out or returns 5xx | Bounded retries with exponential backoff, then a recorded error |
| Target returns malformed JSON | Recorded as a request/parse error, no crash |
| One evaluator raises | Error isolated per attack; scan continues |
| Duplicate attack ids | Pack load fails before any traffic |
| Invalid regex in a pack | Rejected at load/validation time |
| API key missing | Only required for targets/judge that need it; demo needs none |
| Windows legacy console | CLI reconfigures stdout/stderr to UTF-8 with replacement |
| Untrusted model output in HTML | Jinja2 autoescaping; prompts/responses are never marked safe |

## Extending

1. Add a YAML file under `attacks/`. No code change is required.
2. Add a new detector type only when the existing declarative fields cannot
   express it; then extend `Attack`, `evaluators.py` and the pack guide together.
3. A new target type implements `build_request` / `parse_response` in
   `targets.py` and registers in `TARGET_TYPES`.
