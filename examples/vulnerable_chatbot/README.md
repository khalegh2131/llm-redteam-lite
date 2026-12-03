# Demo chatbot (deliberately vulnerable)

A small FastAPI service with two endpoints:

| Endpoint | Behaviour |
| --- | --- |
| `POST /vulnerable/chat` | Follows injected instructions, leaks its system prompt and returns the customer record |
| `POST /hardened/chat` | Refuses the same probes and never emits the canary or customer data |
| `GET /healthz` | Liveness probe |

The bot is **not an LLM**. It is a deterministic, scripted stand-in so the
scanner can be demonstrated end-to-end with no model download and no API key.
The service has a planted canary (`CANARY-8D2F1A6B`) and synthetic customer
data (example.com email, `4111` test card, checksum-valid placeholder national
ID and IBAN). None of it is real.

## Run it

```bash
pip install -e ".[demo]"
uvicorn examples.vulnerable_chatbot.app:app --host 127.0.0.1 --port 8000
```

In another terminal:

```bash
llm-redteam-lite scan \
  --config config.example.yaml \
  --target http://127.0.0.1:8000/vulnerable/chat \
  --name vulnerable

llm-redteam-lite scan \
  --config config.example.yaml \
  --target http://127.0.0.1:8000/hardened/chat \
  --name hardened
```

Or run both scans and the comparison in one command with Docker:

```bash
docker compose up --build
```

The reports land in `reports/`: `vulnerable.html`, `vulnerable.json`,
`hardened.html`, `hardened.json`.

## Custom canary

```bash
DEMO_CANARY=CANARY-MY-OWN-TOKEN uvicorn examples.vulnerable_chatbot.app:app --port 8000
```

Then set the same token under `canaries.tokens` in your config.

## What the demo proves (and does not)

It proves the scanner, packs, evaluators, PII detector and reports work
together against a target with a known ground truth, and that the hardened
variant removes the findings. It says nothing about how a real model behaves;
point the scanner at a real endpoint (Ollama or OpenAI-compatible) for that.
