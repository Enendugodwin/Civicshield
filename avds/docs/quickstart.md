# Quickstart

AVDS has zero runtime dependencies and needs Python 3.9+.

## 1. Clone and install

```bash
git clone https://github.com/Enendugodwin/Civicshield.git
cd Civicshield/avds
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e .
python -m unittest discover -s tests -t .
```

## 2. Run the demo script

```bash
python examples/quickstart.py
```

This starts a loopback controller on a free port, validates the example WSUS policy, runs one network-agent heartbeat, and shuts the controller down.

## 3. Or run it manually

Terminal 1:

```bash
python -m avds controller --port 8081
```

Terminal 2:

```bash
python -m avds validate examples/policy.wsus.example.json
python -m avds agent --controller-url http://127.0.0.1:8081 \
  --agent-id lab-net-01 --type network --once
```

## 4. Try signed policy ingestion

Secrets must come from environment variables, never files in the repo.

```powershell
$env:AVDS_SIGNING_KEY = "<at least 16 characters from your secret store>"
$env:AVDS_POLICY_KEYS  = '{"lab-2026-01":"<same secret>"}'
python -m avds sign examples/policy.wsus.example.json --key-id lab-2026-01 --key-env AVDS_SIGNING_KEY -o envelope.json
python -m avds controller --port 8081 --policy-keys-env AVDS_POLICY_KEYS
curl.exe -s -X POST http://127.0.0.1:8081/v1/policies -H "Content-Type: application/json" --data-binary "@envelope.json"
```

A `pending_approval` policy is stored but not distributed. A tampered envelope returns `400 signature_error`.

## Next steps

- Read [data-model.md](data-model.md) for every field and invariant.
- Read [architecture.md](architecture.md) for component boundaries.
- See [roadmap.md](roadmap.md) for what is coming next and how to help.
