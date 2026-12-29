# Contributing to AVDS

Thanks for considering a contribution! AVDS is an early-stage security project; small, focused, well-tested changes are the easiest to review and merge.

## Code of conduct

By participating you agree to follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

AVDS has **zero runtime dependencies** and needs Python 3.9+.

```bash
git clone https://github.com/Enendugodwin/Civicshield.git
cd Civicshield/avds
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e .
python -m unittest discover -s tests -t .
```

The test suite uses only loopback networking and should stay fast and offline-friendly. If you add a test that binds a port, bind `127.0.0.1` and use an ephemeral port.

## Optional Make targets

From the same avds directory with the virtual environment active, run
`make test` for the suite, `make validate-example` to check the WSUS policy,
or `make quickstart` for the loopback demo. Use `make clean` to remove Python
bytecode caches under the package, examples and tests. The virtual environment
and policy files stay in place.

Override the interpreter with `make test PYTHON=python3` if needed. Without
Make, use the commands above and in the [quickstart](docs/quickstart.md).

## Good first issues

Look for issues labelled **`good first issue`**. Good starting contributions include:

- Example policies for new CVEs (with `patch_required: true` and honest residual risk)
- Docs fixes, diagrams, and quickstart improvements
- Extra tests for schema edge cases, malformed envelopes, and URL/agent-id validation
- Docker Compose demo for controller + agent
- Parser/helpers for CLI output or policy authoring

## Design rules to preserve

Changes must not weaken the safety properties of the project:

- `remediation.patch_required` stays a constant `true`.
- High-risk control kinds still require explicit approval.
- `pending_approval` policies are never distributed.
- Policies are verified before parsing, and invalid policies are rejected even with a valid signature.
- Signature covers canonical bytes including `alg` and `key_id`.
- Errors are structured, stable, and never leak tracebacks or secrets.
- No third-party runtime dependencies without prior discussion.

If your change touches signing, validation, store logic, or the HTTP surface, add or update tests and explain the threat-model impact in the PR.

## Pull requests

1. Fork the repo and create a branch from `main` (e.g. `feat/network-enforcer-interface` or `fix/schema-error-message`).
2. Keep the change focused; one logical change per PR.
3. Run the full test suite locally before opening the PR.
4. Describe **what changed**, **why**, and **how you tested it**.
5. Link related issues (e.g. `Closes #12`).
6. Sign off your commits with `git commit -s` (Developer Certificate of Origin). By signing off you certify you have the right to contribute the code under the Apache-2.0 license.

## Reporting bugs / requesting features

Use the issue templates in `.github/ISSUE_TEMPLATE`. For security vulnerabilities, **do not open a public issue** — follow [SECURITY.md](SECURITY.md).

## Questions and design discussions

Use GitHub Discussions for questions, roadmap ideas, and design-partner interest. Be respectful and assume good intent.
