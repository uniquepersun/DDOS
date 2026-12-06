# Security policy

This project is a DDoS protection layer, so its own security matters. Report a vulnerability privately by email to the repository owner (address on the GitHub profile) or through GitHub's "Report a vulnerability" button. Please do not open a public issue for it. Expect an answer within a few days.

What is in scope: the proxy, the control API and dashboard, origin validation, the detector. Findings from the internal review, and what was done, are in [docs/security-review.md](docs/security-review.md); assumptions and limits are in [docs/threat-model.md](docs/threat-model.md).

Deployment rules: never expose the dashboard port (8000) publicly; always set `DASHBOARD_TOKEN`; never use `TRUST_XFF=1` outside a one-machine demo.
