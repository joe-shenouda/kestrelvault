# Security Policy

KestrelVault contains defensive detection logic only. If you discover a flaw in our CI/CD workflows, deployment scripts, or validation tooling, please report it privately via GitHub Security Advisories rather than opening a public issue.

## Scope

- CI/CD workflows under `.github/workflows/`
- Deployment templates under `deploy/` (Bicep, Logic Apps, workbook, compiled bundles)
- Validation and deployment tooling under `tools/`
- Watchlist and fixture handling

## Handling Detection Content

- Do not test detection logic against production tenants or endpoints without written authorization.
- Purple-team validation commands in `docs/PURPLE_TEAM_VALIDATION.md` are for isolated sandbox environments only.
- Do not include live credentials, tenant IDs, tokens, customer data or sensitive indicators in issues, fixtures, or pull requests.
- Rotate any credential that may have been exposed and preserve relevant audit logs before cleanup.

## Supported Versions

The `main` branch receives security fixes. Please include the affected commit, rule or tool path, impact, and reproduction steps in your advisory report.
