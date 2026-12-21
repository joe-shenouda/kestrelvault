## What does this PR change?

<!-- One or two sentences: which rules, tools or docs changed and why? -->

## Checklist

- [ ] Every rule in usecases/ is complete, tuned KQL — no scaffold placeholders from tools/kv_bulk_materialize.py
- [ ] Schema v2 fields, required_data_connectors and tables match schemas/usecase.schema.json and KQL_SCHEMA_AND_STYLE_GUIDE.md
- [ ] Paired positive/negative fixtures added or updated under tests/fixtures/<id>.json
- [ ] Watchlists use _GetWatchlist('kv_<name>') and are documented under tuning.watchlists
- [ ] Entity-mapping columns appear in the final | project statement
- [ ] Generated docs rebuilt and committed (make docs; make docs-check clean)
- [ ] Local gates pass: make manifests, make verify, make test, make compile, make autofix
- [ ] README / CHANGELOG updated where relevant
