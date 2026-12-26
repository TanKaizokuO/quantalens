# Test data

The CycloneDX 1.6 JSON schemas, copied without changes from tag `1.6.2`
(commit `e833d732337dd33aceb45ff1991f896796f1e5e7`) of the CycloneDX
specification repository, on 2026-12-26. They are published under the
Apache License 2.0.

Source: `https://raw.githubusercontent.com/CycloneDX/specification/1.6.2/schema/<file>`

| File | SHA-256 |
|---|---|
| `bom-1.6.schema.json` | `18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d` |
| `spdx.schema.json` | `c41917196639055e9f9670811bac23ef777732144f3ff5a2f39686f61580dbe6` |
| `jsf-0.82.schema.json` | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |

`golden.cdx.json` is the expected output of the CBOM emitter for the fixed
results in `internal/cbom/emit_test.go`.
