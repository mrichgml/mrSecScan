# Licence policy

mrSecScan checks the licence of every third-party component it finds (via the `osv-scanner` engine, using licence data from deps.dev) against a policy, and reports components that are not allowed outright.

> Not legal advice. The default policy is a conservative starting point for software that is **distributed** to customers. Agree your own policy with your legal team.

## Outcomes

| Decision | Finding | Severity | Meaning |
|---|---|---|---|
| allowed | none | — | Fine to use and distribute |
| review | `licence-review` | medium | Usually fine with conditions (weak copyleft, attribution). Needs a person to confirm |
| unknown | `licence-unknown` | medium | No recognisable licence found. Confirm manually |
| forbidden | `licence-forbidden` | high | Not allowed (strong copyleft, source-available, non-commercial) |

## How expressions are evaluated

- `A OR B`: you may choose, so the **best** outcome wins (`MIT OR GPL-3.0-only` is allowed).
- `A AND B`: both apply, so the **worst** outcome wins.
- `X WITH Y`: an exact `X WITH Y` entry in a list wins. Otherwise the base licence decides, except that well-known linking exceptions (Classpath, LLVM, GCC runtime, Universal FOSS) turn a forbidden GPL into **review**.
- Several licences reported for one package are treated as `AND` (all apply).
- Components in ignored scopes are skipped. The default ignores `dev`, `test` and Maven `provided` (supplied by the runtime, not shipped).
- Deprecated ids are normalised (`GPL-2.0+` → `GPL-2.0-or-later`, `GPL-2.0` → `GPL-2.0-only`).
- `LicenseRef-…`, `NOASSERTION`, or no data → the policy's `unknown` decision.

## Using a policy file

```
mrsecscan scan . --sbom bom.cdx.json --licence-policy licence-policy.yaml --fail-on high
```

See [examples/licence-policy.yaml](examples/licence-policy.yaml). Without `--licence-policy` the built-in default is used (`LicencePolicy.Default` in `src/MrSecScan.Core/Licensing/LicencePolicy.cs`). `--no-licence-check` turns the check off.

Overrides let you accept a specific component (for example after buying a commercial licence). Each override needs a reason and should have an expiry date; expired overrides are ignored and reported as warnings.

## Limits

- Licence data depends on deps.dev coverage. Vendored C/C++ code needs file-level detection (ScanCode, planned).
- No compatibility analysis between licences yet (for example Apache-2.0 into GPL-2.0-only); decisions are per licence.
