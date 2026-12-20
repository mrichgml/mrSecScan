# F# fixture (intentionally vulnerable)

**Do not use this code.** It contains deliberate defects so that mrSecScan's F# engine can be regression-tested. `expected.json` lists the issues FSharpLint must find; tests fail if any expected issue disappears.

FSharpLint reports lint and defect rules, not taint-style injection. Opengrep has no F# language support, so this fixture is checked with FSharpLint only.
