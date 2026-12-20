# Rust fixture (intentionally vulnerable)

**Do not use this code.** It contains deliberate defects so that mrSecScan's Rust engines can be regression-tested. `expected.json` lists the issues each engine must find; tests fail if any expected issue disappears.

`Cargo.lock` pins `time` 0.1.44 so OSV-Scanner can be checked against a Cargo lock file (RUSTSEC-2020-0071 / GHSA-wcg3-cvx6-7396).
