# haris-version

Version parsing and comparison for every supported ecosystem.

| | |
|---|---|
| Ported from | go-version, go-npm-version, go-pep440-version, go-gem-version; deb/rpm/apk comparators in pkg/detector/ospkg/version |
| Upstream commit | `4670659` |
| Port phase | P1 (npm, Composer, Cargo, PEP 440), P2 (deb, rpm, apk) |
| Status | Not started |

Rules: port Trivy's tests first, add a Trivy-derived header to each ported file, and record any intended behaviour difference in `crates/DIFFS.md`.
