# haris-detect

Match packages against advisories, including distro-specific rules.

| | |
|---|---|
| Ported from | pkg/detector/{library,ospkg} |
| Upstream commit | `4670659` |
| Port phase | P1 (library), P2 (ospkg) |
| Status | Not started |

Rules: port Trivy's tests first, add a Trivy-derived header to each ported file, and record any intended behaviour difference in `crates/DIFFS.md`.
