# Intended differences from Trivy

List every place where the Haris engine intentionally behaves differently from Trivy at commit 4670659.
The differential-testing job fails on any difference not listed here.

| Crate | Input | Trivy result | Haris result | Reason |
|---|---|---|---|---|
| haris-lockfile (json) | JSON nested deeper than 256 levels | Accepted (Go json/v2 limit is 10000) | Rejected with an error | Protects the stack; real lockfiles nest far less |
