# Behaviour notes

Deliberate behaviour choices that a reader might not expect. Tests cover each one.

| Crate | Input | Behaviour | Reason |
|---|---|---|---|
| haris-lockfile (json) | JSON nested deeper than 256 levels | Rejected with an error | Protects the stack; real lockfiles nest far less |
