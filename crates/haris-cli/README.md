# haris-cli

The `haris` command. `haris db update` downloads OSV advisories from osv.dev into a local database; `haris scan` finds lockfiles, matches their packages against the database (or OSV files given with `--advisories`), and reports vulnerable packages as a table or JSON.

**Status:** `scan`, `db update` and `db status` done for Composer, Cargo, npm, yarn, pnpm, pip, Pipenv, Poetry and uv.
