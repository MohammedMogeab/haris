# haris-rpmdb

Reader for RPM package databases, used to list the packages installed on Red Hat,
AlmaLinux, Rocky Linux, Fedora, Amazon Linux, Azure Linux and SUSE systems.

Supported formats:

| Format | File | Used by |
|---|---|---|
| SQLite | `rpmdb.sqlite` | RHEL 9+, Fedora 33+, Azure Linux |
| NDB | `Packages.db` | SUSE |
| BerkeleyDB hash | `Packages` | RHEL/CentOS 5–8, Amazon Linux 2 (both byte orders) |

**Status:** done. Tested against recorded output on SQLite, NDB and BerkeleyDB fixtures.
