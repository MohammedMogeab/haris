# haris-artifact

Reads container images saved to disk and merges their layers into the view of the final
file system.

- `archive`: Docker archives (`docker save`, plain or gzipped; duplicate layers stored as
  links are followed) and OCI image layout directories (`dir`, `dir:tag`, `dir@digest`,
  nested indexes). Layers may be uncompressed or gzip-compressed.
- `layer`: walks a layer's tar stream, reporting whiteouts (`.wh.<name>`) and opaque
  directories (`.wh..wh..opq`), skipping `proc`, `sys`, `dev` and `.git`, and handing
  wanted regular files to a callback.
- `apply`: merges per-file results bottom layer first; whiteouts delete lower results and
  upper layers replace results for the same path.

**Status:** done for saved images. Pulling from registries and zstd layers are not
supported yet.
