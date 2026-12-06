//! Container images saved to disk: a Docker archive (`docker save`, optionally gzipped)
//! or an OCI image layout directory.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use serde::Deserialize;

use crate::Error;

const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
/// Largest accepted JSON document (manifest, index, config).
const MAX_JSON: u64 = 16 << 20;

/// Where a layer's bytes are.
#[derive(Debug, Clone)]
enum Blob {
    /// A byte range of the archive file.
    Range { offset: u64, size: u64 },
    /// A file of an OCI layout.
    File(PathBuf),
}

/// An image whose layers can be read in order, bottom first.
#[derive(Debug)]
pub struct Image {
    /// The name given on the command line.
    pub name: String,
    /// Tags recorded in a Docker archive, e.g. `nginx:1.25`.
    pub repo_tags: Vec<String>,
    /// The commands that created the layers, from the image history (may be empty).
    pub created_by: Vec<String>,
    archive: Option<PathBuf>,
    /// Removed when the image is dropped (a decompressed copy of the archive).
    temp: Option<PathBuf>,
    layers: Vec<Blob>,
}

impl Drop for Image {
    fn drop(&mut self) {
        if let Some(t) = &self.temp {
            let _ = std::fs::remove_file(t);
        }
    }
}

#[derive(Deserialize)]
struct DockerManifest {
    #[serde(rename = "Config", default)]
    config: String,
    #[serde(rename = "RepoTags", default)]
    repo_tags: Option<Vec<String>>,
    #[serde(rename = "Layers", default)]
    layers: Vec<String>,
}

#[derive(Deserialize, Default)]
struct ConfigFile {
    #[serde(default)]
    history: Vec<History>,
}

#[derive(Deserialize)]
struct History {
    #[serde(default)]
    created_by: String,
    #[serde(default)]
    empty_layer: bool,
}

#[derive(Deserialize)]
struct Descriptor {
    #[serde(rename = "mediaType", default)]
    media_type: String,
    digest: String,
    #[serde(default)]
    annotations: HashMap<String, String>,
}

#[derive(Deserialize)]
struct OciIndex {
    #[serde(default)]
    manifests: Vec<Descriptor>,
}

#[derive(Deserialize)]
struct OciManifest {
    config: Descriptor,
    #[serde(default)]
    layers: Vec<Descriptor>,
}

fn err(msg: impl Into<String>) -> Error {
    Error(msg.into())
}

fn json<T: for<'de> Deserialize<'de>>(bytes: &[u8], what: &str) -> Result<T, Error> {
    serde_json::from_slice(bytes).map_err(|e| err(format!("invalid {what}: {e}")))
}

/// The commands of layers that have content, in layer order.
fn layer_commands(config: &ConfigFile) -> Vec<String> {
    config
        .history
        .iter()
        .filter(|h| !h.empty_layer)
        .map(|h| h.created_by.clone())
        .collect()
}

/// Opens a Docker archive file or an OCI layout directory.
pub fn open(path: &Path) -> Result<Image, Error> {
    let name = path.display().to_string();
    if path.is_dir() {
        return open_oci(path, "", name);
    }
    if path.is_file() {
        return open_docker_archive(path, name);
    }
    // `dir@sha256:...` or `dir:tag` selects one image of an OCI layout.
    for sep in ['@', ':'] {
        if let Some((dir, reference)) = name.rsplit_once(sep)
            && Path::new(dir).is_dir()
        {
            return open_oci(Path::new(dir), reference, name.clone());
        }
    }
    Err(err(format!("{name}: no such file or directory")))
}

fn read_magic(path: &Path) -> Result<[u8; 4], Error> {
    let mut magic = [0u8; 4];
    let mut f = File::open(path).map_err(|e| err(format!("{}: {e}", path.display())))?;
    let n = f.read(&mut magic).map_err(|e| err(e.to_string()))?;
    if n < 2 {
        return Err(err(format!("{}: not an image archive", path.display())));
    }
    Ok(magic)
}

/// Decompresses a gzipped archive to a temporary file so its entries can be read at
/// random.
fn gunzip_to_temp(path: &Path) -> Result<PathBuf, Error> {
    let temp = std::env::temp_dir().join(format!(
        "haris-image-{}-{}.tar",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let src = File::open(path).map_err(|e| err(format!("{}: {e}", path.display())))?;
    let mut out = File::create_new(&temp).map_err(|e| err(format!("{}: {e}", temp.display())))?;
    let result = std::io::copy(&mut GzDecoder::new(BufReader::new(src)), &mut out);
    if let Err(e) = result {
        let _ = std::fs::remove_file(&temp);
        return Err(err(format!("{}: {e}", path.display())));
    }
    Ok(temp)
}

/// A tar entry: data range, or a symbolic link target.
enum TarItem {
    Data { offset: u64, size: u64 },
    Link(String),
}

fn index_tar(path: &Path) -> Result<HashMap<String, TarItem>, Error> {
    let file = File::open(path).map_err(|e| err(format!("{}: {e}", path.display())))?;
    let mut archive = tar::Archive::new(BufReader::new(file));
    let mut items = HashMap::new();
    let entries = archive
        .entries()
        .map_err(|e| err(format!("{}: not a tar archive: {e}", path.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| err(format!("{}: {e}", path.display())))?;
        let name = clean(&String::from_utf8_lossy(&entry.path_bytes()));
        let kind = entry.header().entry_type();
        let item = if kind.is_symlink() {
            let target = entry
                .link_name_bytes()
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            TarItem::Link(target)
        } else if kind.is_file() {
            TarItem::Data {
                offset: entry.raw_file_position(),
                size: entry.size(),
            }
        } else {
            continue;
        };
        items.insert(name, item);
    }
    Ok(items)
}

/// `path.Clean` for archive paths, without a leading `/`.
fn clean(name: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in name.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    parts.join("/")
}

/// Finds an entry, following symbolic links (some archives link duplicate layers).
fn resolve(items: &HashMap<String, TarItem>, name: &str) -> Result<(u64, u64), Error> {
    let mut current = clean(name);
    for _ in 0..16 {
        match items.get(&current) {
            Some(TarItem::Data { offset, size }) => return Ok((*offset, *size)),
            Some(TarItem::Link(target)) => {
                let dir = current.rsplit_once('/').map_or("", |(d, _)| d);
                current = clean(&format!("{dir}/{target}"));
            }
            None => return Err(err(format!("file {name} not found in tar"))),
        }
    }
    Err(err(format!("{name}: too many symbolic links")))
}

fn read_range(path: &Path, offset: u64, size: u64) -> Result<Vec<u8>, Error> {
    if size > MAX_JSON {
        return Err(err("metadata file too large"));
    }
    let mut f = File::open(path).map_err(|e| err(e.to_string()))?;
    f.seek(SeekFrom::Start(offset))
        .map_err(|e| err(e.to_string()))?;
    let mut buf = vec![0; size as usize];
    f.read_exact(&mut buf).map_err(|e| err(e.to_string()))?;
    Ok(buf)
}

fn open_docker_archive(path: &Path, name: String) -> Result<Image, Error> {
    let gzipped = read_magic(path)?[..2] == GZIP_MAGIC;
    let temp = if gzipped {
        Some(gunzip_to_temp(path)?)
    } else {
        None
    };
    let archive = temp.clone().unwrap_or_else(|| path.to_path_buf());
    let mut image = Image {
        name,
        repo_tags: Vec::new(),
        created_by: Vec::new(),
        archive: Some(archive.clone()),
        temp,
        layers: Vec::new(),
    };
    let items = index_tar(&archive).map_err(|e| {
        err(format!(
            "unable to open {} as a Docker image: {e}",
            image.name
        ))
    })?;
    let (offset, size) = resolve(&items, "manifest.json").map_err(|e| {
        err(format!(
            "unable to open {} as a Docker image: {e}",
            image.name
        ))
    })?;
    let manifests: Vec<DockerManifest> =
        json(&read_range(&archive, offset, size)?, "manifest.json")?;
    let [manifest] = manifests.as_slice() else {
        return Err(err(
            "tarball must contain only a single image to be used with tarball.Image",
        ));
    };
    let config = match resolve(&items, &manifest.config) {
        Ok((offset, size)) => json(&read_range(&archive, offset, size)?, "image config")?,
        Err(_) => ConfigFile::default(),
    };
    image.repo_tags = manifest.repo_tags.clone().unwrap_or_default();
    image.created_by = layer_commands(&config);
    for layer in &manifest.layers {
        let (offset, size) = resolve(&items, layer)?;
        image.layers.push(Blob::Range { offset, size });
    }
    Ok(image)
}

fn blob_path(dir: &Path, digest: &str) -> Result<PathBuf, Error> {
    let (alg, hex) = digest
        .split_once(':')
        .ok_or_else(|| err(format!("invalid digest {digest:?}")))?;
    let safe = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric());
    if !safe(alg) || !safe(hex) {
        return Err(err(format!("invalid digest {digest:?}")));
    }
    Ok(dir.join("blobs").join(alg).join(hex))
}

fn read_json_file<T: for<'de> Deserialize<'de>>(path: &Path, what: &str) -> Result<T, Error> {
    let f = File::open(path).map_err(|e| err(format!("unable to retrieve {what}: {e}")))?;
    let mut bytes = Vec::new();
    f.take(MAX_JSON + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| err(e.to_string()))?;
    if bytes.len() as u64 > MAX_JSON {
        return Err(err(format!("{what} too large")));
    }
    json(&bytes, what)
}

fn is_index(media_type: &str) -> bool {
    media_type == "application/vnd.oci.image.index.v1+json"
        || media_type == "application/vnd.docker.distribution.manifest.list.v2+json"
}

fn open_oci(dir: &Path, reference: &str, name: String) -> Result<Image, Error> {
    let index: OciIndex = read_json_file(&dir.join("index.json"), "index.json")?;
    if index.manifests.is_empty() {
        return Err(err("no valid manifest"));
    }
    let manifest = select_manifest(dir, index, reference, 0)?;
    let config: ConfigFile =
        read_json_file(&blob_path(dir, &manifest.config.digest)?, "image config")
            .unwrap_or_default();
    let layers = manifest
        .layers
        .iter()
        .map(|l| blob_path(dir, &l.digest).map(Blob::File))
        .collect::<Result<_, _>>()?;
    Ok(Image {
        name,
        repo_tags: Vec::new(),
        created_by: layer_commands(&config),
        archive: None,
        temp: None,
        layers,
    })
}

/// The first manifest matching `reference` (a `org.opencontainers.image.ref.name` tag or a
/// digest; empty matches any), following nested indexes.
fn select_manifest(
    dir: &Path,
    index: OciIndex,
    reference: &str,
    depth: usize,
) -> Result<OciManifest, Error> {
    if depth > 8 {
        return Err(err("image index nested too deeply"));
    }
    for m in index.manifests {
        let tag = m
            .annotations
            .get("org.opencontainers.image.ref.name")
            .map_or("", String::as_str);
        if !(reference.is_empty() || tag == reference || m.digest == reference) {
            continue;
        }
        let path = blob_path(dir, &m.digest)?;
        if is_index(&m.media_type) {
            let child: OciIndex = read_json_file(&path, "child index")?;
            return select_manifest(dir, child, "", depth + 1);
        }
        return read_json_file(&path, "OCI image manifest");
    }
    Err(err("invalid OCI image ref"))
}

impl Image {
    /// The number of layers.
    pub fn layer_count(&self) -> usize {
        self.layers.len()
    }

    /// The uncompressed tar stream of layer `i` (0 is the bottom layer).
    pub fn open_layer(&self, i: usize) -> Result<Box<dyn Read>, Error> {
        let blob = self
            .layers
            .get(i)
            .ok_or_else(|| err(format!("no layer {i}")))?;
        let (file, limit) = match blob {
            Blob::Range { offset, size } => {
                let path = self.archive.as_ref().ok_or_else(|| err("no archive"))?;
                let mut f = File::open(path).map_err(|e| err(e.to_string()))?;
                f.seek(SeekFrom::Start(*offset))
                    .map_err(|e| err(e.to_string()))?;
                (f, *size)
            }
            Blob::File(path) => {
                let f = File::open(path).map_err(|e| err(format!("{}: {e}", path.display())))?;
                let size = f.metadata().map_err(|e| err(e.to_string()))?.len();
                (f, size)
            }
        };
        let mut reader = BufReader::new(file.take(limit));
        let head = std::io::BufRead::fill_buf(&mut reader).map_err(|e| err(e.to_string()))?;
        if head.starts_with(&GZIP_MAGIC) {
            return Ok(Box::new(GzDecoder::new(reader)));
        }
        if head.starts_with(&ZSTD_MAGIC) {
            return Err(err("zstd-compressed layers are not supported yet"));
        }
        Ok(Box::new(reader))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_archive_paths() {
        assert_eq!(clean("./a/b/../c//d"), "a/c/d");
        assert_eq!(clean("/../../etc/passwd"), "etc/passwd");
        assert_eq!(clean("."), "");
    }

    #[test]
    fn rejects_unsafe_digests() {
        let dir = Path::new("x");
        assert!(blob_path(dir, "sha256:abc123").is_ok());
        assert!(blob_path(dir, "sha256:../../etc").is_err());
        assert!(blob_path(dir, "nocolon").is_err());
    }
}
