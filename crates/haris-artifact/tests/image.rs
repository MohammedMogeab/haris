//! Reading saved images end to end: archive formats, layer walking and merging.

use std::path::PathBuf;

use haris_artifact::apply::Merged;
use haris_artifact::{archive, layer};

fn testdata(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/testdata")
        .join(name)
}

/// A file in the merged view: path → (layer index, content).
type File = (String, (usize, String));

/// The merged view of every regular file.
fn merged(name: &str) -> (archive::Image, Vec<File>) {
    let image = archive::open(&testdata(name)).unwrap();
    let mut view = Merged::default();
    for i in 0..image.layer_count() {
        let mut files = Vec::new();
        let wh = layer::walk(
            image.open_layer(i).unwrap(),
            |_, _| true,
            |path, _, content| {
                files.push((
                    path.to_string(),
                    (i, String::from_utf8_lossy(&content).into_owned()),
                ));
                Ok(())
            },
        )
        .unwrap();
        view.apply(&wh, files);
    }
    (image, view.into_results())
}

fn check(name: &str) {
    let (image, files) = merged(name);
    assert_eq!(image.layer_count(), 3, "{name}");
    assert_eq!(
        image.created_by,
        ["ADD rootfs.tar /", "RUN apt-get upgrade", "RUN mkdir /tmp"],
        "{name}"
    );
    let paths: Vec<(&str, usize)> = files.iter().map(|(p, (l, _))| (p.as_str(), *l)).collect();
    // Not present: app/ (whiteout), srv/old (opaque dir), proc/ and .git (skipped),
    // etc/os-release (a symbolic link).
    assert_eq!(
        paths,
        [
            ("etc/debian_version", 0),
            ("opt/tool/Cargo.lock", 1),
            ("srv/new/Cargo.lock", 1),
            ("usr/bin/rtool", 0),
            ("usr/lib/node_modules/lodash/package.json", 0),
            ("usr/lib/os-release", 0),
            (
                "usr/lib/python3/dist-packages/requests-2.25.0.dist-info/METADATA",
                0
            ),
            (
                "usr/lib/ruby/gems/3.1.0/specifications/rack-2.2.3.gemspec",
                0
            ),
            ("usr/local/bin/app", 0),
            ("usr/share/doc/not-executable", 0),
            ("var/lib/dpkg/status", 1),
            ("var/www/vendor/composer/installed.json", 0),
        ],
        "{name}"
    );
    let status = &files
        .iter()
        .find(|(p, _)| p == "var/lib/dpkg/status")
        .unwrap()
        .1
        .1;
    assert!(
        status.contains("7.88.1-10+deb12u5"),
        "{name}: upper layer wins"
    );
}

#[test]
fn docker_archive() {
    check("debian-app.tar");
    let image = archive::open(&testdata("debian-app.tar")).unwrap();
    assert_eq!(image.repo_tags, ["example/debian-app:1.0"]);
}

#[test]
fn gzipped_docker_archive() {
    check("debian-app.tar.gz");
}

#[test]
fn oci_layout_with_nested_index() {
    check("debian-app-oci");
    let by_tag = format!("{}:1.0", testdata("debian-app-oci").display());
    assert!(archive::open(by_tag.as_ref()).is_ok());
    let wrong_tag = format!("{}:2.0", testdata("debian-app-oci").display());
    let err = archive::open(wrong_tag.as_ref()).unwrap_err();
    assert!(err.0.contains("invalid OCI image ref"), "{err}");
}

#[test]
fn not_an_image() {
    let err = archive::open(&testdata("debian-app-oci/oci-layout")).unwrap_err();
    assert!(err.0.contains("unable to open"), "{err}");
}

#[test]
fn walker_reports_whiteouts() {
    let image = archive::open(&testdata("debian-app.tar")).unwrap();
    let wh = layer::walk(image.open_layer(1).unwrap(), |_, _| false, |_, _, _| Ok(())).unwrap();
    assert_eq!(wh.files, ["app"]);
    assert_eq!(wh.opaque_dirs, ["srv/"]);
}
