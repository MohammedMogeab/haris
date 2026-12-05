mod golden;

use haris_lockfile::nodejs::yarn::YarnParser;

#[test]
fn yarn_reference_files() {
    for (path, golden) in golden::cases(&golden::testdata_dir("yarn")) {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let data = std::fs::read(&path).unwrap();
        let result = YarnParser::new().parse_with_patterns(&data);
        if let (Ok((_, patterns)), Some(want)) = (&result, &golden.patterns) {
            assert_eq!(patterns, want, "{name}: patterns");
        }
        golden::check_one(&name, result.map(|(res, _)| res), golden);
    }
}
