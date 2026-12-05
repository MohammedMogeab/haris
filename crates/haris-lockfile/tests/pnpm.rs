mod golden;

use haris_lockfile::nodejs::pnpm::PnpmParser;

#[test]
fn pnpm_reference_files() {
    golden::check_all("pnpm", &PnpmParser::new());
}
