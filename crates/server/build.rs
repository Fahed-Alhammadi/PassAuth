//! The server's version comes from `VERSION`, not from Cargo.toml: a release then changes no file the other products are
//! built from (`scripts/release.sh server X.Y.Z`).
fn main() {
    println!("cargo:rerun-if-changed=VERSION");
    let version = std::fs::read_to_string("VERSION").expect("crates/server/VERSION");
    println!("cargo:rustc-env=PASSAUTH_VERSION={}", version.trim());
}
