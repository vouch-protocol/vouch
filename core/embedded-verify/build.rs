//! Hand the linker the small memory map in `probe.x`, so the binary links
//! without a board support crate. A host build (`cargo test`) links normally.

fn main() {
    println!("cargo:rerun-if-changed=probe.x");
    // Only for a bare-metal target: the host build runs the unit tests.
    let target = std::env::var("TARGET").unwrap_or_default();
    if !target.contains("-none") {
        return;
    }
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rustc-link-search={dir}");
    println!("cargo:rustc-link-arg-bins=-Tprobe.x");
}
