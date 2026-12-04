//! Hand the linker the small memory map in `probe.x`, so the binary links
//! without a board support crate.

fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rustc-link-search={dir}");
    println!("cargo:rustc-link-arg=-Tprobe.x");
    println!("cargo:rerun-if-changed=probe.x");
}
