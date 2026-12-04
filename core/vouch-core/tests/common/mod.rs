//! Helpers shared by the integration tests.

/// True when this is a build without the `std` feature and `message` is one
/// of the refusals that build gives where it would need something only `std`
/// has: an OS random source, the system clock, gzip, or transcendental math.
/// A vector case that reaches one is skipped in that build; every other case
/// must still match the reference byte for byte.
#[allow(dead_code)]
pub fn needs_std(message: &str) -> bool {
    !cfg!(feature = "std")
        && [
            "needs the std feature",
            "no random source",
            "no system clock here",
        ]
        .iter()
        .any(|m| message.contains(m))
}
