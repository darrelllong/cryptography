//! The driver every comparison binary of both architecture crates runs.

/// Check an accelerated kernel against its reference on the number of random
/// vectors the first argument gives (`default_vectors` without one), then
/// print a microbenchmark. A mismatch exits with status 1; a microbenchmark
/// that cannot run is reported and skipped.
pub fn run(
    default_vectors: usize,
    correctness: impl FnOnce(usize) -> Result<(), String>,
    microbench: impl FnOnce() -> Result<(), String>,
) {
    let vectors = std::env::args()
        .nth(1)
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(default_vectors);

    match correctness(vectors) {
        Ok(()) => println!("correctness OK for {vectors} vectors"),
        Err(e) => {
            eprintln!("correctness failed: {e}");
            std::process::exit(1);
        }
    }

    if let Err(e) = microbench() {
        eprintln!("microbench skipped: {e}");
    }
}
