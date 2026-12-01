//! Build script for the `tailscale` crate: embeds enabled features

fn main() {
    // Explicitly emitting rerun-if-changed=build.rs tells cargo to ignore any other file changes
    println!("cargo:rerun-if-changed=build.rs");

    let mut features: Vec<String> = std::env::vars()
        .into_iter()
        .filter_map(|(k, _)| {
            k.strip_prefix("CARGO_FEATURE_")
                .map(|tail| tail.to_lowercase().replace('_', "-"))
        })
        .collect();
    features.sort();
    println!("cargo:rustc-env=TS_ENABLED_FEATURES={}", features.join(","));
}
