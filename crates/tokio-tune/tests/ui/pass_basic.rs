#[tokio_tune::main(runtime = "main")]
async fn entry_with_profile(profile: tokio_tune::Profile) -> Result<(), tokio_tune::Error> {
    let _ = profile.explain()?;
    Ok(())
}

#[tokio_tune::main]
async fn entry_defaults() {}

fn main() {
    let _ = entry_with_profile as fn() -> Result<(), tokio_tune::Error>;
    let _ = entry_defaults as fn();
}
