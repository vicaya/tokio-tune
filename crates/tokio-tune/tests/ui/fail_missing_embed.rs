#[tokio_tune::main(runtime = "main", embed = "tuning/does-not-exist/profile.toml")]
async fn entry(_profile: tokio_tune::Profile) {}

fn main() {}
