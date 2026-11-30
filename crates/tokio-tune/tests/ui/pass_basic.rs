#[tokio_tune::main(runtime = "main")]
async fn entry_with_profile(profile: tokio_tune::Profile) -> Result<(), tokio_tune::Error> {
    let _ = profile.explain()?;
    Ok(())
}

#[tokio_tune::main(runtime = "main")]
async fn entry_boxed_error(
    profile: tokio_tune::Profile,
) -> Result<(), Box<dyn std::error::Error>> {
    let _ = profile.explain()?;
    Ok(())
}

#[tokio_tune::main]
async fn entry_defaults() {}

// `impl Trait` return types on entry points (e.g. `impl std::process::Termination`).
#[tokio_tune::main]
async fn entry_impl_termination() -> impl std::process::Termination {
    std::process::ExitCode::SUCCESS
}

// Receiver-free associated entry points using `Self` inside an `impl` block.
pub struct Server;

impl Server {
    #[tokio_tune::main]
    pub async fn start() -> Self {
        if false {
            return Self;
        }
        Self
    }
}

pub struct GenericServer<T>(pub T);

impl<T: Default> GenericServer<T> {
    #[tokio_tune::main(runtime = "main")]
    pub async fn start(_profile: tokio_tune::Profile) -> Self {
        Self(T::default())
    }
}

// Conditionally-compiled parameter (stripped on non-matching targets).
#[tokio_tune::main(runtime = "main")]
async fn entry_cfg_windows_only(#[cfg(target_os = "windows")] _profile: tokio_tune::Profile) {}

#[tokio_tune::main(runtime = "main")]
async fn entry_cfg_unix_only(#[cfg(unix)] _profile: tokio_tune::Profile) {}

fn main() {
    let _ = entry_with_profile as fn() -> Result<(), tokio_tune::Error>;
    let _ = entry_boxed_error as fn() -> Result<(), Box<dyn std::error::Error>>;
    let _ = entry_defaults as fn();
    let _ = || -> _ { entry_impl_termination() };
    let _ = Server::start as fn() -> Server;
    let _ = GenericServer::<u32>::start as fn() -> GenericServer<u32>;
    let _ = entry_cfg_windows_only as fn();
    let _ = entry_cfg_unix_only as fn();
}
