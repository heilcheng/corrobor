use std::io::Write;

fn main() {
    restore_sigpipe();
    let code = match corrobor::cli::run() {
        Ok(code) => code,
        Err(err) => {
            // Messages quote file names and user input; show control characters as text.
            let message = corrobor::util::visible_lines(&format!("{err:#}"));
            let _ = writeln!(std::io::stderr(), "corrobor: error: {message}");
            2
        }
    };
    let _ = std::io::stdout().flush();
    std::process::exit(code);
}

/// Rust ignores SIGPIPE, so printing into a closed pipe (`corrobor reports | head`) would
/// panic. Restore the default, which ends the process quietly like any other command.
#[cfg(unix)]
fn restore_sigpipe() {
    unsafe extern "C" {
        fn signal(signum: i32, handler: usize) -> usize;
    }
    const SIGPIPE: i32 = 13;
    const SIG_DFL: usize = 0;
    // SAFETY: `signal` is the libc function of that name, and SIG_DFL is a valid disposition.
    unsafe {
        signal(SIGPIPE, SIG_DFL);
    }
}

#[cfg(not(unix))]
fn restore_sigpipe() {}
