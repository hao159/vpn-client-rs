//! `profiles` subcommands.

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use vpn_client::Profile;

use crate::{EXIT_RUNTIME, failure};

/// Prints one profile name per line to stdout.
pub(crate) fn list(dir: &Path) -> ExitCode {
    let names = match Profile::list(dir) {
        Ok(names) => names,
        Err(e) => return failure(&e),
    };
    let mut out = std::io::stdout().lock();
    for name in names {
        if let Err(e) = writeln!(out, "{name}") {
            eprintln!("error: {e}");
            return ExitCode::from(EXIT_RUNTIME);
        }
    }
    ExitCode::SUCCESS
}
