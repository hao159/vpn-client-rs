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

#[cfg(feature = "openvpn")]
pub(crate) use import::{ImportArgs, import};

#[cfg(feature = "openvpn")]
mod import {
    use std::io::Read;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use clap::Args;
    use vpn_client::ovpn::{self, FileRequest, ImportOptions};
    use vpn_client::{Error, ProfileSection, write_profile};
    use zeroize::Zeroizing;

    use crate::{EXIT_RUNTIME, failure};

    /// `profiles import` arguments.
    #[derive(Args)]
    pub(crate) struct ImportArgs {
        /// OpenVPN client configuration (`.ovpn`) to convert
        #[arg(value_name = "FILE")]
        file: PathBuf,
        /// Name of the new profile (1-64 of A-Z a-z 0-9 _ -)
        #[arg(long, value_parser = crate::profile_name)]
        name: String,
        /// Replace an existing profile of that name and its files
        #[arg(long)]
        force: bool,
        /// Username for auth-user-pass, instead of the first line of its file
        #[arg(long, value_name = "USER")]
        username: Option<String>,
        /// Allow a password profile without verify-x509-name: any server certificate
        /// from the CA is accepted
        #[arg(long)]
        insecure_any_server_name: bool,
    }

    /// Converts the `.ovpn` into profile `name` and its files in `dir`, which is
    /// created when missing. Files the `.ovpn` names are read only from its own
    /// directory, never through a symlink, and listed on stderr.
    pub(crate) fn import(dir: &Path, args: &ImportArgs) -> ExitCode {
        let text = match read_limited(&args.file, ovpn::MAX_OVPN_BYTES) {
            Ok(text) => text,
            Err(e) => {
                eprintln!("error: {}: {e}", args.file.display());
                return ExitCode::from(EXIT_RUNTIME);
            }
        };
        let Some(text) = text else {
            eprintln!(
                "error: {} is larger than {} bytes",
                args.file.display(),
                ovpn::MAX_OVPN_BYTES
            );
            return ExitCode::from(crate::EXIT_USAGE);
        };
        let base = match args.file.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let options = ImportOptions {
            name: &args.name,
            insecure_any_server_name: args.insecure_any_server_name,
            username: args.username.as_deref(),
        };
        let imported = match ovpn::import(&text, &options, &mut |req: &FileRequest<'_>| {
            read_named(&base, req)
        }) {
            Ok(imported) => imported,
            Err(e) => return refused(&args.file, &e),
        };
        for warning in &imported.warnings {
            eprintln!("warning: {}: {warning}", args.file.display());
        }
        if let Err(e) = create_dir(dir) {
            eprintln!("error: {}: {e}", dir.display());
            return ExitCode::from(EXIT_RUNTIME);
        }
        let section = ProfileSection::OpenVpn(imported.section.clone());
        let path = match write_profile(dir, &args.name, &section, &imported.new_files(), args.force)
        {
            Ok(path) => path,
            Err(e) => return failure(&e),
        };
        println!("{}", path.display());
        if let Some(auth) = &imported.section.user_auth {
            eprintln!(
                "note: the password of {:?} was not copied, so profile {} prompts for it. \
                 To store it instead, write it to a file only you can read, in {}, and \
                 add `password_file = \"<file>\"` under [openvpn.user_auth] in {}.",
                auth.username,
                args.name,
                dir.display(),
                path.display()
            );
        }
        ExitCode::SUCCESS
    }

    /// Prints an import refusal with the `.ovpn`'s path; refusals are validation errors.
    fn refused(file: &Path, e: &Error) -> ExitCode {
        match e {
            Error::Profile(why) => {
                eprintln!("error: {}: {why}", file.display());
                ExitCode::from(crate::EXIT_USAGE)
            }
            _ => failure(e),
        }
    }

    /// Reads a file a directive names: below `base`, no component a symlink (or other
    /// reparse point), a regular file of at most `req.limit` bytes.
    fn read_named(base: &Path, req: &FileRequest<'_>) -> Result<Zeroizing<Vec<u8>>, Error> {
        let what = format!("line {}: `{}`", req.line, req.directive);
        let path = base.join(req.path);
        eprintln!("{what}: reading {}", path.display());
        let mut walked = base.to_path_buf();
        for part in req.path.components() {
            walked.push(part);
            let meta = std::fs::symlink_metadata(&walked)
                .map_err(|e| Error::Profile(format!("{what}: {}: {e}", walked.display())))?;
            if meta.file_type().is_symlink() {
                return Err(Error::Profile(format!(
                    "{what}: {} is a symlink, which is refused; a file must be inside the .ovpn's directory",
                    walked.display()
                )));
            }
        }
        if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
            return Err(Error::Profile(format!(
                "{what}: {} is not a regular file",
                path.display()
            )));
        }
        match read_limited(&path, req.limit) {
            Ok(Some(raw)) => Ok(raw),
            Ok(None) => Err(Error::Profile(format!(
                "{what}: {} is larger than {} bytes",
                path.display(),
                req.limit
            ))),
            Err(e) => Err(Error::Profile(format!("{what}: {}: {e}", path.display()))),
        }
    }

    /// The contents of `path`, or `None` when it holds more than `limit` bytes.
    fn read_limited(path: &Path, limit: usize) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
        let file = std::fs::File::open(path)?;
        let mut raw = Zeroizing::new(Vec::with_capacity(limit + 1));
        file.take(limit as u64 + 1).read_to_end(&mut raw)?;
        Ok((raw.len() <= limit).then_some(raw))
    }

    /// Creates the profiles directory when missing, readable by its owner only on unix.
    fn create_dir(dir: &Path) -> std::io::Result<()> {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir)
    }
}
