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

    /// Most warnings printed one by one; the rest are counted.
    const MAX_WARNINGS_SHOWN: usize = 20;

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
        for warning in imported.warnings.iter().take(MAX_WARNINGS_SHOWN) {
            eprintln!("warning: {}: {warning}", args.file.display());
        }
        if let Some(more) = imported.warnings.len().checked_sub(MAX_WARNINGS_SHOWN)
            && more > 0
        {
            eprintln!(
                "warning: {}: {more} more ignored directives not shown",
                args.file.display()
            );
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
        let io_error =
            |e: std::io::Error| Error::Profile(format!("{what}: {}: {e}", path.display()));
        let file = open_below(base, req.path).map_err(|e| match e {
            Refusal::Symlink => Error::Profile(format!(
                "{what}: {} is reached through a symlink, which is refused",
                path.display()
            )),
            Refusal::Io(e) => io_error(e),
        })?;
        // The checks above looked at the path; this one looks at what was opened.
        let meta = file.metadata().map_err(io_error)?;
        if !meta.is_file() || is_reparse_point(&meta) {
            return Err(Error::Profile(format!(
                "{what}: {} is not a regular file",
                path.display()
            )));
        }
        match read_at_most(file, req.limit).map_err(io_error)? {
            Some(raw) => Ok(raw),
            None => Err(Error::Profile(format!(
                "{what}: {} is larger than {} bytes",
                path.display(),
                req.limit
            ))),
        }
    }

    /// Why a file below the `.ovpn`'s directory could not be opened.
    enum Refusal {
        Symlink,
        Io(std::io::Error),
    }

    /// Opens `base/rel` for reading without following a symlink on any component of
    /// `rel` and without blocking on a FIFO: each directory is opened relative to the
    /// previous one with `O_DIRECTORY | O_NOFOLLOW`, the file with `O_NOFOLLOW |
    /// O_NONBLOCK`. `base` itself is the user's choice and may be a symlink.
    #[cfg(unix)]
    fn open_below(base: &Path, rel: &Path) -> Result<std::fs::File, Refusal> {
        use rustix::fs::{Mode, OFlags, open, openat};
        use rustix::io::Errno;

        let refusal = |e: Errno| match e {
            // A symlink under O_NOFOLLOW (ELOOP), or under O_DIRECTORY (ENOTDIR on some
            // systems); the path check before this tells the two apart for the user.
            Errno::LOOP | Errno::NOTDIR => Refusal::Symlink,
            e => Refusal::Io(e.into()),
        };
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let mut dir = open(base, dir_flags, Mode::empty()).map_err(|e| Refusal::Io(e.into()))?;
        let parts: Vec<_> = rel.components().map(|c| c.as_os_str()).collect();
        let Some((file, dirs)) = parts.split_last() else {
            return Err(Refusal::Io(std::io::ErrorKind::NotFound.into()));
        };
        for part in dirs {
            dir = openat(&dir, *part, dir_flags | OFlags::NOFOLLOW, Mode::empty())
                .map_err(refusal)?;
        }
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let fd = openat(&dir, *file, flags, Mode::empty()).map_err(refusal)?;
        Ok(std::fs::File::from(fd))
    }

    /// Opens `base/rel` without following a reparse point at its last component; the
    /// components before it were checked by the caller.
    #[cfg(windows)]
    fn open_below(base: &Path, rel: &Path) -> Result<std::fs::File, Refusal> {
        use std::os::windows::fs::OpenOptionsExt;

        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT)
            .open(base.join(rel))
            .map_err(Refusal::Io)
    }

    #[cfg(not(any(unix, windows)))]
    fn open_below(base: &Path, rel: &Path) -> Result<std::fs::File, Refusal> {
        std::fs::File::open(base.join(rel)).map_err(Refusal::Io)
    }

    /// Whether an opened file is a reparse point (a symlink or junction opened as
    /// itself); never on unix, where the open refused symlinks.
    fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            meta.file_attributes()
                & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                != 0
        }
        #[cfg(not(windows))]
        {
            let _ = meta;
            false
        }
    }

    /// The contents of `path`, or `None` when it holds more than `limit` bytes.
    fn read_limited(path: &Path, limit: usize) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
        read_at_most(std::fs::File::open(path)?, limit)
    }

    /// The contents of `file`, or `None` when it holds more than `limit` bytes. The
    /// buffer is reserved up front, so no unwiped copy is left by a reallocation.
    fn read_at_most(
        file: std::fs::File,
        limit: usize,
    ) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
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
