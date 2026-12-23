use lurker_core::{
    actions::{Action, Request, Route, Secrets, ACTIONS, FLAGS},
    *,
};
use std::{
    ffi::OsString,
    io::{self, IsTerminal, Write},
    os::unix::process::CommandExt,
    process::Command,
};

// A downstream pager may close the pipe before the action table is complete.
macro_rules! line {
    ($($arg:tt)*) => {
        match writeln!(io::stdout().lock(), $($arg)*) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
            Err(e) => return Err(AppError::io("Write CLI output", e)),
        }
    };
}

fn help(name: Option<&str>) -> AppResult<()> {
    if let Some(name) = name {
        let spec = Action::parse(name)
            .ok_or_else(|| AppError::new("Unknown action. Run lurker help."))?
            .spec();
        if matches!(spec.action, Action::Scramble | Action::Shred) {
            line!(
                "lurker {} FILE\n{}\n{}\nType the action name at a terminal to confirm.",
                spec.name,
                spec.purpose,
                shredder::WARNING
            );
            return Ok(());
        }
        line!(
            "lurker {} [OPTIONS] {}\n{}\n\nMethods\n  {}\n\nOptions",
            spec.name,
            spec.operands,
            spec.purpose,
            spec.methods
        );
        for key in spec.options.split_whitespace() {
            let hint = match key {
                _ if FLAGS.contains(&key) => String::new(),
                "mode" if lurker_core::vault_modes::closing(spec.action) => {
                    " privileged|unprivileged (assert the owner where both modes exist)".into()
                }
                "mode" => " privileged|unprivileged (LUKS or VeraCrypt file vault)".into(),
                "cipher" => " aes|serpent|twofish".into(),
                "recipient" => " RECIPIENT (repeatable)".into(),
                "size" => " SIZE (512MiB, 4GiB)".into(),
                "length" => " N (1–4096 characters, default 43)".into(),
                "key-slot" | "new-key-slot" => " N".into(),
                "timeout" => " SECONDS".into(),
                "member" => " PATH".into(),
                _ => format!(" {}", key.replace('-', "_").to_uppercase()),
            };
            line!("  --{key}{hint}");
        }
        line!("  --color auto|always|never");
        if spec.accepts("mode") {
            line!("If the platform supports only one mode for this vault, either value uses it.");
        }
        use Action::*;
        match spec.action {
            Create => line!("\nStorage   lurker {} --method METHOD [--size SIZE] SOURCE\nFiles require --size. Devices require --force. Directories take neither.\nApple Encryption (--method apple) uses encrypted disk images for files and encrypted APFS for devices. Omit --filesystem for Apple devices.",name),
            Session => line!("\nlurker session [list] [--json]\nlurker session status TARGET [--json]\nSelect a tracked source, mapping or mountpoint."),
            Open => line!("\nOpen leaves the vault unlocked without mounting a filesystem."),
            Close => line!("\nClose a vault by source or current mountpoint. Busy volumes stay open unless native --force succeeds."),
            Unmount => line!("\nVaults remain unlocked except encrypted APFS devices, which macOS locks on unmount. Use close to lock other vaults. Only directories accept unmount --timeout."),
            Mount => line!("\nStorage   lurker {} [--method METHOD] SOURCE MOUNTPOINT\nChoose --method veracrypt for an unidentified VeraCrypt volume.",name),
            ChangeKey => line!("\nLUKS requires --key-slot."),
            GeneratePassphrase => line!("\nThe default is a URL-safe password. Choose character sets to include at least one character from each and exclude all others. Combine --space with another set."),
            GenerateKeyPair => line!("\nUse --output for age or OpenSSL, --user-id for GnuPG."),
            RecipientSet => line!("\nSpecify the old decryption credential and new recipients. --add requires a public-key-only GnuPG message."),
            SignatureVerify => line!("\nSupply the expected full fingerprint or a signer certificate with --ca-file ROOTS."),
            _=>()
        }
        if matches!(spec.action, Encrypt | Decrypt) {
            line!("\nFile      lurker {name} --method age|gnupg|openssl [CREDENTIALS] INPUT OUTPUT\nUse --passphrase for a prompt. GnuPG accepts --passphrase-file. CMS accepts a 32-byte --key-file.");
        }
        return Ok(());
    }
    line!("Lurker   ·   Vault / Directory / File / Shredder\n\nUsage   lurker ACTION [OPTIONS] [--] OPERANDS\n        lurker ACTION --help");
    let mut group = "";
    for spec in ACTIONS {
        if group != spec.group {
            group = spec.group;
            line!("\n{group}")
        }
        line!("  {:<21} {}", spec.name, spec.purpose);
    }
    line!("\nStorage   --method luks1|luks2|veracrypt|apple|geli|cgd|softraid|raid1c\nDirectory --method gocryptfs|cryfs|cryptomator|pefs\nFile      --method age|gnupg|openssl\n\n--mode privileged|unprivileged   LUKS and VeraCrypt file vaults only\nIf only one mode is supported, either value uses it.\n--cipher aes|serpent|twofish   --size 4GiB   --filesystem NAME\n--key-file FILE   --new-key-file FILE   --recipient RECIPIENT\n--color auto|always|never   --json where supported\nMount access follows filesystem and driver capabilities.");
    Ok(())
}

fn confirm(req: &Request) -> AppResult<()> {
    if !io::stdin().is_terminal() {
        return Err(AppError::new(
            "This operation requires confirmation at a terminal.",
        ));
    }
    let source = &req.paths[0];
    eprintln!(
        "{} on {:?}. Confirm the target and verify your backup before proceeding.",
        req.action.spec().name,
        source
    );
    eprint!("Type the action name to continue: ");
    io::stderr()
        .flush()
        .map_err(|e| AppError::io("Write prompt", e))?;
    let mut answer = String::new();
    io::stdin()
        .read_line(&mut answer)
        .map_err(|e| AppError::io("Read confirmation", e))?;
    if answer.trim() != req.action.spec().name {
        return Err(AppError::new("Cancelled."));
    }
    Ok(())
}

fn elevate(args: &[OsString]) -> AppResult<()> {
    if std::env::var_os("LURKER_SHUTDOWN_DEADLINE").is_some() {
        return Err(AppError::new("Shutdown requires existing authority."));
    }
    let exe = std::env::current_exe().map_err(|e| AppError::io("Resolve CLI", e))?;
    let app = trusted_privileged_executable(&exe)?;
    let program = trusted_system_executable(if cfg!(target_os = "openbsd") {
        "doas"
    } else {
        "sudo"
    })?;
    Err(AppError::io(
        "Request administrator access",
        Command::new(program).arg(app).args(args).exec(),
    ))
}

fn native_sessions() -> AppResult<Vec<ActiveVolume>> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        Ok(Vec::new())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let app = std::env::current_exe().map_err(|e| AppError::io("Resolve CLI", e))?;
        let helper = app.with_file_name("lurker-helper");
        let result = Command::new(trusted_privileged_executable(&helper)?)
            .args(["list-native", "--tracked"])
            .output()
            .map_err(|e| AppError::io("Read native volumes", e))?;
        let reply: NativeVolumeListResponse = serde_json::from_slice(&result.stdout)
            .map_err(|_| AppError::new("Invalid native volume list."))?;
        if !result.status.success() || !reply.ok {
            return Err(AppError::new(
                reply
                    .error
                    .unwrap_or_else(|| "Cannot list native volumes.".into()),
            ));
        }
        Ok(reply.volumes)
    }
}

fn explain_file_mode(req: &Request, kind: VolumeType) {
    let os = std::env::consts::OS;
    let Some(mode) = req.fixed_file_mode(os, kind) else {
        return;
    };
    // The caller prints the notice before sudo/doas. Do not repeat it
    // when the broker re-executes this command as root.
    if effective_uid() == 0
        && (std::env::var_os("SUDO_UID").is_some() || std::env::var_os("DOAS_USER").is_some())
    {
        return;
    }
    let platform = match os {
        "macos" => "macOS",
        "freebsd" => "FreeBSD",
        "openbsd" => "OpenBSD",
        "dragonfly" => "DragonFly BSD",
        _ => os,
    };
    let method = match kind {
        VolumeType::Luks1 => "LUKS1",
        VolumeType::Auto if os == "dragonfly" => "LUKS1 and VeraCrypt",
        _ => "VeraCrypt",
    };
    eprintln!(
        "{platform} supports only {} mode for {method} file vaults.",
        mode.as_str()
    );
}

pub fn run(args: &[OsString]) -> AppResult<()> {
    let help_args = args
        .iter()
        .take_while(|s| *s != "--")
        .filter(|s| !s.to_string_lossy().starts_with("--color="))
        .collect::<Vec<_>>();
    match help_args.as_slice() {
        [h] if *h == "--version" || *h == "-V" => {
            line!("lurker {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        [h] if *h == "help" || *h == "--help" || *h == "-h" => return help(None),
        [h, name] if *h == "help" => return help(name.to_str()),
        [name, h] if *h == "--help" || *h == "-h" => return help(name.to_str()),
        _ => (),
    }
    let req = Request::parse(args)?;
    let output = Output::new(req.color);
    #[cfg(not(target_os = "macos"))]
    if let Some(seconds) = req.text("timeout") {
        if std::env::var_os("LURKER_CLOSE_WORKER").is_none() {
            return crate::session_close::timed(args, seconds.parse().unwrap(), &output);
        }
    }
    let mut secrets = Secrets {
        interactive: true,
        current: None,
        new: None,
        confirmed: false,
    };
    let result = match req.route(&secrets)? {
        Route::Storage(cmd) => {
            explain_file_mode(&req, cmd.volume_type());
            if !cfg!(any(target_os = "linux", target_os = "macos"))
                && effective_uid() != 0
                && !request_requires_user_session(&cmd)?
            {
                return elevate(args);
            }
            return run_observed(cmd, output, |update| {
                #[cfg(not(target_os = "macos"))]
                update.finish_cli();
                #[cfg(target_os = "macos")]
                update.apply();
            });
        }
        Route::Sessions => req.sessions(sessions(native_sessions)?)?,
        Route::Shutdown(command) => {
            #[cfg(not(target_os = "macos"))]
            return crate::session_close::close(command, &output);
            #[cfg(target_os = "macos")]
            {
                let _ = command;
                return Err(AppError::new("Timed close requires Linux or BSD."));
            }
        }
        Route::File(backend) => req.run_file(backend, &secrets)?,
        Route::Shredder => {
            let target = shredder::Target::open(&req.paths[0])?;
            eprintln!("{}", shredder::WARNING);
            confirm(&req)?;
            target.execute(req.action)?
        }
        Route::Generate => req.generate()?,
        Route::Benchmark => req.benchmark(|cmd| run_observed(cmd, Output::silent(), |_| ()))?,
        Route::Native(kind) => {
            if effective_uid() != 0 && req.native_authorization(kind) {
                return elevate(args);
            }
            if req.needs_confirmation() {
                confirm(&req)?;
                secrets.confirmed = true
            }
            req.run_native(kind, &secrets)?
        }
    };
    if !result.is_empty() {
        line!("{result}")
    }
    Ok(())
}
