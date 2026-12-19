use super::{
    age_backend, cms, gpg,
    FileBackend::{self, *},
    FileOperation, FileRequest,
};
use crate::{
    actions::{
        common::{io_error, publish, run_piped, stage},
        Action, Request, Secrets,
    },
    AppError, AppResult,
};
use age::secrecy::ExposeSecret;
use serde_json::json;
use std::{
    ffi::OsStr,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

fn err(msg: &str) -> AppError {
    AppError::new(msg.to_owned())
}
fn regular(path: &Path) -> AppResult<PathBuf> {
    if !path.metadata().map_err(io_error)?.is_file() {
        return Err(err("Expected a regular file."));
    }
    path.canonicalize().map_err(io_error)
}
fn fingerprint(s: &OsStr) -> AppResult<&str> {
    s.to_str()
        .filter(|s| gpg::fingerprint(s))
        .ok_or_else(|| err("Supply the full OpenPGP fingerprint."))
}
fn prefix(path: &Path) -> AppResult<Vec<u8>> {
    let mut data = Vec::new();
    File::open(regular(path)?)
        .and_then(|f| f.take(8192).read_to_end(&mut data))
        .map_err(io_error)?;
    Ok(data)
}
fn age_header(bytes: &[u8]) -> bool {
    bytes.starts_with(b"age-encryption.org/v1\n")
        || bytes.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
}
pub(crate) fn detect(path: &Path) -> AppResult<Option<&'static str>> {
    let data = prefix(path)?;
    Ok(if age_header(&data) {
        Some("age")
    } else if data.starts_with(b"-----BEGIN PGP MESSAGE-----")
        || matches!(data.first(), Some(0x84..=0x87 | 0x8c..=0x8f | 0xc1 | 0xc3))
    {
        Some("gnupg")
    } else if data.first() == Some(&0x30)
        && data[..data.len().min(32)].windows(8).any(|p| {
            p == b"\x06\x09\x2a\x86\x48\x86\xf7\x0d" || p == b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d"
        })
    {
        Some("openssl")
    } else {
        None
    })
}

impl Request {
    fn run_file_request(
        &self,
        backend: FileBackend,
        operation: FileOperation,
        input: PathBuf,
        output: PathBuf,
        secrets: &Secrets,
    ) -> AppResult<()> {
        if (self.has("key-file") && !matches!(backend, OpenSsl))
            || (self.has("passphrase-file") && !matches!(backend, GnuPg))
        {
            return Err(err(
                "Use --passphrase-file with GnuPG and --key-file with CMS.",
            ));
        }
        let enc = operation == FileOperation::Encrypt;
        let replace = self.action == Action::RecipientSet;
        let read_secret = !replace || !enc;
        let prompt = (read_secret && self.has("passphrase")).then_some(|| secrets.password(enc));
        let path = |name: &str| self.path(name).map(Path::to_owned);
        let request = FileRequest {
            backend,
            operation,
            input,
            output,
            force: self.has("force"),
            passphrase: None,
            key_file: if read_secret {
                path("key-file").or_else(|| path("passphrase-file"))
            } else {
                None
            },
            private_key: if !enc { path("private-key") } else { None },
            public_keys: if enc {
                self.values("recipient").to_vec()
            } else {
                vec![]
            },
            certificate: if !enc { path("certificate") } else { None },
        };
        super::run_with_prompt(request, prompt)
    }

    pub fn run_file(&self, backend: FileBackend, secrets: &Secrets) -> AppResult<String> {
        use Action::*;
        let method = match backend {
            Age => "age",
            GnuPg => "gnupg",
            OpenSsl => "openssl",
        };
        if !self.action.spec().supports(method) || self.method().is_some_and(|m| m != method) {
            return Err(err("Invalid file method for this action."));
        }
        let inputs = &self.paths;
        match self.action {
            Encrypt | Decrypt | RecipientSet | Check => {
                if self.action == Check && inputs.is_empty() {
                    return check_key(self, backend, secrets);
                }
                if self.action == Encrypt && inputs.len() != 2 {
                    return Err(err("File encryption requires INPUT OUTPUT."));
                }
                self.only("method passphrase passphrase-file key-file private-key certificate recipient force add")?;
                if self.action == Check && self.has("recipient") {
                    return Err(err("Check recipients separately from encrypted files."));
                }
                if self.action == RecipientSet {
                    self.required("recipient")?;
                    if self.has("add") {
                        return add_recipients(self);
                    }
                }
                let temp = if matches!(self.action, Check | RecipientSet) {
                    Some(tempfile::TempDir::new().map_err(io_error)?)
                } else {
                    None
                };
                let output = temp
                    .as_ref()
                    .map(|dir| dir.path().join("payload"))
                    .unwrap_or_else(|| inputs[1].clone());
                let operation = if self.action == Encrypt {
                    FileOperation::Encrypt
                } else {
                    FileOperation::Decrypt
                };
                self.run_file_request(
                    backend,
                    operation,
                    inputs[0].clone(),
                    output.clone(),
                    secrets,
                )?;
                if self.action == RecipientSet {
                    self.run_file_request(
                        backend,
                        FileOperation::Encrypt,
                        output,
                        inputs[1].clone(),
                        secrets,
                    )?;
                }
                if let Some(dir) = temp {
                    dir.close().map_err(io_error)?
                }
                if self.action == Check {
                    return Ok("File authenticated.".into());
                }
            }
            ChangeKey | RecipientExport | GenerateKeyPair => {
                return manage_key(self, backend, secrets)
            }
            SignatureCreate | SignatureVerify => return signature(self, backend, secrets),
            RecipientList => {
                let entries = gpg::list_keys()?;
                return Ok(if self.has("json") {
                    json!(entries).to_string()
                } else {
                    entries.join("\n")
                });
            }
            MetadataDump => {
                let path = regular(&inputs[0])?;
                if detect(&path)? != Some(method) {
                    return Err(err("Unrecognized encrypted file."));
                }
                let bytes = prefix(&path)?;
                let info = match backend {
                    Age => {
                        let decoder = age::Decryptor::new(age::armor::ArmoredReader::new(
                            File::open(&path).map_err(io_error)?,
                        ))
                        .map_err(|_| err("Invalid age header."))?;
                        json!({"passphrase":decoder.is_scrypt(),"armor":bytes.starts_with(b"-----")})
                    }
                    GnuPg => json!({"packets":packets(&path)?}),
                    OpenSsl => {
                        run_piped(
                            cms::command()?
                                .args(["cms", "-cmsout", "-inform", "DER", "-noout", "-in"])
                                .arg(&path),
                            &[],
                        )?;
                        json!({"encoding":"DER","aes256gcm":bytes.windows(9).any(|w|w==b"\x60\x86\x48\x01\x65\x03\x04\x01\x2e")})
                    }
                };
                let report = json!({"method":method,"bytes":path.metadata().map_err(io_error)?.len(),"verified":false,"header":info});
                return Ok(if self.has("json") {
                    report.to_string()
                } else {
                    format!("{report:#}")
                });
            }
            _ => return Err(err("Use a file operation.")),
        }
        Ok(format!("{} complete.", self.action.spec().name))
    }
}

fn packets(path: &Path) -> AppResult<Vec<String>> {
    let data = run_piped(
        gpg::command()?
            .args(["--list-only", "--list-packets", "--"])
            .arg(path),
        &[],
    )?;
    Ok(String::from_utf8_lossy(&data)
        .lines()
        .filter(|l| l.starts_with(':') && l.contains(" packet:"))
        .map(|l| {
            l.split(" packet:")
                .next()
                .unwrap()
                .trim_start_matches(':')
                .to_string()
        })
        .collect())
}
fn add_recipients(req: &Request) -> AppResult<String> {
    req.only("method recipient add")?;
    let input = regular(&req.paths[0])?;
    let packets = packets(&input)?;
    if !packets.iter().any(|s| s == "pubkey enc")
        || packets.iter().any(|s| {
            !matches!(
                s.as_str(),
                "pubkey enc" | "encrypted data" | "aead encrypted"
            )
        })
    {
        return Err(err("Only public-key-only GnuPG messages support --add."));
    }
    let mut cmd = gpg::command()?;
    cmd.args(["--yes", "--trust-model", "always"]);
    for fpr in req.values("recipient") {
        cmd.arg("--recipient").arg(fingerprint(fpr)?);
    }
    let output = &req.paths[1];
    let staged = stage(output)?;
    run_piped(
        cmd.arg("--output")
            .arg(staged.path())
            .args(["--add-recipients", "--"])
            .arg(input),
        &[],
    )?;
    publish(staged, output)?;
    Ok("Recipients added.".into())
}

fn age_identity(path: &Path, secrets: &Secrets) -> AppResult<(Vec<u8>, Vec<u8>)> {
    let path = regular(path)?;
    if path.metadata().map_err(io_error)?.len() > 4 * 1024 * 1024 {
        return Err(err("Identity file too large."));
    }
    let mut data = fs::read(path).map_err(io_error)?;
    if age_header(&data) {
        let decoder = age::Decryptor::new(age::armor::ArmoredReader::new(&data[..]))
            .map_err(|_| err("Invalid protected identity."))?;
        let pass = age::scrypt::Identity::new(secrets.password(false)?.into());
        let mut plaintext = Vec::new();
        decoder
            .decrypt(std::iter::once(&pass as &dyn age::Identity))
            .map_err(|_| err("Cannot unlock identity."))?
            .read_to_end(&mut plaintext)
            .map_err(io_error)?;
        data = plaintext;
    }
    let mut recipients = vec![];
    age::IdentityFile::from_buffer(&data[..])
        .map_err(io_error)?
        .write_recipients_file(&mut recipients)
        .map_err(|_| err("Cannot derive age recipient."))?;
    Ok((data, recipients))
}

fn openssl_password(path: &Path, secrets: &Secrets) -> AppResult<String> {
    let bytes = prefix(path)?;
    if String::from_utf8_lossy(&bytes).contains("ENCRYPTED") {
        secrets.password(false)
    } else {
        Ok(String::new())
    }
}

fn manage_key(req: &Request, backend: FileBackend, secrets: &Secrets) -> AppResult<String> {
    use Action::*;
    let private = || req.required("private-key").map(Path::new);
    if matches!(backend, GnuPg) {
        let mut cmd = gpg::command()?;
        match req.action {
            GenerateKeyPair => {
                req.only("method user-id")?;
                cmd.args(["--quick-generate-key", "--"])
                    .arg(req.required("user-id")?)
                    .args(["default", "default", "never"]);
            }
            ChangeKey => {
                req.only("method private-key")?;
                if !req.paths.is_empty() {
                    return Err(err("Use --private-key FPR."));
                }
                cmd.arg("--change-passphrase")
                    .arg(fingerprint(req.required("private-key")?)?);
            }
            _ => {
                req.only("method output")?;
                let fpr = req
                    .paths
                    .first()
                    .ok_or_else(|| err("Missing public fingerprint."))?;
                let data = run_piped(
                    cmd.args(["--armor", "--export"])
                        .arg(fingerprint(fpr.as_os_str())?),
                    &[],
                )?;
                if data.is_empty() {
                    return Err(err("Unknown public fingerprint."));
                }
                let path = Path::new(req.required("output")?);
                let mut file = stage(path)?;
                file.write_all(&data).map_err(io_error)?;
                publish(file, path)?;
                return Ok("Recipient exported.".into());
            }
        }
        run_piped(&mut cmd, &[])?;
        return Ok("Keyring updated.".into());
    }
    if !req.paths.is_empty() {
        return Err(err("Use named key and output options."));
    }
    let path = Path::new(req.required("output")?);
    let mut file = stage(path)?;
    req.only(match (req.action, backend) {
        (GenerateKeyPair, _) => "method output",
        (RecipientExport, OpenSsl) => "method output certificate",
        _ => "method output private-key",
    })?;
    match (req.action, backend) {
        (GenerateKeyPair, Age) => writeln!(
            file,
            "{}",
            age::pq::Identity::generate().to_string().expose_secret()
        )
        .map_err(io_error)?,
        (RecipientExport, Age) => file
            .write_all(&age_identity(private()?, secrets)?.1)
            .map_err(io_error)?,
        (ChangeKey, Age) => {
            let data = age_identity(private()?, secrets)?.0;
            let mut enc = age::Encryptor::with_user_passphrase(secrets.password(true)?.into())
                .wrap_output(&mut file)
                .map_err(io_error)?;
            enc.write_all(&data).map_err(io_error)?;
            enc.finish().map_err(io_error)?;
        }
        (_, OpenSsl) => {
            let mut cmd = cms::command()?;
            let stdin = match req.action {
                GenerateKeyPair => {
                    cmd.args([
                        "genpkey",
                        "-algorithm",
                        "RSA",
                        "-pkeyopt",
                        "rsa_keygen_bits:3072",
                        "-aes-256-cbc",
                        "-pass",
                        "stdin",
                    ]);
                    format!("{}\n", secrets.password(true)?)
                }
                ChangeKey => {
                    let input = regular(private()?)?;
                    cmd.args(["pkey", "-in"]).arg(&input).args([
                        "-aes-256-cbc",
                        "-passin",
                        "stdin",
                        "-passout",
                        "stdin",
                    ]);
                    format!(
                        "{}\n{}\n",
                        openssl_password(&input, secrets)?,
                        secrets.password(true)?
                    )
                }
                _ => {
                    cmd.args(["x509", "-in"])
                        .arg(regular(Path::new(req.required("certificate")?))?)
                        .args(["-outform", "PEM"]);
                    String::new()
                }
            };
            run_piped(cmd.arg("-out").arg(file.path()), stdin.as_bytes())?;
        }
        _ => return Err(err("Unsupported key action.")),
    }
    publish(file, path)?;
    Ok("Key material written.".into())
}

fn check_key(req: &Request, backend: FileBackend, secrets: &Secrets) -> AppResult<String> {
    req.only("method private-key recipient")?;
    let private = req.path("private-key");
    let recipients = req.values("recipient");
    match backend {
        Age => {
            let expected = private
                .map(|p| age_identity(p, secrets).map(|v| v.1))
                .transpose()?;
            for recipient in recipients {
                let file = regular(Path::new(recipient))?;
                let mut keys = Vec::new();
                age_backend::read_recipients(&file, &mut keys)?;
                if keys.is_empty() {
                    return Err(err("Empty recipient file."));
                }
                if let Some(ref data) = expected {
                    let public = String::from_utf8_lossy(data);
                    if !fs::read_to_string(file)
                        .map_err(io_error)?
                        .lines()
                        .any(|line| {
                            public
                                .lines()
                                .any(|s| s == line.trim() && !s.starts_with('#') && !s.is_empty())
                        })
                    {
                        return Err(err("Age identity does not match recipient."));
                    }
                }
            }
        }
        OpenSsl => {
            let expected = private
                .map(|p| {
                    let pass = openssl_password(p, secrets)?;
                    run_piped(
                        cms::command()?
                            .args(["pkey", "-pubout", "-check", "-passin", "stdin", "-in"])
                            .arg(regular(p)?),
                        format!("{pass}\n").as_bytes(),
                    )
                })
                .transpose()?;
            for recipient in recipients {
                let path = regular(Path::new(recipient))?;
                let public = run_piped(
                    cms::command()?
                        .args(["x509", "-checkend", "0", "-noout", "-pubkey", "-in"])
                        .arg(&path),
                    &[],
                )?;
                if let Some(ref data) = expected {
                    let key = |bytes: &[u8]| {
                        String::from_utf8_lossy(bytes)
                            .lines()
                            .skip_while(|s| !s.starts_with("-----BEGIN"))
                            .take_while(|s| !s.starts_with("-----END"))
                            .collect::<String>()
                    };
                    if key(data).is_empty() || key(data) != key(&public) {
                        return Err(err("Private key does not match certificate."));
                    }
                }
                run_piped(
                    cms::command()?
                        .args([
                            "cms",
                            "-encrypt",
                            "-binary",
                            "-aes-256-gcm",
                            "-outform",
                            "DER",
                            "-recip",
                        ])
                        .arg(&path),
                    b"check",
                )?;
            }
        }
        GnuPg => {
            let fpr = private.map(|s| fingerprint(s.as_os_str())).transpose()?;
            if let Some(key) = fpr {
                run_piped(gpg::command()?.args(["--list-secret-keys", key]), &[])?;
            }
            for recipient in recipients {
                if let Some(key) = fpr {
                    if !fingerprint(recipient)?.eq_ignore_ascii_case(key) {
                        return Err(err("Fingerprint mismatch."));
                    }
                }
                let mut cmd = gpg::command()?;
                gpg::add_recipient(&mut cmd, recipient)?;
                run_piped(cmd.args(["--trust-model", "always", "--encrypt"]), b"check")?;
            }
        }
    }
    Ok("Key validation passed.".into())
}

fn signature(req: &Request, backend: FileBackend, secrets: &Secrets) -> AppResult<String> {
    let signer = req.required("signer")?;
    let input = regular(&req.paths[0])?;
    let output = &req.paths[1];
    let create = req.action == Action::SignatureCreate;
    let file = if create { Some(stage(output)?) } else { None };
    let sig = match &file {
        Some(f) => f.path().to_owned(),
        None => regular(output)?,
    };
    match backend {
        GnuPg => {
            req.only("method signer")?;
            let signer = fingerprint(signer)?;
            let mut cmd = gpg::command()?;
            if create {
                run_piped(
                    cmd.args(["--yes", "--local-user", signer, "--output"])
                        .arg(sig)
                        .args(["--detach-sign", "--"])
                        .arg(input),
                    &[],
                )?;
            } else {
                let status = run_piped(
                    cmd.args(["--status-fd", "1", "--verify", "--"])
                        .arg(sig)
                        .arg(input),
                    &[],
                )?;
                let status = String::from_utf8_lossy(&status);
                let mut valid = 0;
                for line in status.lines() {
                    if let Some(fields) = line.strip_prefix("[GNUPG:] VALIDSIG ") {
                        let fields: Vec<_> = fields.split_whitespace().collect();
                        if ![fields.first(), fields.get(9)]
                            .into_iter()
                            .flatten()
                            .any(|s| s.eq_ignore_ascii_case(signer))
                        {
                            return Err(err("Unexpected signer."));
                        }
                        valid += 1;
                    } else if ["REVKEYSIG", "EXPSIG", "EXPKEYSIG"]
                        .iter()
                        .any(|s| line.starts_with(&format!("[GNUPG:] {s} ")))
                    {
                        return Err(err("Expired or revoked signature."));
                    }
                }
                if valid != 1 {
                    return Err(err("Expected one valid signature."));
                }
            }
        }
        OpenSsl => {
            let cert = regular(Path::new(signer))?;
            let mut cmd = cms::command()?;
            if create {
                let key = regular(Path::new(req.required("private-key")?))?;
                let pass = openssl_password(&key, secrets)?;
                run_piped(
                    cmd.args(["cms", "-sign", "-binary", "-outform", "DER", "-signer"])
                        .arg(cert)
                        .arg("-inkey")
                        .arg(key)
                        .args(["-passin", "stdin", "-in"])
                        .arg(input)
                        .arg("-out")
                        .arg(sig),
                    format!("{pass}\n").as_bytes(),
                )?;
            } else {
                let roots = regular(Path::new(req.required("ca-file")?))?;
                run_piped(
                    cmd.args([
                        "cms",
                        "-verify",
                        "-binary",
                        "-verify_retcode",
                        "-inform",
                        "DER",
                        "-nointern",
                        "-no-CApath",
                        "-no-CAstore",
                        "-certfile",
                    ])
                    .arg(cert)
                    .arg("-CAfile")
                    .arg(roots)
                    .arg("-in")
                    .arg(sig)
                    .arg("-content")
                    .arg(input)
                    .args(["-out", "/dev/null"]),
                    &[],
                )?;
            }
        }
        _ => return Err(err("Unsupported signature method.")),
    }
    if let Some(file) = file {
        publish(file, output)?
    }
    Ok(if create {
        "Signature created."
    } else {
        "Signature verified."
    }
    .into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn file_destination_refusals_precede_secret_collection() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let occupied = temp.path().join("occupied");
        let alias = temp.path().join("alias");
        let link = temp.path().join("link");
        fs::write(&source, b"original").unwrap();
        fs::write(&occupied, b"sentinel").unwrap();
        fs::hard_link(&source, &alias).unwrap();
        symlink(&source, &link).unwrap();
        let exists = "Output already exists. --force replaces an existing regular file.";
        let same = "Input and output refer to the same file.";
        for (method, backend) in [("age", Age), ("gnupg", GnuPg), ("openssl", OpenSsl)] {
            for action in ["encrypt", "decrypt"] {
                for (target, force, message) in [
                    (&occupied, false, exists),
                    (&source, true, same),
                    (&alias, true, same),
                    (&link, true, same),
                ] {
                    let mut args = vec![
                        action.into(),
                        "--method".into(),
                        method.into(),
                        "--passphrase".into(),
                    ];
                    if force {
                        args.push("--force".into());
                    }
                    args.extend([
                        source.clone().into_os_string(),
                        target.clone().into_os_string(),
                    ]);
                    let req = Request::parse(&args).unwrap();
                    // No input is available. An eager secret request would
                    // fail with a password diagnostic before this check.
                    let error = req.run_file(backend, &Secrets::default()).unwrap_err();
                    assert_eq!(error.message, message);
                }
            }
        }
        assert_eq!(fs::read(&source).unwrap(), b"original");
        assert_eq!(fs::read(&occupied).unwrap(), b"sentinel");
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 4);
    }

    #[test]
    fn hybrid_roundtrip_and_wrong_recipient() {
        let temp = tempfile::tempdir().unwrap();
        let path = |s: &str| temp.path().join(s).to_str().unwrap().to_string();
        let run = |s: &str| {
            Request::parse(
                &s.split_whitespace()
                    .map(|v| {
                        if let Some(name) = v.strip_prefix('@') {
                            path(name).into()
                        } else {
                            v.into()
                        }
                    })
                    .collect::<Vec<_>>(),
            )?
            .run_file(Age, &Secrets::default())
        };
        fs::write(path("plain"), b"payload").unwrap();
        for name in ["one", "two"] {
            run(&format!("generateKeyPair --method age --output @{name}")).unwrap();
            run(&format!(
                "recipientExport --method age --private-key @{name} --output @{name}.pub"
            ))
            .unwrap();
        }
        run("check --method age --private-key @one --recipient @one.pub").unwrap();
        run("encrypt --method age --recipient @one.pub @plain @encrypted").unwrap();
        assert!(run("decrypt --method age --private-key @two --force @encrypted @plain").is_err());
        assert_eq!(fs::read(path("plain")).unwrap(), b"payload");
        run("recipientSet --method age --private-key @one --recipient @two.pub @encrypted @copy")
            .unwrap();
        run("check --method age --private-key @two @copy").unwrap();
        assert!(run("check --method age --private-key @one @copy").is_err());
        run("decrypt --method age --private-key @two @copy @decoded").unwrap();
        assert_eq!(fs::read(path("decoded")).unwrap(), b"payload");
    }
}
