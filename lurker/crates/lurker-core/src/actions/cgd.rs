use crate::{AppError, AppResult};
pub(crate) fn normalize_generated(value: &str) -> AppResult<String> {
    let tokens = tokens(value);
    if !matches!(tokens.len(), 20 | 24)
        || tokens[0] != "algorithm"
        || tokens[1] != "aes-xts"
        || tokens[8] != "keygen"
        || tokens[9] != "argon2id"
        || tokens[18] != "salt"
    {
        return Err(AppError::new("Unexpected native CGD parameter output."));
    }
    let verifier = match tokens.get(7).copied() {
        Some("ffs") => "ffs",
        Some("disklabel") => "disklabel",
        _ => return Err(AppError::new("Unsupported CGD verification method.")),
    };
    let mut result = format!("algorithm aes-xts;\niv-method encblkno1;\nkeylength 512;\nverify_method {verifier};\nkeygen argon2id {{\n iterations 3;\n memory 262144;\n parallelism 2;\n version 19;\n salt {};\n}};\n", tokens[19]);
    if tokens.len() == 24 {
        validate_params(value)?;
        result.push_str(&format!("keygen storedkey key {};\n", tokens[23]));
    }
    validate_params(&result)?;
    Ok(result)
}

fn tokens(value: &str) -> Vec<&str> {
    value
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '{' | '}' | ';'))
        .filter(|s| !s.is_empty())
        .collect()
}

pub(crate) fn validate_params(value: &str) -> AppResult<()> {
    let parts = tokens(value);
    let verifier = match parts.get(7).copied() {
        Some("ffs") => "ffs",
        Some("disklabel") => "disklabel",
        _ => return Err(AppError::new("Unsupported CGD verification method.")),
    };
    let expected = [
        "algorithm",
        "aes-xts",
        "iv-method",
        "encblkno1",
        "keylength",
        "512",
        "verify_method",
        verifier,
        "keygen",
        "argon2id",
        "iterations",
        "3",
        "memory",
        "262144",
        "parallelism",
        "2",
        "version",
        "19",
        "salt",
    ];
    if !matches!(parts.len(), 20 | 24)
        || parts[..19] != expected
        || parts[19].len() != 28
        || !parts[19].starts_with("AAAAg")
        || !parts[19].ends_with('=')
        || !parts[19]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return Err(AppError::new(
            "CGD parameters do not match Lurker's safe AES-XTS/Argon2id profile.",
        ));
    }
    if parts.len() == 24 {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let valid = parts[20..23] == ["keygen", "storedkey", "key"]
            && STANDARD
                .decode(parts[23])
                .is_ok_and(|v| v.len() == 68 && v.starts_with(&512u32.to_be_bytes()));
        if !valid {
            return Err(AppError::new("Invalid CGD rekey component."));
        }
    }
    Ok(())
}

pub(crate) fn converted_profile(raw: &str) -> AppResult<String> {
    let mut full = String::new();
    for line in raw.lines() {
        let line = line.trim();
        if let Some(part) = line.strip_suffix('\\') {
            full.push_str(part.trim_end());
        } else {
            full.push_str(line);
            full.push('\n');
        }
    }
    validate_params(&full)?;
    if tokens(&full).len() != 24 {
        return Err(AppError::new("Missing CGD rekey component."));
    }
    normalize_generated(&full)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    #[test]
    fn rekey_component_has_fixed_shape_and_cannot_inject_a_command() {
        let salt = STANDARD.encode([128u32.to_be_bytes().as_slice(), &[0; 16]].concat());
        let key = STANDARD.encode([512u32.to_be_bytes().as_slice(), &[1; 64]].concat());
        let profile=format!("algorithm aes-xts; iv-method encblkno1; keylength 512; verify_method ffs; keygen argon2id {{ iterations 3; memory 262144; parallelism 2; version 19; salt {salt}; }}; keygen storedkey key {key};");
        let normalized = converted_profile(&profile).unwrap();
        assert!(normalized.contains(&key));
        assert_eq!(
            converted_profile(
                &profile.replace(&key, &format!("{} \\\n  {}", &key[..16], &key[16..]))
            )
            .unwrap(),
            normalized
        );
        assert!(converted_profile(&profile.replace(&key, &salt)).is_err());
        assert!(converted_profile(&profile.replace("storedkey", "shell_cmd")).is_err());
        assert!(converted_profile(&profile.replace("iterations 3", "iterations 1")).is_err());
    }
}
