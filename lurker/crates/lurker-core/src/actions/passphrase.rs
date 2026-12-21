//! Optional character policies for the existing generatePassphrase action.
use super::Request;
use crate::{AppError, AppResult};
use std::{fs::File, io::Read};
use zeroize::Zeroizing;

const SETS: [(&str, &[u8]); 5] = [
    ("uppercase", b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    ("lowercase", b"abcdefghijklmnopqrstuvwxyz"),
    ("numbers", b"0123456789"),
    ("special-characters", b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"),
    ("space", b" "),
];

pub(super) struct Options {
    length: usize,
    sets: Vec<&'static [u8]>,
}

impl Request {
    pub(super) fn passphrase_options(&self) -> AppResult<Option<Options>> {
        let mut sets: Vec<_> = SETS
            .iter()
            .filter(|(name, _)| self.has(name))
            .map(|(_, chars)| *chars)
            .collect();
        if sets.is_empty() && !self.has("length") {
            // Keep the original 32-byte base64 encoding exactly as before.
            return Ok(None);
        }
        let length = if self.has("length") {
            self.text("length")
                .filter(|s| s.bytes().all(|c| c.is_ascii_digit()))
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|n| (1..=4096).contains(n))
                .ok_or_else(|| AppError::new("Choose a length from 1 to 4096 characters."))?
        } else {
            43
        };
        if sets.is_empty() {
            sets.push(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");
        }
        if sets.len() == 1 && self.has("space") {
            return Err(AppError::new("Select another character set with spaces."));
        }
        if length < sets.len() {
            return Err(AppError::new(
                "Allow at least one character per selected set.",
            ));
        }
        Ok(Some(Options { length, sets }))
    }
}

impl Options {
    pub(super) fn generate(self) -> AppResult<String> {
        let alphabet = self.sets.concat();
        // Discard the incomplete final range of byte values to avoid modulo bias.
        let limit = 256 - 256 % alphabet.len();
        let error = |e| AppError::io("Could not read system randomness", e);
        let mut random = File::open("/dev/urandom").map_err(error)?;
        let mut bytes = Zeroizing::new([0u8; 256]);
        let mut result = Zeroizing::new(String::with_capacity(self.length));
        loop {
            random.read_exact(bytes.as_mut()).map_err(error)?;
            for index in bytes
                .iter()
                .copied()
                .map(usize::from)
                .filter(|i| *i < limit)
            {
                result.push(alphabet[index % alphabet.len()] as char);
                if result.len() == self.length {
                    // Reject whole candidates so no position is reserved for any set.
                    if self
                        .sets
                        .iter()
                        .all(|set| result.bytes().any(|c| set.contains(&c)))
                    {
                        return Ok(std::mem::take(&mut *result));
                    }
                    result.clear();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    fn request(options: &str) -> AppResult<Request> {
        let args = std::iter::once("generatePassphrase").chain(options.split_whitespace());
        Request::parse(&args.map(Into::into).collect::<Vec<_>>())
    }

    #[test]
    fn generator_preserves_default_and_honors_selected_sets() {
        let default = request("").unwrap().generate().unwrap();
        assert_eq!(default.len(), 43);
        assert_eq!(URL_SAFE_NO_PAD.decode(default).unwrap().len(), 32);
        for n in [1, 57, 4096] {
            let result = request(&format!("--length={n}"))
                .unwrap()
                .generate()
                .unwrap();
            assert_eq!(result.len(), n);
            assert!(result
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c)));
        }
        for mask in 1..32 {
            let enabled: Vec<_> = SETS
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, pair)| *pair)
                .collect();
            if enabled == [("space", b" ".as_slice())] {
                continue;
            }
            let flags: String = enabled.iter().map(|(k, _)| format!(" --{k}")).collect();
            let result = request(&format!("--length 16{flags}"))
                .unwrap()
                .generate()
                .unwrap();
            assert_eq!(result.len(), 16);
            for (name, set) in SETS {
                assert_eq!(
                    result.bytes().any(|c| set.contains(&c)),
                    enabled.contains(&(name, set)),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn generator_rejects_invalid_policies() {
        for options in [
            "--length",
            "--length 0",
            "--length 4097",
            "--length +8",
            "--length 4.2",
            "--space",
            "--numbers=no",
            "--length 1 --numbers --space",
            "--lowercase --lowercase",
        ] {
            assert!(request(options).is_err(), "{options}");
        }
    }
}
