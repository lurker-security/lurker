//! One ordered command vocabulary for both frontends.
#[derive(Debug)]
pub struct Spec {
    pub action: Action,
    pub name: &'static str,
    pub group: &'static str,
    pub purpose: &'static str,
    pub operands: &'static str,
    pub min: usize,
    pub max: usize,
    pub options: &'static str,
    pub methods: &'static str,
}

impl Spec {
    pub fn supports(&self, method: &str) -> bool {
        self.methods.split_whitespace().any(|m| m == method)
    }
    pub fn accepts(&self, name: &str) -> bool {
        self.options.split_whitespace().any(|opt| opt == name)
    }
}

macro_rules! catalog {
    ($($variant:ident => ($name:literal, $group:literal, $purpose:literal, $operands:literal, $min:literal, $max:literal, $options:literal, $methods:literal)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        #[repr(usize)]
        pub enum Action { $($variant),+ }
        pub static ACTIONS: &[Spec] = &[
            $(Spec { action: Action::$variant, name: $name, group: $group, purpose: $purpose, operands: $operands, min: $min, max: $max, options: $options, methods: $methods }),+
        ];
        impl Action {
            pub fn spec(self) -> &'static Spec { &ACTIONS[self as usize] }
            pub fn parse(name: &str) -> Option<Self> {
                match name { $($name => Some(Action::$variant),)+ _ => None }
            }
        }
    };
}

catalog! {
    Create => ("create", "Core", "Initialize encrypted storage", "SOURCE", 1, 1, "method mode size filesystem cipher key-file force member",
        "luks1 luks2 veracrypt apple apfs geli cgd softraid raid1c gocryptfs cryfs cryptomator pefs"),
    Open => ("open", "Core", "Unlock without mounting", "SOURCE", 1, 1, "method mode key-file tag member degraded",
        "luks1 luks2 veracrypt apple apfs geli cgd softraid raid1c"),
    Close => ("close", "Core", "Unmount if needed, then lock", "SOURCE", 1, 1, "method mode tag force timeout",
        "luks1 luks2 veracrypt apple apfs geli cgd softraid raid1c"),
    Mount => ("mount", "Core", "Expose a plaintext view", "SOURCE MOUNTPOINT", 2, 2, "method mode key-file tag member degraded",
        "luks1 luks2 veracrypt apple apfs geli cgd softraid raid1c gocryptfs cryfs cryptomator pefs"),
    Unmount => ("unmount", "Core", "Unmount and lock", "TARGET", 1, 1, "method mode tag timeout",
        "luks1 luks2 veracrypt apple apfs geli cgd softraid raid1c gocryptfs cryfs cryptomator pefs"),
    Encrypt => ("encrypt", "Core", "Create encrypted storage or encrypt a file", "INPUT OUTPUT / SOURCE", 1, 2, "method mode passphrase passphrase-file key-file recipient force size filesystem cipher member",
        "luks1 luks2 veracrypt apple apfs geli cgd softraid raid1c gocryptfs cryfs cryptomator pefs age gnupg openssl"),
    Decrypt => ("decrypt", "Core", "Mount encrypted storage or decrypt a file", "INPUT OUTPUT / SOURCE MOUNTPOINT", 2, 2, "method mode passphrase passphrase-file key-file private-key certificate force tag member degraded",
        "luks1 luks2 veracrypt apple apfs geli cgd softraid raid1c gocryptfs cryfs cryptomator pefs age gnupg openssl"),
    Suspend => ("suspend", "Core", "Block I/O and evict keys", "TARGET", 1, 1, "method",
        "luks1 luks2 geli"),
    Resume => ("resume", "Core", "Reauthenticate and resume I/O", "TARGET", 1, 1, "method key-file",
        "luks1 luks2 geli"),
    Session => ("session", "Sessions", "List tracked sessions or inspect one", "[list | status TARGET]", 0, 2, "json",
        "luks1 luks2 veracrypt apple apfs geli cgd softraid raid1c gocryptfs cryfs cryptomator pefs"),
    AddKey => ("addKey", "Keys", "Enroll a new credential", "SOURCE", 1, 1, "method new-key-slot key-file new-key-file",
        "luks1 luks2 geli"),
    RemoveKey => ("removeKey", "Keys", "Remove a slot, preserving access", "SOURCE", 1, 1, "method key-slot key-file",
        "luks1 luks2 geli"),
    ChangeKey => ("changeKey", "Keys", "Replace or upgrade a credential", "SOURCE", 1, 1, "method key-slot key-file new-key-file upgrade-kdf recovery-key",
        "luks1 luks2 veracrypt apple apfs geli cgd softraid raid1c gocryptfs cryptomator"),
    TestKey => ("testKey", "Keys", "Authenticate without opening a session", "SOURCE", 1, 1, "method key-slot key-file",
        "luks1 luks2 veracrypt apfs geli pefs"),
    GeneratePassphrase => ("generatePassphrase", "Generation", "Generate a random password", "", 0, 0, "length uppercase lowercase numbers special-characters space",
        "luks1 luks2 veracrypt apple apfs geli cgd softraid raid1c gocryptfs cryfs cryptomator pefs age gnupg openssl"),
    GenerateKeyFile => ("generateKeyFile", "Generation", "Write 32 random bytes to a new file", "FILE", 1, 1, "",
        "luks1 luks2 veracrypt geli pefs openssl"),
    GenerateKeyPair => ("generateKeyPair", "Generation", "Generate an asymmetric key pair", "", 0, 0, "method output user-id",
        "age gnupg openssl"),
    MetadataDump => ("metadataDump", "Metadata", "Read metadata and keyslots", "SOURCE", 1, 1, "method json",
        "luks1 luks2 veracrypt apple apfs geli cgd gocryptfs cryfs cryptomator pefs age gnupg openssl"),
    MetadataBackup => ("metadataBackup", "Metadata", "Save recovery metadata only", "SOURCE", 1, 1, "method output",
        "luks1 luks2 veracrypt geli cgd raid1c gocryptfs cryfs cryptomator pefs"),
    MetadataRestore => ("metadataRestore", "Metadata", "Restore metadata to closed storage", "SOURCE", 1, 1, "method input",
        "luks1 luks2 veracrypt geli cgd raid1c gocryptfs cryfs cryptomator pefs"),
    MetadataRepair => ("metadataRepair", "Metadata", "Fix LUKS header or reencryption metadata", "SOURCE", 1, 1, "method",
        "luks1 luks2"),
    RecipientList => ("recipientList", "Recipients", "List public encryption keys", "", 0, 0, "method json",
        "gnupg"),
    RecipientExport => ("recipientExport", "Recipients", "Export public recipient material", "[FPR]", 0, 1, "method private-key certificate output",
        "age gnupg openssl"),
    RecipientSet => ("recipientSet", "Recipients", "Replace recipients or add a GnuPG recipient", "INPUT OUTPUT", 2, 2, "method passphrase passphrase-file key-file private-key certificate recipient add",
        "age gnupg openssl"),
    SignatureCreate => ("signatureCreate", "Signatures", "Create a detached signature", "INPUT SIGNATURE", 2, 2, "method signer private-key",
        "gnupg openssl"),
    SignatureVerify => ("signatureVerify", "Signatures", "Verify the expected signer", "INPUT SIGNATURE", 2, 2, "method signer ca-file",
        "gnupg openssl"),
    Benchmark => ("benchmark", "Methods", "Compare encryption performance", "", 0, 0, "method json",
        "luks1 luks2 veracrypt apple apfs geli cgd softraid raid1c gocryptfs cryfs cryptomator pefs age gnupg openssl"),
    Check => ("check", "Validation", "Validate integrity, backups or keys", "[SOURCE]", 0, 1, "method backup recipient private-key certificate passphrase passphrase-file key-file",
        "luks1 luks2 veracrypt apple geli cgd raid1c gocryptfs cryfs cryptomator pefs age gnupg openssl"),
    Scramble => ("scramble", "Shredder", "Overwrite a file with random bytes and keep its original length.", "FILE", 1, 1, "", ""),
    Shred => ("shred", "Shredder", "Overwrite a file with random bytes, verify it and delete it.", "FILE", 1, 1, "", ""),
}
