/// Errors returned by the vault.
///
/// Every decryption or parsing failure maps to [`Error::Corrupt`] or [`Error::InvalidPin`] —
/// never to "no PIN set" (fail closed, R5).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid PIN")]
    InvalidPin,
    #[error("vault is not initialized")]
    NotInitialized,
    #[error("vault already exists")]
    AlreadyInitialized,
    #[error("vault data is corrupt or was sealed with another device secret")]
    Corrupt,
    #[error("profile data exceeds {max} bytes")]
    ProfileTooLarge { max: usize },
    #[error("PIN is already in use")]
    PinInUse,
    /// Sessions tried to change a PIN too many times since the last primary unlock (v2, SPEC "Experimental v2").
    #[error("too many PIN changes")]
    PinChangeLimit,
    #[error("no free slot left in the vault")]
    NoFreeSlot,
    #[error("unknown profile")]
    UnknownProfile,
    #[error("profile is opened by a panic PIN; remove that panic PIN first")]
    InUse,
    #[error("invalid argument: {0}")]
    InvalidArgument(&'static str),
    #[error("key derivation failed")]
    Kdf,
    /// The file names a format version this build does not know: a newer version of the app wrote it. The data is not
    /// damaged, so never answer this with a reset; ask the user to update the app. The version byte is read before
    /// anything is authenticated, so a damaged file can in rare cases report this too.
    #[error("vault was written by a newer version; update the app")]
    UnsupportedVersion,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
