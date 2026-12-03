//! Size limits, each checked where a value is produced and where it is
//! consumed. A 64 KiB secret with a 4 KiB binding fits every container.

/// Largest secret a store accepts.
pub const SECRET_MAX: usize = 64 * 1024;
/// Largest canonical binding.
pub const BINDING_MAX: usize = 4 * 1024;
/// Largest single string field inside a binding.
pub(crate) const FIELD_MAX: usize = 2 * 1024;
/// Largest plaintext envelope (format, binding, secret, digest).
pub const ENVELOPE_MAX: usize = 72 * 1024;
/// Largest DPAPI ciphertext file.
pub const FILE_MAX: usize = 128 * 1024;
/// Largest wire frame body, either direction.
pub const FRAME_MAX: usize = 80 * 1024;
