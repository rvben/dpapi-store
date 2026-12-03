//! What a stored secret belongs to, and the entry id derived from it.

use sha2::{Digest, Sha256};

#[cfg(any(test, feature = "test-support"))]
use crate::codec::Malformed;
use crate::codec::Writer;
use crate::error::{Error, ErrorKind, Result};
use crate::limits::{BINDING_MAX, FIELD_MAX};

const MAGIC: &[u8; 4] = b"DPSB";
const FORMAT: u8 = 1;

/// Which of the two DPAPI stores an entry lives in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Backend {
    /// The Windows store reached from WSL through the PowerShell bridge.
    WslDpapi,
    /// The same store, used in-process on native Windows.
    WindowsDpapi,
}

impl Backend {
    pub fn name(self) -> &'static str {
        match self {
            Self::WslDpapi => "wsl-dpapi",
            Self::WindowsDpapi => "windows-dpapi",
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::WslDpapi => 1,
            Self::WindowsDpapi => 2,
        }
    }
}

/// The origin a credential was issued for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Origin {
    pub scheme: String,
    pub host: String,
    /// `None` when the origin uses its scheme's default port.
    pub port: Option<u16>,
}

/// The OAuth authority and client a bundle was issued by. Refresh requests are
/// built from these, never from current configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OAuthClient {
    pub authority: String,
    pub client_id: String,
}

/// The tool-defined part of a binding, taken from the tool's saved enrollment
/// record, never from runtime overrides.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BindingFields {
    /// The tool's name: lowercase ASCII letters, digits and `-`, starting with
    /// a letter or digit, at most 64 bytes, and not a Windows device name
    /// (`con`, `prn`, `aux`, `nul`, `com0`-`com9`, `lpt0`-`lpt9`). It names
    /// the store directory.
    pub tool: String,
    pub profile: String,
    pub origin: Origin,
    pub account: Option<String>,
    /// A tool-defined credential kind such as `api-token` or `oauth-bundle`.
    pub kind: String,
    /// A tool-defined canonical resource identity, such as a cloud id.
    pub resource: Option<String>,
    pub oauth: Option<OAuthClient>,
}

/// A WSL distro registration GUID, as the bridge's `identify` returns it:
/// 32 lowercase hex digits in the 8-4-4-4-12 form, without braces.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DistroGuid(String);

impl DistroGuid {
    /// Parses a GUID with or without braces, in either case.
    pub fn parse(text: &str) -> Result<Self> {
        let trimmed = text
            .strip_prefix('{')
            .and_then(|t| t.strip_suffix('}'))
            .unwrap_or(text);
        let lower = trimmed.to_ascii_lowercase();
        let groups: Vec<&str> = lower.split('-').collect();
        let lens = [8, 4, 4, 4, 12];
        let valid = groups.len() == lens.len()
            && groups
                .iter()
                .zip(lens)
                .all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()));
        if valid {
            Ok(Self(lower))
        } else {
            Err(Error::new(
                ErrorKind::Corrupt,
                "distro GUID is not in the 8-4-4-4-12 hex form",
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The WSL identity a `wsl-dpapi` entry belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WslIdentity {
    /// `WSL_DISTRO_NAME` at enrollment.
    pub distro: String,
    /// The distro's registration GUID, from the bridge's `identify`.
    pub guid: DistroGuid,
    /// The real Linux uid at enrollment.
    pub uid: u32,
}

/// A complete binding. Its canonical serialization is stored in every entry's
/// envelope and its SHA-256 is the entry id, so two bindings that differ in any
/// field never share an entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Binding {
    backend: Backend,
    fields: BindingFields,
    wsl: Option<WslIdentity>,
    canonical: Vec<u8>,
}

/// The SHA-256 of a binding's canonical bytes, as 64 lowercase hex digits. It
/// names the entry and lock files.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EntryId(String);

impl EntryId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for EntryId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Up to 64 lowercase letters, digits and '-', starting with a letter or
/// digit, and not a name Windows reserves for a device: the tool name is a
/// directory under the Windows user's local application data folder.
pub(crate) fn valid_tool_name(tool: &str) -> bool {
    let bytes = tool.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && !is_device_name(tool)
}

/// `con`, `prn`, `aux`, `nul`, `com0` to `com9` and `lpt0` to `lpt9`, the
/// device names among the strings `valid_tool_name` otherwise allows.
fn is_device_name(tool: &str) -> bool {
    match tool.as_bytes() {
        b"con" | b"prn" | b"aux" | b"nul" => true,
        [b'c', b'o', b'm', d] | [b'l', b'p', b't', d] => d.is_ascii_digit(),
        _ => false,
    }
}

/// The longest distro name WSL registers (`LX_INIT_DISTRO_NAME_MAX`).
const DISTRO_NAME_MAX: usize = 256;

/// A name WSL could have given a distro: 1 to 256 letters, digits, '.',
/// '_' and '-'.
pub(crate) fn valid_distro_name(distro: &str) -> bool {
    !distro.is_empty()
        && distro.len() <= DISTRO_NAME_MAX
        && distro
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl Binding {
    /// A binding for the `wsl-dpapi` store.
    pub fn wsl(fields: BindingFields, wsl: WslIdentity) -> Result<Self> {
        if !valid_distro_name(&wsl.distro) {
            return Err(Error::new(
                ErrorKind::WrongEnvironment,
                "WSL distro name is not 1 to 256 letters, digits, '.', '_' and '-'",
            ));
        }
        Self::build(Backend::WslDpapi, fields, Some(wsl))
    }

    /// A binding for the native `windows-dpapi` store. It carries no WSL
    /// fields.
    pub fn windows(fields: BindingFields) -> Result<Self> {
        Self::build(Backend::WindowsDpapi, fields, None)
    }

    fn build(backend: Backend, fields: BindingFields, wsl: Option<WslIdentity>) -> Result<Self> {
        if !valid_tool_name(&fields.tool) {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "tool name must be 1 to 64 lowercase ASCII letters, digits or '-', starting with a letter or digit, and not a Windows device name such as nul or com1",
            ));
        }
        if fields.profile.is_empty() || fields.kind.is_empty() {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "binding profile and kind must not be empty",
            ));
        }
        let canonical = encode(backend, &fields, wsl.as_ref())?;
        Ok(Self {
            backend,
            fields,
            wsl,
            canonical,
        })
    }

    pub fn backend(&self) -> Backend {
        self.backend
    }

    pub fn fields(&self) -> &BindingFields {
        &self.fields
    }

    pub fn tool(&self) -> &str {
        &self.fields.tool
    }

    /// The WSL identity, for `wsl-dpapi` bindings only.
    pub fn wsl_identity(&self) -> Option<&WslIdentity> {
        self.wsl.as_ref()
    }

    pub fn entry_id(&self) -> EntryId {
        EntryId(hex(&Sha256::digest(&self.canonical)))
    }

    pub(crate) fn canonical(&self) -> &[u8] {
        &self.canonical
    }

    /// Parses canonical bytes back into a binding, as the fake bridge does.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn decode(bytes: &[u8]) -> std::result::Result<Self, Malformed> {
        use crate::codec::Reader;
        if bytes.len() > BINDING_MAX {
            return Err(Malformed("binding length"));
        }
        let mut r = Reader::new(bytes);
        if r.take(4, "binding magic")? != MAGIC || r.u8("binding format")? != FORMAT {
            return Err(Malformed("binding magic"));
        }
        let backend = match r.u8("binding backend")? {
            1 => Backend::WslDpapi,
            2 => Backend::WindowsDpapi,
            _ => return Err(Malformed("binding backend")),
        };
        let tool = r.str(FIELD_MAX, "binding tool")?.to_owned();
        let wsl = match backend {
            Backend::WslDpapi => {
                let distro = r.str(FIELD_MAX, "binding distro")?.to_owned();
                let guid = DistroGuid::parse(r.str(FIELD_MAX, "binding guid")?)
                    .map_err(|_| Malformed("binding guid"))?;
                let uid = r.u32("binding uid")?;
                Some(WslIdentity { distro, guid, uid })
            }
            Backend::WindowsDpapi => None,
        };
        let profile = r.str(FIELD_MAX, "binding profile")?.to_owned();
        let scheme = r.str(FIELD_MAX, "binding scheme")?.to_owned();
        let host = r.str(FIELD_MAX, "binding host")?.to_owned();
        let port = match r.u8("binding port")? {
            0 => None,
            1 => Some(r.u16("binding port")?),
            _ => return Err(Malformed("binding port")),
        };
        let account = r.opt_str(FIELD_MAX, "binding account")?.map(str::to_owned);
        let kind = r.str(FIELD_MAX, "binding kind")?.to_owned();
        let resource = r.opt_str(FIELD_MAX, "binding resource")?.map(str::to_owned);
        let oauth = match r.u8("binding oauth")? {
            0 => None,
            1 => Some(OAuthClient {
                authority: r.str(FIELD_MAX, "binding authority")?.to_owned(),
                client_id: r.str(FIELD_MAX, "binding client id")?.to_owned(),
            }),
            _ => return Err(Malformed("binding oauth")),
        };
        r.finish("binding trailing bytes")?;
        let fields = BindingFields {
            tool,
            profile,
            origin: Origin { scheme, host, port },
            account,
            kind,
            resource,
            oauth,
        };
        let binding = match wsl {
            Some(w) => Self::wsl(fields, w),
            None => Self::windows(fields),
        }
        .map_err(|_| Malformed("binding fields"))?;
        // Canonical means one encoding per binding: re-encoding must give
        // back exactly the input.
        if binding.canonical != bytes {
            return Err(Malformed("binding not canonical"));
        }
        Ok(binding)
    }
}

fn encode(backend: Backend, f: &BindingFields, wsl: Option<&WslIdentity>) -> Result<Vec<u8>> {
    let all = [
        Some(f.tool.as_str()),
        Some(f.profile.as_str()),
        Some(f.origin.scheme.as_str()),
        Some(f.origin.host.as_str()),
        f.account.as_deref(),
        Some(f.kind.as_str()),
        f.resource.as_deref(),
        f.oauth.as_ref().map(|o| o.authority.as_str()),
        f.oauth.as_ref().map(|o| o.client_id.as_str()),
        wsl.map(|w| w.distro.as_str()),
    ];
    if all.iter().flatten().any(|s| s.len() > FIELD_MAX) {
        return Err(Error::new(
            ErrorKind::TooLarge,
            format!("a binding field is over {FIELD_MAX} bytes"),
        ));
    }
    let mut w = Writer::new();
    w.raw(MAGIC).u8(FORMAT).u8(backend.tag()).str(&f.tool);
    if let Some(id) = wsl {
        w.str(&id.distro).str(id.guid.as_str()).u32(id.uid);
    }
    w.str(&f.profile).str(&f.origin.scheme).str(&f.origin.host);
    match f.origin.port {
        None => w.u8(0),
        Some(p) => w.u8(1).u16(p),
    };
    w.opt_str(f.account.as_deref())
        .str(&f.kind)
        .opt_str(f.resource.as_deref());
    match &f.oauth {
        None => w.u8(0),
        Some(o) => w.u8(1).str(&o.authority).str(&o.client_id),
    };
    if w.len() > BINDING_MAX {
        return Err(Error::new(
            ErrorKind::TooLarge,
            format!(
                "binding is {} bytes, over the {BINDING_MAX}-byte limit",
                w.len()
            ),
        ));
    }
    Ok(w.finish())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn fields() -> BindingFields {
        BindingFields {
            tool: "demo-cli".into(),
            profile: "default".into(),
            origin: Origin {
                scheme: "https".into(),
                host: "example.invalid".into(),
                port: None,
            },
            account: Some("user@example.invalid".into()),
            kind: "oauth-bundle".into(),
            resource: Some("cloud-1".into()),
            oauth: Some(OAuthClient {
                authority: "https://login.example.invalid".into(),
                client_id: "client-1".into(),
            }),
        }
    }

    pub(crate) fn identity() -> WslIdentity {
        WslIdentity {
            distro: "Ubuntu".into(),
            guid: DistroGuid::parse("{0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0}").unwrap(),
            uid: 1000,
        }
    }

    #[test]
    fn canonical_bytes_round_trip() {
        let wsl = Binding::wsl(fields(), identity()).unwrap();
        assert_eq!(Binding::decode(wsl.canonical()).unwrap(), wsl);
        let win = Binding::windows(fields()).unwrap();
        assert_eq!(Binding::decode(win.canonical()).unwrap(), win);
        assert_ne!(wsl.entry_id(), win.entry_id());
    }

    /// A fixed vector, computed by an independent encoder and shared with
    /// the PowerShell bridge: entry files are found by this id.
    #[test]
    fn entry_id_vector_is_stable() {
        let id = Binding::wsl(fields(), identity()).unwrap().entry_id();
        assert_eq!(
            id.as_str(),
            include_str!("../tests/vectors/entry-id.txt").trim()
        );
    }

    type Mutation = Box<dyn Fn(&mut BindingFields, &mut WslIdentity)>;

    #[test]
    fn every_field_changes_the_entry_id() {
        let base = Binding::wsl(fields(), identity()).unwrap().entry_id();
        let mutations: Vec<Mutation> = vec![
            Box::new(|f, _| f.tool = "other-cli".into()),
            Box::new(|f, _| f.profile = "work".into()),
            Box::new(|f, _| f.origin.scheme = "http".into()),
            Box::new(|f, _| f.origin.host = "example.test".into()),
            Box::new(|f, _| f.origin.port = Some(443)),
            Box::new(|f, _| f.account = None),
            Box::new(|f, _| f.kind = "api-token".into()),
            Box::new(|f, _| f.resource = None),
            Box::new(|f, _| f.oauth = None),
            Box::new(|f, _| f.oauth.as_mut().unwrap().client_id = "client-2".into()),
            Box::new(|_, w| w.distro = "Debian".into()),
            Box::new(|_, w| {
                w.guid = DistroGuid::parse("00000000-0000-0000-0000-000000000001").unwrap()
            }),
            Box::new(|_, w| w.uid = 1001),
        ];
        let mut seen = std::collections::HashSet::new();
        seen.insert(base);
        for m in mutations {
            let (mut f, mut w) = (fields(), identity());
            m(&mut f, &mut w);
            assert!(seen.insert(Binding::wsl(f, w).unwrap().entry_id()));
        }
    }

    #[test]
    fn empty_and_absent_optional_fields_are_distinct() {
        let mut empty = fields();
        empty.account = Some(String::new());
        let mut absent = fields();
        absent.account = None;
        assert_ne!(
            Binding::windows(empty).unwrap().entry_id(),
            Binding::windows(absent).unwrap().entry_id()
        );
    }

    #[test]
    fn rejects_unsafe_tool_and_distro_names() {
        for tool in ["", "Demo", "../x", "a/b", "a.b", "-x", &"a".repeat(65)] {
            let mut f = fields();
            f.tool = tool.into();
            assert!(Binding::windows(f).is_err(), "{tool:?}");
        }
        let mut id = identity();
        id.distro = "a\\b".into();
        assert_eq!(
            Binding::wsl(fields(), id).unwrap_err().kind(),
            ErrorKind::WrongEnvironment
        );
    }

    #[test]
    fn windows_device_names_are_not_tool_names() {
        for tool in [
            "con", "prn", "aux", "nul", "com0", "com1", "com9", "lpt0", "lpt9",
        ] {
            let mut f = fields();
            f.tool = tool.into();
            let err = Binding::windows(f).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Corrupt, "{tool}");
            assert!(err.detail().contains("device name"), "{err}");
        }
        for tool in [
            "co",
            "com",
            "lpt",
            "com10",
            "console",
            "nul-x",
            "auxiliary",
            "1nul",
        ] {
            let mut f = fields();
            f.tool = tool.into();
            assert!(Binding::windows(f).is_ok(), "{tool}");
        }
    }

    #[test]
    fn a_distro_name_may_be_as_long_as_wsl_allows() {
        let mut id = identity();
        id.distro = "D".repeat(256);
        let b = Binding::wsl(fields(), id.clone()).unwrap();
        assert_eq!(Binding::decode(b.canonical()).unwrap(), b);
        id.distro = "D".repeat(257);
        assert_eq!(
            Binding::wsl(fields(), id).unwrap_err().kind(),
            ErrorKind::WrongEnvironment
        );
    }

    #[test]
    fn binding_limit_is_enforced_at_the_boundary() {
        let fixed = Binding::windows(BindingFields {
            resource: Some(String::new()),
            ..fields()
        })
        .unwrap()
        .canonical()
        .len();
        let room = BINDING_MAX - fixed;
        // Spread the room over two fields so neither passes FIELD_MAX.
        let first = room / 2;
        let at_limit = BindingFields {
            resource: Some("r".repeat(first)),
            account: Some(format!("user@example.invalid{}", "a".repeat(room - first))),
            ..fields()
        };
        assert_eq!(
            Binding::windows(at_limit.clone())
                .unwrap()
                .canonical()
                .len(),
            BINDING_MAX
        );
        let over = BindingFields {
            resource: Some("r".repeat(first + 1)),
            ..at_limit
        };
        assert_eq!(
            Binding::windows(over).unwrap_err().kind(),
            ErrorKind::TooLarge
        );
    }

    #[test]
    fn decode_rejects_non_canonical_and_trailing_bytes() {
        let b = Binding::windows(fields()).unwrap();
        let mut trailing = b.canonical().to_vec();
        trailing.push(0);
        assert!(Binding::decode(&trailing).is_err());
        let mut bad_backend = b.canonical().to_vec();
        bad_backend[5] = 9;
        assert!(Binding::decode(&bad_backend).is_err());

        // A GUID in upper case parses (and re-encodes in lower case), so
        // only the canonical check refuses it.
        let w = Binding::wsl(fields(), identity()).unwrap();
        let guid = identity().guid.as_str().as_bytes().to_vec();
        let at = w
            .canonical()
            .windows(guid.len())
            .position(|win| win == guid)
            .unwrap();
        let mut upper = w.canonical().to_vec();
        upper[at..at + guid.len()].make_ascii_uppercase();
        assert_ne!(upper, w.canonical());
        assert_eq!(
            Binding::decode(&upper).unwrap_err(),
            Malformed("binding not canonical")
        );
        assert!(Binding::decode(w.canonical()).is_ok());
    }

    #[test]
    fn guid_parsing_normalizes_and_validates() {
        let g = DistroGuid::parse("{0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0}").unwrap();
        assert_eq!(g.as_str(), "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0");
        assert!(DistroGuid::parse("0f1e2d3c4b5a69788796a5b4c3d2e1f0").is_err());
        assert!(DistroGuid::parse("{0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1fg}").is_err());
    }
}
