# dpapi-store bridge: one request per process. The Rust side sends this
# script on stdin after a small bootstrap, waits for the handshake line and
# sends one request frame. A read (identify, get, get_locked, probe) is
# followed by the end of stdin; the script answers with one response frame
# on stdout. A mutation (set, set_if, delete) carries no secret: the script
# takes the entry's mutation lock and answers `ready`, and only then does
# the caller send the commit frame (with the secret) and close stdin. The
# script applies the commit under the lock and answers. A caller that dies
# before its commit changes nothing, and a later caller waits for the lock
# (for longer than an orphan can hold it) until an orphaned commit is
# applied; so does get_locked, the read a caller holding the entry guard
# makes before deciding anything. Secrets never reach the command line, the
# environment, stderr or a log; stderr carries exception type names only.
#
# Exit codes: 0 a response was written (an error status included), 4 the
# request or commit frame was malformed or the input ended early, 5 an
# unexpected failure, 6 a mutation was applied but its flush failed (no
# response), 7 no commit arrived in time, 10 the C# part did not compile.
# After `ready`, 4 and 7 come only from reading the commit, before anything
# is applied: the caller reports them as "nothing was changed".

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$requestStream = $args[0]

$source = @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

public static class DpapiStoreBridge
{
    // Limits, as in limits.rs.
    const int SECRET_MAX = 64 * 1024;
    const int BINDING_MAX = 4 * 1024;
    const int FIELD_MAX = 2 * 1024;
    const int ENVELOPE_MAX = 72 * 1024;
    const int FILE_MAX = 128 * 1024;
    const int FRAME_MAX = 80 * 1024;
    const int VERSION_LEN = 32;
    const byte PROTOCOL = 1;

    const byte OP_IDENTIFY = 1, OP_GET = 2, OP_SET = 3, OP_SET_IF = 4, OP_DELETE = 5, OP_PROBE = 6,
        OP_GET_LOCKED = 7;

    const byte STATUS_OK = 0, STATUS_MISSING = 1, STATUS_CHANGED = 2, STATUS_READY = 3;
    const byte UNAVAILABLE = 16, LOCKED = 17, ACCESS_DENIED = 18, IO = 19, CORRUPT = 20,
        TOO_LARGE = 21, BUSY = 22, WRONG_ENVIRONMENT = 23;

    const uint GENERIC_READ = 0x80000000, GENERIC_WRITE = 0x40000000, DELETE = 0x00010000;
    const uint SHARE_READ = 1, SHARE_WRITE = 2, SHARE_DELETE = 4;
    const uint CREATE_NEW = 1, OPEN_EXISTING = 3, OPEN_ALWAYS = 4;
    const uint ATTRIBUTE_NORMAL = 0x80, FLAG_WRITE_THROUGH = 0x80000000, FLAG_BACKUP_SEMANTICS = 0x02000000;
    const int FILE_DISPOSITION_INFO_EX = 21, FILE_RENAME_INFO_EX = 22;
    const uint RENAME_REPLACE_IF_EXISTS = 0x1, RENAME_POSIX_SEMANTICS = 0x2, RENAME_IGNORE_READONLY = 0x40;
    const uint DISPOSITION_DELETE = 0x1, DISPOSITION_POSIX_SEMANTICS = 0x2;
    const uint CRYPTPROTECT_UI_FORBIDDEN = 0x1;

    const int ERROR_FILE_NOT_FOUND = 2, ERROR_PATH_NOT_FOUND = 3, ERROR_ACCESS_DENIED = 5,
        ERROR_SHARING_VIOLATION = 32, ERROR_NOT_SUPPORTED = 50, ERROR_INVALID_PARAMETER = 87;
    const int STATUS_DELETE_PENDING = unchecked((int)0xC0000056);
    const int NTE_BAD_KEY_STATE = unchecked((int)0x8009000B);

    const int LOCK_WAIT_MS = 5000;
    const int DELETE_PENDING_WAIT_MS = 2000;
    const int FLUSH_WAIT_MS = 10000;
    // How long a mutation holds the lock waiting for its commit; the caller
    // sends it as soon as it reads `ready`.
    const int COMMIT_WAIT_MS = 10000;
    // How long the mutation lock is waited for: an orphan whose caller died
    // before committing holds it for its whole commit wait, and one that
    // was committed holds it while it applies.
    const int MUTATION_LOCK_WAIT_MS = COMMIT_WAIT_MS + LOCK_WAIT_MS;
    static readonly TimeSpan STALE_TEMP = TimeSpan.FromMinutes(10);

    static readonly byte[] HANDSHAKE = Encoding.ASCII.GetBytes("dpapi-store-bridge 1 ready\n");
    static readonly byte[] REQUEST_MAGIC = Encoding.ASCII.GetBytes("DPSQ");
    static readonly byte[] COMMIT_MAGIC = Encoding.ASCII.GetBytes("DPSC");
    static readonly byte[] RESPONSE_MAGIC = Encoding.ASCII.GetBytes("DPSR");
    static readonly byte[] BINDING_MAGIC = Encoding.ASCII.GetBytes("DPSB");
    static readonly byte[] ENVELOPE_MAGIC = Encoding.ASCII.GetBytes("DPSE");
    static readonly UTF8Encoding STRICT_UTF8 = new UTF8Encoding(false, true);

    // ---- Failures -------------------------------------------------------

    sealed class StoreError : Exception
    {
        public readonly byte Status;
        public StoreError(byte status) { Status = status; }
    }

    sealed class MalformedRequest : Exception { }

    /// A mutation was applied but not flushed: the bridge exits without a
    /// response, so the caller reports an unknown outcome.
    sealed class FlushFailed : Exception { }

    /// No commit arrived within COMMIT_WAIT_MS; nothing was changed.
    sealed class CommitTimeout : Exception { }

    static StoreError Win32Failure(int code)
    {
        return new StoreError(code == ERROR_ACCESS_DENIED ? ACCESS_DENIED : IO);
    }

    static StoreError IoFailure(Exception e)
    {
        return new StoreError(e is UnauthorizedAccessException ? ACCESS_DENIED : IO);
    }

    // ---- Native API -----------------------------------------------------

    [StructLayout(LayoutKind.Sequential)]
    struct DataBlob
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle handle, int infoClass, byte[] info, uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool FlushFileBuffers(SafeFileHandle handle);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool GetVolumePathNameW(string name, StringBuilder root, uint length);

    [DllImport("ntdll.dll")]
    static extern int RtlGetLastNtStatus();

    [DllImport("crypt32.dll", SetLastError = true)]
    static extern bool CryptProtectData(ref DataBlob input, IntPtr description, IntPtr entropy,
        IntPtr reserved, IntPtr prompt, uint flags, ref DataBlob output);

    [DllImport("crypt32.dll", SetLastError = true)]
    static extern bool CryptUnprotectData(ref DataBlob input, IntPtr description, IntPtr entropy,
        IntPtr reserved, IntPtr prompt, uint flags, ref DataBlob output);

    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr memory);

    /// Opens a file; on failure returns null with the Win32 error and the
    /// thread's last NT status, read straight after the call.
    static SafeFileHandle Open(string path, uint access, uint share, uint disposition, uint flags,
        out int error, out int ntStatus)
    {
        SafeFileHandle h = CreateFileW(path, access, share, IntPtr.Zero, disposition, flags, IntPtr.Zero);
        if (h.IsInvalid)
        {
            error = Marshal.GetLastWin32Error();
            ntStatus = RtlGetLastNtStatus();
            h.Dispose();
            return null;
        }
        error = 0;
        ntStatus = 0;
        return h;
    }

    /// Opens a file, retrying a sharing violation for up to waitMs.
    static SafeFileHandle OpenRetrying(string path, uint access, uint share, uint disposition, uint flags,
        int waitMs, out int error)
    {
        System.Diagnostics.Stopwatch clock = System.Diagnostics.Stopwatch.StartNew();
        int backoff = 5;
        while (true)
        {
            int ntStatus;
            SafeFileHandle h = Open(path, access, share, disposition, flags, out error, out ntStatus);
            if (h != null || error != ERROR_SHARING_VIOLATION || clock.ElapsedMilliseconds >= waitMs)
            {
                return h;
            }
            Thread.Sleep(backoff);
            backoff = Math.Min(backoff * 2, 100);
        }
    }

    static byte[] Protect(byte[] plain)
    {
        GCHandle pin = GCHandle.Alloc(plain, GCHandleType.Pinned);
        try
        {
            DataBlob input = new DataBlob();
            input.cbData = plain.Length;
            input.pbData = pin.AddrOfPinnedObject();
            DataBlob output = new DataBlob();
            if (!CryptProtectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                CRYPTPROTECT_UI_FORBIDDEN, ref output))
            {
                throw new StoreError(LOCKED);
            }
            byte[] cipher = new byte[output.cbData];
            Marshal.Copy(output.pbData, cipher, 0, output.cbData);
            LocalFree(output.pbData);
            return cipher;
        }
        finally
        {
            pin.Free();
        }
    }

    /// Decrypts an entry. The native plaintext buffer is wiped before it is
    /// freed.
    static byte[] Unprotect(byte[] cipher)
    {
        GCHandle pin = GCHandle.Alloc(cipher, GCHandleType.Pinned);
        try
        {
            DataBlob input = new DataBlob();
            input.cbData = cipher.Length;
            input.pbData = pin.AddrOfPinnedObject();
            DataBlob output = new DataBlob();
            if (!CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                CRYPTPROTECT_UI_FORBIDDEN, ref output))
            {
                int error = Marshal.GetLastWin32Error();
                throw new StoreError(error == NTE_BAD_KEY_STATE ? LOCKED : CORRUPT);
            }
            byte[] plain = new byte[output.cbData];
            Marshal.Copy(output.pbData, plain, 0, output.cbData);
            Marshal.Copy(new byte[output.cbData], 0, output.pbData, output.cbData);
            LocalFree(output.pbData);
            return plain;
        }
        finally
        {
            pin.Free();
        }
    }

    /// The FILE_RENAME_INFO buffer: flags, root directory handle, name
    /// length in bytes, then the NUL-terminated name.
    static void PosixRename(SafeFileHandle handle, string target, out int error)
    {
        int handleOffset = IntPtr.Size == 8 ? 8 : 4;
        int lengthOffset = handleOffset + IntPtr.Size;
        int nameOffset = lengthOffset + 4;
        byte[] name = Encoding.Unicode.GetBytes(target);
        byte[] info = new byte[nameOffset + name.Length + 2];
        BitConverter.GetBytes(RENAME_REPLACE_IF_EXISTS | RENAME_POSIX_SEMANTICS | RENAME_IGNORE_READONLY)
            .CopyTo(info, 0);
        BitConverter.GetBytes((uint)name.Length).CopyTo(info, lengthOffset);
        name.CopyTo(info, nameOffset);
        error = SetFileInformationByHandle(handle, FILE_RENAME_INFO_EX, info, (uint)info.Length)
            ? 0 : Marshal.GetLastWin32Error();
    }

    static void PosixDelete(SafeFileHandle handle, out int error)
    {
        byte[] info = BitConverter.GetBytes(DISPOSITION_DELETE | DISPOSITION_POSIX_SEMANTICS);
        error = SetFileInformationByHandle(handle, FILE_DISPOSITION_INFO_EX, info, (uint)info.Length)
            ? 0 : Marshal.GetLastWin32Error();
    }

    /// Retries a rename or delete while it fails with a sharing violation.
    static int RetrySharing(Func<int> op)
    {
        System.Diagnostics.Stopwatch clock = System.Diagnostics.Stopwatch.StartNew();
        int backoff = 5;
        while (true)
        {
            int error = op();
            if (error != ERROR_SHARING_VIOLATION || clock.ElapsedMilliseconds >= LOCK_WAIT_MS)
            {
                return error;
            }
            Thread.Sleep(backoff);
            backoff = Math.Min(backoff * 2, 100);
        }
    }

    /// Flushes the root directory of the volume holding path. A
    /// non-administrator may be refused.
    static bool FlushVolumeRoot(string path)
    {
        StringBuilder root = new StringBuilder(1024);
        if (!GetVolumePathNameW(path, root, (uint)root.Capacity))
        {
            return false;
        }
        int error, ntStatus;
        using (SafeFileHandle h = Open(root.ToString(), GENERIC_WRITE, SHARE_READ | SHARE_WRITE | SHARE_DELETE,
            OPEN_EXISTING, FLAG_BACKUP_SEMANTICS, out error, out ntStatus))
        {
            return h != null && FlushFileBuffers(h);
        }
    }

    // ---- Codec ----------------------------------------------------------

    sealed class Reader
    {
        readonly byte[] buf;
        readonly int end;
        int pos;

        public Reader(byte[] buf, int start, int length)
        {
            this.buf = buf;
            pos = start;
            end = start + length;
        }

        public byte[] Take(int n)
        {
            if (n < 0 || end - pos < n) { throw new MalformedRequest(); }
            byte[] out_ = new byte[n];
            Buffer.BlockCopy(buf, pos, out_, 0, n);
            pos += n;
            return out_;
        }

        public bool TakeEquals(byte[] expected)
        {
            byte[] got = Take(expected.Length);
            for (int i = 0; i < got.Length; i++)
            {
                if (got[i] != expected[i]) { return false; }
            }
            return true;
        }

        public byte U8() { return Take(1)[0]; }

        public ushort U16() { return BitConverter.ToUInt16(Take(2), 0); }

        public uint U32() { return BitConverter.ToUInt32(Take(4), 0); }

        public byte[] Bytes(int max)
        {
            uint len = U32();
            if (len > (uint)max) { throw new MalformedRequest(); }
            return Take((int)len);
        }

        public string Str(int max)
        {
            byte[] raw = Bytes(max);
            try { return STRICT_UTF8.GetString(raw); }
            catch (ArgumentException) { throw new MalformedRequest(); }
        }

        public string OptStr(int max)
        {
            byte flag = U8();
            if (flag == 0) { return null; }
            if (flag == 1) { return Str(max); }
            throw new MalformedRequest();
        }

        public void Finish()
        {
            if (pos != end) { throw new MalformedRequest(); }
        }
    }

    sealed class Writer
    {
        readonly MemoryStream buf = new MemoryStream();

        public Writer Raw(byte[] b) { Reserve(b.Length); buf.Write(b, 0, b.Length); return this; }
        public Writer U8(byte v) { Reserve(1); buf.WriteByte(v); return this; }

        // Grows the buffer here rather than inside MemoryStream, so the array
        // it leaves behind, which may hold a secret written earlier (a GET
        // response appends the version after the envelope), is wiped.
        void Reserve(int count)
        {
            long need = buf.Length + count;
            if (need <= buf.Capacity) { return; }
            byte[] old = buf.GetBuffer();
            buf.Capacity = (int)Math.Max(need, Math.Max(256L, buf.Capacity * 2L));
            Wipe(old);
        }
        public Writer U16(ushort v) { return Raw(BitConverter.GetBytes(v)); }
        public Writer U32(uint v) { return Raw(BitConverter.GetBytes(v)); }
        public Writer Bytes(byte[] b) { return U32((uint)b.Length).Raw(b); }
        public Writer Str(string s) { return Bytes(STRICT_UTF8.GetBytes(s)); }
        public Writer OptStr(string s) { return s == null ? U8(0) : U8(1).Str(s); }
        public int Length { get { return (int)buf.Length; } }

        /// The bytes written; the internal buffer is wiped, since it may
        /// hold a secret.
        public byte[] Finish()
        {
            byte[] out_ = buf.ToArray();
            Wipe(buf.GetBuffer());
            return out_;
        }
    }

    static void Wipe(byte[] b)
    {
        if (b != null) { Array.Clear(b, 0, b.Length); }
    }

    static bool SameBytes(byte[] a, byte[] b)
    {
        if (a.Length != b.Length) { return false; }
        for (int i = 0; i < a.Length; i++)
        {
            if (a[i] != b[i]) { return false; }
        }
        return true;
    }

    static string Hex(byte[] bytes)
    {
        StringBuilder sb = new StringBuilder(bytes.Length * 2);
        foreach (byte b in bytes) { sb.Append(b.ToString("x2")); }
        return sb.ToString();
    }

    static byte[] Sha256Of(byte[] bytes, int length)
    {
        using (SHA256 sha = SHA256.Create())
        {
            return sha.ComputeHash(bytes, 0, length);
        }
    }

    // ---- Binding ---------------------------------------------------------

    static bool ValidToolName(string tool)
    {
        if (tool.Length == 0 || tool.Length > 64) { return false; }
        if (!IsLowerAlnum(tool[0])) { return false; }
        foreach (char c in tool)
        {
            if (!IsLowerAlnum(c) && c != '-') { return false; }
        }
        return !IsDeviceName(tool);
    }

    // The device names Windows reserves among the names ValidToolName
    // otherwise allows; a tool name is a directory under LOCALAPPDATA.
    static bool IsDeviceName(string tool)
    {
        if (tool == "con" || tool == "prn" || tool == "aux" || tool == "nul") { return true; }
        return tool.Length == 4 && (tool.StartsWith("com", StringComparison.Ordinal)
            || tool.StartsWith("lpt", StringComparison.Ordinal)) && tool[3] >= '0' && tool[3] <= '9';
    }

    static bool IsLowerAlnum(char c)
    {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    }

    static bool ValidDistroName(string distro)
    {
        // WSL registers names of up to 256 characters (LX_INIT_DISTRO_NAME_MAX).
        if (distro.Length == 0 || distro.Length > 256) { return false; }
        foreach (char c in distro)
        {
            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                || c == '.' || c == '_' || c == '-';
            if (!ok) { return false; }
        }
        return true;
    }

    /// A GUID in the 8-4-4-4-12 lowercase hex form, or null. Braces and
    /// upper case are accepted and normalized.
    static string NormalizeGuid(string text)
    {
        string t = text;
        if (t.Length >= 2 && t[0] == '{' && t[t.Length - 1] == '}')
        {
            t = t.Substring(1, t.Length - 2);
        }
        t = t.ToLowerInvariant();
        string[] groups = t.Split('-');
        int[] lens = { 8, 4, 4, 4, 12 };
        if (groups.Length != lens.Length) { return null; }
        for (int i = 0; i < lens.Length; i++)
        {
            if (groups[i].Length != lens[i]) { return null; }
            foreach (char c in groups[i])
            {
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) { return null; }
            }
        }
        return t;
    }

    sealed class Binding
    {
        public byte Backend;
        public string Tool, Distro, Guid, Profile, Scheme, Host, Account, Kind, Resource, Authority, ClientId;
        public uint Uid;
        public bool HasPort, HasOAuth;
        public ushort Port;
        public byte[] Canonical;

        public string EntryId { get { return Hex(Sha256Of(Canonical, Canonical.Length)); } }

        byte[] Encode()
        {
            Writer w = new Writer();
            w.Raw(BINDING_MAGIC).U8(1).U8(Backend).Str(Tool);
            if (Backend == 1) { w.Str(Distro).Str(Guid).U32(Uid); }
            w.Str(Profile).Str(Scheme).Str(Host);
            if (HasPort) { w.U8(1).U16(Port); } else { w.U8(0); }
            w.OptStr(Account).Str(Kind).OptStr(Resource);
            if (HasOAuth) { w.U8(1).Str(Authority).Str(ClientId); } else { w.U8(0); }
            return w.Finish();
        }

        /// Parses canonical binding bytes as binding.rs does: every field
        /// within its limit, valid names, and re-encoding gives back the
        /// input. Anything else is Corrupt.
        public static Binding Decode(byte[] bytes)
        {
            try
            {
                return DecodeStrict(bytes);
            }
            catch (MalformedRequest)
            {
                throw new StoreError(CORRUPT);
            }
        }

        static Binding DecodeStrict(byte[] bytes)
        {
            if (bytes.Length > BINDING_MAX) { throw new MalformedRequest(); }
            Reader r = new Reader(bytes, 0, bytes.Length);
            if (!r.TakeEquals(BINDING_MAGIC) || r.U8() != 1) { throw new MalformedRequest(); }
            Binding b = new Binding();
            b.Backend = r.U8();
            if (b.Backend != 1 && b.Backend != 2) { throw new MalformedRequest(); }
            b.Tool = r.Str(FIELD_MAX);
            if (b.Backend == 1)
            {
                b.Distro = r.Str(FIELD_MAX);
                b.Guid = r.Str(FIELD_MAX);
                b.Uid = r.U32();
            }
            b.Profile = r.Str(FIELD_MAX);
            b.Scheme = r.Str(FIELD_MAX);
            b.Host = r.Str(FIELD_MAX);
            byte port = r.U8();
            if (port == 1) { b.HasPort = true; b.Port = r.U16(); }
            else if (port != 0) { throw new MalformedRequest(); }
            b.Account = r.OptStr(FIELD_MAX);
            b.Kind = r.Str(FIELD_MAX);
            b.Resource = r.OptStr(FIELD_MAX);
            byte oauth = r.U8();
            if (oauth == 1) { b.HasOAuth = true; b.Authority = r.Str(FIELD_MAX); b.ClientId = r.Str(FIELD_MAX); }
            else if (oauth != 0) { throw new MalformedRequest(); }
            r.Finish();

            bool valid = ValidToolName(b.Tool) && b.Profile.Length > 0 && b.Kind.Length > 0;
            if (b.Backend == 1)
            {
                valid = valid && ValidDistroName(b.Distro) && NormalizeGuid(b.Guid) == b.Guid;
            }
            if (!valid) { throw new MalformedRequest(); }
            b.Canonical = bytes;
            if (!SameBytes(b.Encode(), bytes)) { throw new MalformedRequest(); }
            return b;
        }
    }

    /// The envelope DPAPI encrypts: magic, format, binding, secret, and a
    /// SHA-256 over all of it (envelope.rs).
    static byte[] Seal(Binding binding, byte[] secret)
    {
        if (secret.Length > SECRET_MAX) { throw new StoreError(TOO_LARGE); }
        Writer w = new Writer();
        w.Raw(ENVELOPE_MAGIC).U8(1).Bytes(binding.Canonical).Bytes(secret);
        byte[] body = w.Finish();
        byte[] envelope = new byte[body.Length + 32];
        Buffer.BlockCopy(body, 0, envelope, 0, body.Length);
        Buffer.BlockCopy(Sha256Of(body, body.Length), 0, envelope, body.Length, 32);
        Wipe(body);
        return envelope;
    }

    /// Checks a decrypted envelope as envelope.rs opens it: its length, its
    /// digest, its format, and that it holds this binding. Anything else is
    /// Corrupt, so a secret sealed for another binding never leaves Windows.
    static void CheckEnvelope(Binding binding, byte[] envelope)
    {
        if (envelope.Length > ENVELOPE_MAX || envelope.Length < 32) { throw new StoreError(CORRUPT); }
        int bodyLength = envelope.Length - 32;
        byte[] digest = Sha256Of(envelope, bodyLength);
        for (int i = 0; i < 32; i++)
        {
            if (digest[i] != envelope[bodyLength + i]) { throw new StoreError(CORRUPT); }
        }
        try
        {
            Reader r = new Reader(envelope, 0, bodyLength);
            if (!r.TakeEquals(ENVELOPE_MAGIC) || r.U8() != 1) { throw new StoreError(CORRUPT); }
            byte[] stored = r.Bytes(BINDING_MAX);
            byte[] secret = r.Bytes(SECRET_MAX);
            Wipe(secret);
            r.Finish();
            if (!SameBytes(stored, binding.Canonical)) { throw new StoreError(CORRUPT); }
        }
        catch (MalformedRequest)
        {
            throw new StoreError(CORRUPT);
        }
    }

    // ---- WSL identity ---------------------------------------------------

    /// The registration GUID of the distro named distro (case-insensitive),
    /// which must be registered exactly once for this Windows user.
    static string DistroGuid(string distro)
    {
        using (RegistryKey lxss = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Lxss"))
        {
            if (lxss == null) { throw new StoreError(WRONG_ENVIRONMENT); }
            string found = null;
            int matches = 0;
            foreach (string sub in lxss.GetSubKeyNames())
            {
                using (RegistryKey key = lxss.OpenSubKey(sub))
                {
                    string name = key == null ? null : key.GetValue("DistributionName") as string;
                    if (name != null && string.Equals(name, distro, StringComparison.OrdinalIgnoreCase))
                    {
                        matches++;
                        found = sub;
                    }
                }
            }
            string guid = matches == 1 ? NormalizeGuid(found) : null;
            if (guid == null) { throw new StoreError(WRONG_ENVIRONMENT); }
            return guid;
        }
    }

    /// Checks that a binding belongs to the distro the request came from.
    static void CheckEnvironment(Binding binding, string distro)
    {
        if (binding.Backend != 1 || !string.Equals(binding.Distro, distro, StringComparison.Ordinal)
            || DistroGuid(distro) != binding.Guid)
        {
            throw new StoreError(WRONG_ENVIRONMENT);
        }
    }

    // ---- Store ----------------------------------------------------------

    static string CredentialsDir(string tool)
    {
        string root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrEmpty(root) || !Path.IsPathRooted(root) || !Directory.Exists(root))
        {
            throw new StoreError(UNAVAILABLE);
        }
        return Path.Combine(Path.Combine(root, tool), "credentials");
    }

    static void CreateDir(string dir)
    {
        try { Directory.CreateDirectory(dir); }
        catch (UnauthorizedAccessException e) { throw IoFailure(e); }
        catch (IOException e) { throw IoFailure(e); }
    }

    static byte[] ReadLimited(SafeFileHandle handle)
    {
        using (FileStream fs = new FileStream(handle, FileAccess.Read, 1))
        {
            byte[] buf = new byte[FILE_MAX + 1];
            int total = 0;
            try
            {
                while (total < buf.Length)
                {
                    int n = fs.Read(buf, total, buf.Length - total);
                    if (n <= 0) { break; }
                    total += n;
                }
            }
            catch (IOException e) { throw IoFailure(e); }
            if (total > FILE_MAX) { throw new StoreError(TOO_LARGE); }
            byte[] out_ = new byte[total];
            Buffer.BlockCopy(buf, 0, out_, 0, total);
            return out_;
        }
    }

    /// Opens an entry for reading: null when it does not exist; a file in
    /// delete-pending state is retried briefly, then Busy.
    static SafeFileHandle OpenEntry(string path)
    {
        System.Diagnostics.Stopwatch clock = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            int error, ntStatus;
            SafeFileHandle h = Open(path, GENERIC_READ, SHARE_READ | SHARE_WRITE | SHARE_DELETE,
                OPEN_EXISTING, ATTRIBUTE_NORMAL, out error, out ntStatus);
            if (h != null) { return h; }
            if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) { return null; }
            if (error != ERROR_ACCESS_DENIED || ntStatus != STATUS_DELETE_PENDING) { throw Win32Failure(error); }
            if (clock.ElapsedMilliseconds >= DELETE_PENDING_WAIT_MS) { throw new StoreError(BUSY); }
            Thread.Sleep(20);
        }
    }

    /// The current file bytes of an entry, or null when it does not exist.
    static byte[] ReadEntry(string path)
    {
        SafeFileHandle h = OpenEntry(path);
        if (h == null) { return null; }
        using (h) { return ReadLimited(h); }
    }

    /// The per-entry mutation lock, released when the handle closes.
    static SafeFileHandle MutationLock(string dir, string entry)
    {
        string locks = Path.Combine(dir, "locks");
        CreateDir(locks);
        int error;
        SafeFileHandle h = OpenRetrying(Path.Combine(locks, entry + ".lock"), GENERIC_READ | GENERIC_WRITE, 0,
            OPEN_ALWAYS, ATTRIBUTE_NORMAL, MUTATION_LOCK_WAIT_MS, out error);
        if (h == null)
        {
            throw error == ERROR_SHARING_VIOLATION ? new StoreError(BUSY) : Win32Failure(error);
        }
        return h;
    }

    static bool IsTempOf(string name, string entry)
    {
        string prefix = entry + ".";
        if (name.Length != prefix.Length + 16 + 4 || !name.StartsWith(prefix, StringComparison.Ordinal)
            || !name.EndsWith(".tmp", StringComparison.Ordinal))
        {
            return false;
        }
        foreach (char c in name.Substring(prefix.Length, 16))
        {
            bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) { return false; }
        }
        return true;
    }

    static void RemoveStaleTemps(string dir, string entry)
    {
        string[] names;
        try { names = Directory.GetFiles(dir); }
        catch (Exception) { return; }
        // File times are wall-clock, so their age is too. Waits use Stopwatch.
        DateTime now = DateTime.UtcNow; // wall-clock: file age
        foreach (string path in names)
        {
            if (!IsTempOf(Path.GetFileName(path), entry)) { continue; }
            try
            {
                if (now - File.GetLastWriteTimeUtc(path) > STALE_TEMP) { File.Delete(path); }
            }
            catch (Exception) { }
        }
    }

    static string RandomHex()
    {
        byte[] random = new byte[8];
        using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
        {
            rng.GetBytes(random);
        }
        return Hex(random);
    }

    /// Writes the staged copy through h, just created at tmp write-through,
    /// flushes it, and checks that it reads back and decrypts to the sealed
    /// envelope.
    static void Stage(SafeFileHandle h, string tmp, byte[] cipher, byte[] sealed_)
    {
        using (FileStream fs = new FileStream(h, FileAccess.Write, 1))
        {
            try
            {
                fs.Write(cipher, 0, cipher.Length);
                fs.Flush(true);
            }
            catch (IOException e) { throw IoFailure(e); }
        }
        byte[] back = ReadEntry(tmp);
        bool ok = back != null && SameBytes(back, cipher);
        if (ok)
        {
            byte[] plain = Unprotect(back);
            ok = SameBytes(plain, sealed_);
            Wipe(plain);
        }
        if (!ok) { throw new StoreError(IO); }
    }

    /// Writes secret to path, under the mutation lock the caller holds, and
    /// returns the new version.
    static byte[] WriteLocked(Binding binding, string dir, string entry, string path, byte[] secret)
    {
        RemoveStaleTemps(dir, entry);
        byte[] sealed_ = Seal(binding, secret);
        byte[] cipher;
        try { cipher = Protect(sealed_); }
        catch (StoreError) { Wipe(sealed_); throw; }
        string tmp = Path.Combine(dir, entry + "." + RandomHex() + ".tmp");
        int error, ntStatus;
        // Created exclusively before any cleanup can run: a name that is
        // taken belongs to another writer, and its file is left alone.
        SafeFileHandle h = Open(tmp, GENERIC_WRITE, 0, CREATE_NEW, ATTRIBUTE_NORMAL | FLAG_WRITE_THROUGH,
            out error, out ntStatus);
        if (h == null)
        {
            Wipe(sealed_);
            throw Win32Failure(error);
        }
        try
        {
            Stage(h, tmp, cipher, sealed_);
        }
        catch (Exception)
        {
            TryDelete(tmp);
            throw;
        }
        finally
        {
            Wipe(sealed_);
        }

        SafeFileHandle handle = Open(tmp, DELETE | GENERIC_WRITE, SHARE_READ | SHARE_DELETE, OPEN_EXISTING,
            ATTRIBUTE_NORMAL | FLAG_WRITE_THROUGH, out error, out ntStatus);
        if (handle == null)
        {
            TryDelete(tmp);
            throw Win32Failure(error);
        }
        using (handle)
        {
            error = RetrySharing(delegate
            {
                int e;
                PosixRename(handle, path, out e);
                return e;
            });
            if (error != 0)
            {
                handle.Dispose();
                TryDelete(tmp);
                if (error == ERROR_SHARING_VIOLATION) { throw new StoreError(BUSY); }
                if (error == ERROR_INVALID_PARAMETER || error == ERROR_NOT_SUPPORTED)
                {
                    throw new StoreError(UNAVAILABLE);
                }
                throw Win32Failure(error);
            }
            if (!FlushFileBuffers(handle)) { throw new FlushFailed(); }
        }
        return Sha256Of(cipher, cipher.Length);
    }

    static void TryDelete(string path)
    {
        try { File.Delete(path); }
        catch (Exception) { }
    }

    /// Whether dir exists. Only "not found" is false: unlike
    /// Directory.Exists, an access or I/O error is reported, so an
    /// unreadable store is never taken for an empty one.
    static bool DirectoryPresent(string dir)
    {
        FileAttributes attributes;
        try { attributes = File.GetAttributes(dir); }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
        catch (UnauthorizedAccessException e) { throw IoFailure(e); }
        catch (IOException e) { throw IoFailure(e); }
        if ((attributes & FileAttributes.Directory) == 0) { throw new StoreError(IO); }
        return true;
    }

    /// Deletes the entry at path with POSIX semantics, under the mutation
    /// lock the caller holds. Returns false when it does not exist.
    static bool DeleteLocked(string path)
    {
        int error;
        SafeFileHandle handle = OpenRetrying(path, DELETE, SHARE_READ | SHARE_WRITE | SHARE_DELETE,
            OPEN_EXISTING, ATTRIBUTE_NORMAL | FLAG_WRITE_THROUGH, LOCK_WAIT_MS, out error);
        if (handle == null)
        {
            if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) { return false; }
            if (error == ERROR_SHARING_VIOLATION) { throw new StoreError(BUSY); }
            throw Win32Failure(error);
        }
        using (handle)
        {
            error = RetrySharing(delegate
            {
                int e;
                PosixDelete(handle, out e);
                return e;
            });
        }
        if (error == ERROR_SHARING_VIOLATION) { throw new StoreError(BUSY); }
        if (error == ERROR_INVALID_PARAMETER || error == ERROR_NOT_SUPPORTED) { throw new StoreError(UNAVAILABLE); }
        if (error != 0) { throw Win32Failure(error); }
        return true;
    }

    /// Applies a mutation in two steps. Under the entry's mutation lock it
    /// answers `ready`, then reads the commit and applies it, so a caller
    /// that dies before committing changes nothing and a later caller waits
    /// for the lock until a commit already sent is applied. `changed`
    /// (set_if), `missing` (delete, when the credentials folder is absent)
    /// and errors before `ready` are final; after the commit, a delete that
    /// finds no entry also answers `missing`.
    /// expected is null for set, empty for "absent", or a 32-byte version.
    static Writer Mutate(byte op, Binding binding, byte[] expected, Stream input, Stream output,
        out string flushPath)
    {
        flushPath = null;
        string dir = CredentialsDir(binding.Tool);
        if (op == OP_DELETE)
        {
            if (!DirectoryPresent(dir)) { return Response(op, STATUS_MISSING); }
        }
        else
        {
            CreateDir(dir);
        }
        string entry = binding.EntryId;
        string path = Path.Combine(dir, entry + ".dpapi");
        using (SafeFileHandle lockHandle = MutationLock(dir, entry))
        {
            if (expected != null)
            {
                byte[] current = ReadEntry(path);
                bool matches = expected.Length == 0
                    ? current == null
                    : current != null && SameBytes(Sha256Of(current, current.Length), expected);
                if (!matches) { return Response(op, STATUS_CHANGED); }
            }

            Send(output, Response(op, STATUS_READY));
            byte[] secret = ReadCommit(input, op, COMMIT_WAIT_MS);
            try
            {
                if (op == OP_DELETE)
                {
                    if (!DeleteLocked(path)) { return Response(op, STATUS_MISSING); }
                    flushPath = dir;
                    return Response(op, STATUS_OK);
                }
                byte[] version = WriteLocked(binding, dir, entry, path, secret);
                flushPath = path;
                return Response(op, STATUS_OK).Bytes(version);
            }
            finally
            {
                Wipe(secret);
            }
        }
    }

    /// Checks POSIX rename over an open file, POSIX delete of an open file
    /// and the volume-root flush in the tool's store directory.
    static byte[] Probe(string tool)
    {
        if (!ValidToolName(tool)) { throw new StoreError(CORRUPT); }
        string dir = CredentialsDir(tool);
        CreateDir(dir);
        string id = RandomHex();
        string source = Path.Combine(dir, "probe." + id + ".a");
        string target = Path.Combine(dir, "probe." + id + ".b");
        string doomed = Path.Combine(dir, "probe." + id + ".c");
        try
        {
            foreach (string p in new string[] { source, target, doomed })
            {
                try { File.WriteAllBytes(p, Encoding.ASCII.GetBytes("probe")); }
                catch (UnauthorizedAccessException e) { throw IoFailure(e); }
                catch (IOException e) { throw IoFailure(e); }
            }
            int error, ntStatus;
            bool rename = false;
            using (SafeFileHandle openTarget = Open(target, GENERIC_READ, SHARE_READ | SHARE_WRITE | SHARE_DELETE,
                OPEN_EXISTING, ATTRIBUTE_NORMAL, out error, out ntStatus))
            {
                if (openTarget == null) { throw Win32Failure(error); }
                using (SafeFileHandle h = Open(source, DELETE | GENERIC_WRITE, SHARE_READ | SHARE_DELETE,
                    OPEN_EXISTING, ATTRIBUTE_NORMAL | FLAG_WRITE_THROUGH, out error, out ntStatus))
                {
                    if (h != null)
                    {
                        PosixRename(h, target, out error);
                        rename = error == 0;
                    }
                }
            }
            bool delete = false;
            using (SafeFileHandle other = Open(doomed, GENERIC_READ, SHARE_READ | SHARE_WRITE | SHARE_DELETE,
                OPEN_EXISTING, ATTRIBUTE_NORMAL, out error, out ntStatus))
            {
                if (other == null) { throw Win32Failure(error); }
                bool deleted = false;
                using (SafeFileHandle h = Open(doomed, DELETE, SHARE_READ | SHARE_WRITE | SHARE_DELETE,
                    OPEN_EXISTING, ATTRIBUTE_NORMAL, out error, out ntStatus))
                {
                    if (h != null)
                    {
                        PosixDelete(h, out error);
                        deleted = error == 0;
                    }
                }
                delete = deleted && !File.Exists(doomed);
            }
            bool rootFlush = FlushVolumeRoot(dir);
            return new byte[] { (byte)(rename ? 1 : 0), (byte)(delete ? 1 : 0), (byte)(rootFlush ? 1 : 0) };
        }
        finally
        {
            TryDelete(source);
            TryDelete(target);
            TryDelete(doomed);
        }
    }

    // ---- Request handling -------------------------------------------------

    /// Reads exactly n bytes. On an early end or a failed read, the bytes
    /// already read are wiped before the error propagates.
    static byte[] ReadExact(Stream input, int n)
    {
        byte[] buf = new byte[n];
        try
        {
            int off = 0;
            while (off < n)
            {
                int r = input.Read(buf, off, n - off);
                if (r <= 0) { throw new MalformedRequest(); }
                off += r;
            }
            return buf;
        }
        catch
        {
            Wipe(buf);
            throw;
        }
    }

    /// Reads op's commit frame and then the end of the input, within waitMs.
    /// Returns the secret for set and set_if, null for delete. Throws
    /// MalformedRequest for a malformed frame or an early end, CommitTimeout
    /// when the whole commit and the end have not arrived in time.
    static byte[] ReadCommit(Stream input, byte op, int waitMs)
    {
        object gate = new object();
        bool abandoned = false;
        byte[] body = null;
        bool atEnd = false;
        Exception failure = null;
        Thread reader = new Thread(() =>
        {
            byte[] got = null;
            bool end = false;
            Exception error = null;
            try
            {
                uint length = BitConverter.ToUInt32(ReadExact(input, 4), 0);
                if (length > FRAME_MAX) { throw new MalformedRequest(); }
                got = ReadExact(input, (int)length);
                end = input.Read(new byte[1], 0, 1) == 0;
            }
            catch (Exception e) { error = e; }
            lock (gate)
            {
                // A commit that arrives after the wait gave up is never used.
                if (abandoned) { Wipe(got); return; }
                body = got;
                atEnd = end;
                failure = error;
            }
        });
        reader.IsBackground = true;
        reader.Start();
        if (!reader.Join(waitMs))
        {
            lock (gate)
            {
                abandoned = true;
                Wipe(body);
            }
            throw new CommitTimeout();
        }
        try
        {
            if (failure != null) { throw failure is MalformedRequest ? new MalformedRequest() : failure; }
            if (!atEnd) { throw new MalformedRequest(); }
            Reader r = new Reader(body, 0, body.Length);
            if (!r.TakeEquals(COMMIT_MAGIC) || r.U8() != PROTOCOL || r.U8() != op) { throw new MalformedRequest(); }
            byte[] secret = op == OP_DELETE ? null : r.Bytes(SECRET_MAX);
            try { r.Finish(); }
            catch (MalformedRequest) { Wipe(secret); throw; }
            return secret;
        }
        finally
        {
            Wipe(body);
        }
    }

    static Writer Response(byte op, byte status)
    {
        return new Writer().Raw(RESPONSE_MAGIC).U8(PROTOCOL).U8(op).U8(status);
    }

    /// Writes the response as one frame. The body and the frame are wiped
    /// whether or not the write succeeds.
    static void Send(Stream output, Writer response)
    {
        byte[] body = null;
        byte[] frame = null;
        try
        {
            body = response.Finish();
            frame = new byte[body.Length + 4];
            BitConverter.GetBytes((uint)body.Length).CopyTo(frame, 0);
            Buffer.BlockCopy(body, 0, frame, 4, body.Length);
            Wipe(body);
            output.Write(frame, 0, frame.Length);
            output.Flush();
        }
        finally
        {
            Wipe(body);
            Wipe(frame);
        }
    }

    public static int Run(Stream input, Stream output)
    {
        byte[] body = null;
        byte op = 0;
        try
        {
            // Binds the P/Invoke now, so its first-use binding never runs
            // between a failed open and the status read in Open.
            RtlGetLastNtStatus();
            output.Write(HANDSHAKE, 0, HANDSHAKE.Length);
            output.Flush();

            uint length = BitConverter.ToUInt32(ReadExact(input, 4), 0);
            if (length > FRAME_MAX) { throw new MalformedRequest(); }
            body = ReadExact(input, (int)length);

            Reader r = new Reader(body, 0, body.Length);
            if (!r.TakeEquals(REQUEST_MAGIC) || r.U8() != PROTOCOL) { throw new MalformedRequest(); }
            op = r.U8();
            if (op < OP_IDENTIFY || op > OP_GET_LOCKED) { throw new MalformedRequest(); }
            string distro = r.Str(FIELD_MAX);
            string tool = null;
            byte[] bindingBytes = null;
            byte[] expected = null;
            if (op == OP_PROBE) { tool = r.Str(FIELD_MAX); }
            if (op != OP_IDENTIFY && op != OP_PROBE) { bindingBytes = r.Bytes(BINDING_MAX); }
            if (op == OP_SET_IF)
            {
                expected = r.Bytes(VERSION_LEN);
                if (expected.Length != 0 && expected.Length != VERSION_LEN) { throw new MalformedRequest(); }
            }
            r.Finish();
            // A read ends the input here; a mutation's commit follows `ready`.
            bool mutation = op == OP_SET || op == OP_SET_IF || op == OP_DELETE;
            if (!mutation && input.Read(new byte[1], 0, 1) != 0) { throw new MalformedRequest(); }

            string flushPath;
            Writer response = Handle(op, distro, tool, bindingBytes, expected, input, output, out flushPath);
            Send(output, response);
            if (flushPath != null)
            {
                // Best effort, after the answer was sent and the lock
                // released: the caller does not wait for it, and a
                // non-administrator may be refused. A flush that stalls is
                // abandoned after FLUSH_WAIT_MS on its background thread, so
                // the process still exits (the caller kills a bridge that
                // has not exited 30 s after answering).
                string root = flushPath;
                Thread flush = new Thread(() => FlushVolumeRoot(root));
                flush.IsBackground = true;
                flush.Start();
                flush.Join(FLUSH_WAIT_MS);
            }
            return 0;
        }
        catch (StoreError e)
        {
            try
            {
                Send(output, Response(op, e.Status));
                return 0;
            }
            catch (Exception sendFailure)
            {
                Console.Error.WriteLine(sendFailure.GetType().FullName);
                return 5;
            }
        }
        catch (MalformedRequest)
        {
            Console.Error.WriteLine("MalformedRequest");
            return 4;
        }
        catch (CommitTimeout)
        {
            Console.Error.WriteLine("CommitTimeout");
            return 7;
        }
        catch (FlushFailed)
        {
            Console.Error.WriteLine("FlushFailed");
            return 6;
        }
        catch (Exception e)
        {
            Console.Error.WriteLine(e.GetType().FullName);
            return 5;
        }
        finally
        {
            Wipe(body);
        }
    }

    /// Reads and checks an entry; its version is the SHA-256 of the file.
    static Writer Get(byte op, Binding binding, string dir)
    {
        byte[] file = ReadEntry(Path.Combine(dir, binding.EntryId + ".dpapi"));
        if (file == null) { return Response(op, STATUS_MISSING); }
        byte[] envelope = Unprotect(file);
        try
        {
            CheckEnvelope(binding, envelope);
            return Response(op, STATUS_OK).Bytes(envelope).Bytes(Sha256Of(file, file.Length));
        }
        finally
        {
            Wipe(envelope);
        }
    }

    /// Handles one request. After a write or a delete, flushPath names a
    /// path whose volume root is flushed once the response is sent.
    static Writer Handle(byte op, string distro, string tool, byte[] bindingBytes, byte[] expected, Stream input,
        Stream output, out string flushPath)
    {
        flushPath = null;
        if (!ValidDistroName(distro)) { throw new StoreError(WRONG_ENVIRONMENT); }
        if (op == OP_IDENTIFY)
        {
            return Response(op, STATUS_OK).Str(DistroGuid(distro));
        }
        if (op == OP_PROBE)
        {
            return Response(op, STATUS_OK).Raw(Probe(tool));
        }

        Binding binding = Binding.Decode(bindingBytes);
        CheckEnvironment(binding, distro);
        if (op == OP_GET)
        {
            return Get(op, binding, CredentialsDir(binding.Tool));
        }
        if (op == OP_GET_LOCKED)
        {
            // Without the directory no mutation can hold the lock: each one
            // creates it before locking, and a delete never removes it.
            string dir = CredentialsDir(binding.Tool);
            if (!DirectoryPresent(dir)) { return Response(op, STATUS_MISSING); }
            using (SafeFileHandle lockHandle = MutationLock(dir, binding.EntryId))
            {
                return Get(op, binding, dir);
            }
        }
        return Mutate(op, binding, op == OP_SET_IF ? expected : null, input, output, out flushPath);
    }
}
'@

try {
    Add-Type -TypeDefinition $source -Language CSharp
} catch {
    [Console]::Error.WriteLine('BridgeCompile ' + $_.Exception.GetType().FullName)
    exit 10
}

exit [DpapiStoreBridge]::Run($requestStream, [Console]::OpenStandardOutput())
