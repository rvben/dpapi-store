// Checks on the bridge's C# that need no Windows API. The members under
// test are private to DpapiStoreBridge, so they are reached by reflection.
using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Reflection;
using System.Text;

static class Program
{
    const BindingFlags Private = BindingFlags.NonPublic | BindingFlags.Static;
    static readonly Type Bridge = typeof(DpapiStoreBridge);
    static int failures;

    static int Main()
    {
        AGrowingWriterWipesTheArrayItLeaves();
        DistroNamesUpTo256CharactersAreValid();
        WindowsDeviceNamesAreNotToolNames();
        ACommitIsReadWholeThenTheEndOfInput();
        AMalformedOrEarlyCommitIsRefused();
        AStalledCommitTimesOut();
        AFailedSendWipesTheFrame();
        AFailedOrShortReadWipesWhatItRead();
        Console.WriteLine(failures == 0 ? "bridge-test: all checks passed" : "bridge-test: " + failures + " failed");
        return failures == 0 ? 0 : 1;
    }

    static void Check(bool ok, string what)
    {
        if (!ok)
        {
            failures++;
            Console.WriteLine("FAIL " + what);
        }
    }

    // A GET response is the header, the envelope (plaintext), then the
    // version. When the envelope fills the buffer, the version makes it grow.
    static void AGrowingWriterWipesTheArrayItLeaves()
    {
        Type writerType = Bridge.GetNestedType("Writer", BindingFlags.NonPublic);
        object writer = Activator.CreateInstance(writerType);
        MethodInfo raw = writerType.GetMethod("Raw");
        MethodInfo bytes = writerType.GetMethod("Bytes");
        MemoryStream buf = (MemoryStream)writerType
            .GetField("buf", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(writer);

        raw.Invoke(writer, new object[] { new byte[] { 1, 2, 3, 4, 5, 6, 7 } });
        byte[] plaintext = new byte[4096];
        for (int i = 0; i < plaintext.Length; i++) { plaintext[i] = 0xa5; }
        bytes.Invoke(writer, new object[] { plaintext });
        Check(buf.Capacity == buf.Length, "setup: the envelope fills the buffer (capacity "
            + buf.Capacity + ", length " + buf.Length + ")");
        byte[] filled = buf.GetBuffer();

        bytes.Invoke(writer, new object[] { new byte[32] });
        Check(!ReferenceEquals(filled, buf.GetBuffer()), "setup: the version grows the buffer");
        Check(Array.TrueForAll(filled, b => b == 0), "the array left behind by growth is wiped");

        byte[] body = (byte[])writerType.GetMethod("Finish").Invoke(writer, null);
        Check(body.Length == 7 + 4 + 4096 + 4 + 32, "the body holds every byte written");
        Check(body[7 + 4] == 0xa5 && body[7 + 4 + 4095] == 0xa5, "the body holds the plaintext");
        Check(Array.TrueForAll(buf.GetBuffer(), b => b == 0), "Finish wipes the final array");
    }

    static void DistroNamesUpTo256CharactersAreValid()
    {
        MethodInfo valid = Bridge.GetMethod("ValidDistroName", Private);
        Func<string, bool> ok = s => (bool)valid.Invoke(null, new object[] { s });
        Check(ok(new string('D', 256)), "a 256-character distro name is valid");
        Check(!ok(new string('D', 257)), "a 257-character distro name is not");
        Check(ok("Ubuntu-24.04_x"), "letters, digits, '.', '_' and '-' are valid");
        Check(!ok("") && !ok("bad name") && !ok("a\\b"), "empty names and other characters are not");
    }

    const byte OP_SET = 3, OP_SET_IF = 4, OP_DELETE = 5;

    static byte[] Le32(int v) { return BitConverter.GetBytes((uint)v); }

    static byte[] Concat(params byte[][] parts)
    {
        MemoryStream m = new MemoryStream();
        foreach (byte[] p in parts) { m.Write(p, 0, p.Length); }
        return m.ToArray();
    }

    /// A commit body as wire.rs encodes it: magic, protocol, op, then the
    /// secret as a length-prefixed byte string for set and set_if.
    static byte[] CommitBody(string magic, byte op, byte[] secret)
    {
        byte[] head = Concat(Encoding.ASCII.GetBytes(magic), new byte[] { 1, op });
        return secret == null ? head : Concat(head, Le32(secret.Length), secret);
    }

    static byte[] Prefix(byte[] b, int n)
    {
        byte[] out_ = new byte[n];
        Buffer.BlockCopy(b, 0, out_, 0, n);
        return out_;
    }

    static byte[] Framed(byte[] body) { return Concat(Le32(body.Length), body); }

    /// ReadCommit's result, or the name of the exception it threw.
    static object ReadCommit(Stream input, byte op, int waitMs)
    {
        MethodInfo read = Bridge.GetMethod("ReadCommit", Private);
        try { return read.Invoke(null, new object[] { input, op, waitMs }); }
        catch (TargetInvocationException e) { return e.InnerException.GetType().Name; }
    }

    static void ACommitIsReadWholeThenTheEndOfInput()
    {
        byte[] secret = Encoding.ASCII.GetBytes("s3cret");
        foreach (byte op in new[] { OP_SET, OP_SET_IF })
        {
            object got = ReadCommit(new MemoryStream(Framed(CommitBody("DPSC", op, secret))), op, 2000);
            Check(got is byte[] && Encoding.ASCII.GetString((byte[])got) == "s3cret",
                "op " + op + ": the commit yields its secret (got " + got + ")");
        }
        object deleted = ReadCommit(new MemoryStream(Framed(CommitBody("DPSC", OP_DELETE, null))), OP_DELETE, 2000);
        Check(deleted == null, "a delete commit carries no secret (got " + deleted + ")");
    }

    static void AMalformedOrEarlyCommitIsRefused()
    {
        byte[] secret = Encoding.ASCII.GetBytes("s");
        byte[] good = Framed(CommitBody("DPSC", OP_SET, secret));
        var cases = new[]
        {
            Tuple.Create("no input", new byte[0]),
            Tuple.Create("half a commit", Prefix(good, good.Length - 1)),
            Tuple.Create("a byte after the commit", Concat(good, new byte[] { 0 })),
            Tuple.Create("the request magic", Framed(CommitBody("DPSQ", OP_SET, secret))),
            Tuple.Create("another op", Framed(CommitBody("DPSC", OP_SET_IF, secret))),
            Tuple.Create("no secret", Framed(CommitBody("DPSC", OP_SET, null))),
            Tuple.Create("a byte after the secret", Framed(Concat(CommitBody("DPSC", OP_SET, secret), new byte[] { 0 }))),
            Tuple.Create("a secret over the limit", Framed(CommitBody("DPSC", OP_SET, new byte[64 * 1024 + 1]))),
            Tuple.Create("a frame over the limit", Le32(80 * 1024 + 1)),
        };
        foreach (var c in cases)
        {
            object got = ReadCommit(new MemoryStream(c.Item2), OP_SET, 2000);
            Check("MalformedRequest".Equals(got), c.Item1 + " is malformed (got " + got + ")");
        }
        object delete = ReadCommit(new MemoryStream(Framed(CommitBody("DPSC", OP_DELETE, secret))), OP_DELETE, 2000);
        Check("MalformedRequest".Equals(delete), "a delete commit with a secret is malformed (got " + delete + ")");
    }

    static void AStalledCommitTimesOut()
    {
        // The caller is alive but sends nothing: the pipe stays open and
        // empty. Neither end is disposed, since the abandoned read still
        // blocks on it; the process exits with it pending, as the bridge does.
        AnonymousPipeServerStream writer = new AnonymousPipeServerStream(PipeDirection.Out);
        AnonymousPipeClientStream reader = new AnonymousPipeClientStream(PipeDirection.In,
            writer.ClientSafePipeHandle);
        Stopwatch took = Stopwatch.StartNew();
        object got = ReadCommit(reader, OP_SET, 300);
        Check("CommitTimeout".Equals(got), "a stalled commit times out (got " + got + ")");
        Check(took.ElapsedMilliseconds >= 250 && took.ElapsedMilliseconds < 3000,
            "the wait is bounded (" + took.ElapsedMilliseconds + " ms)");
        GC.KeepAlive(writer);
    }

    /// A stream that keeps every array handed to it, then fails as told:
    /// writes throw, flushes throw, or reads deliver `feed` in one-byte
    /// steps and then end (`endAfterFeed`) or throw.
    sealed class FailingStream : Stream
    {
        public readonly System.Collections.Generic.List<byte[]> Seen = new System.Collections.Generic.List<byte[]>();
        public bool ThrowOnWrite, ThrowOnFlush, EndAfterFeed;
        public byte[] Feed = new byte[0];
        int fed;

        public override bool CanRead { get { return true; } }
        public override bool CanSeek { get { return false; } }
        public override bool CanWrite { get { return true; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
        public override void SetLength(long value) { throw new NotSupportedException(); }

        public override void Write(byte[] buffer, int offset, int count)
        {
            Seen.Add(buffer);
            if (ThrowOnWrite) { throw new IOException("write failed"); }
        }

        public override void Flush()
        {
            if (ThrowOnFlush) { throw new IOException("flush failed"); }
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            Seen.Add(buffer);
            if (fed < Feed.Length) { buffer[offset] = Feed[fed++]; return 1; }
            if (EndAfterFeed) { return 0; }
            throw new IOException("read failed");
        }
    }

    static bool AllZero(byte[] b) { return Array.TrueForAll(b, x => x == 0); }

    static void AFailedSendWipesTheFrame()
    {
        Type writerType = Bridge.GetNestedType("Writer", BindingFlags.NonPublic);
        MethodInfo send = Bridge.GetMethod("Send", Private);
        foreach (bool onFlush in new[] { false, true })
        {
            string how = onFlush ? "flush" : "write";
            object writer = Activator.CreateInstance(writerType);
            writerType.GetMethod("Raw").Invoke(writer, new object[] { Encoding.ASCII.GetBytes("plaintext") });
            FailingStream output = new FailingStream { ThrowOnWrite = !onFlush, ThrowOnFlush = onFlush };
            string thrown = null;
            try { send.Invoke(null, new object[] { output, writer }); }
            catch (TargetInvocationException e) { thrown = e.InnerException.Message; }
            Check(thrown == how + " failed", "a failed " + how + " propagates (got " + thrown + ")");
            Check(output.Seen.Count == 1 && output.Seen[0].Length == 4 + 9,
                "setup: the frame reached the " + how);
            Check(output.Seen.Count == 1 && AllZero(output.Seen[0]),
                "the frame is wiped after a failed " + how);
        }
    }

    static void AFailedOrShortReadWipesWhatItRead()
    {
        MethodInfo read = Bridge.GetMethod("ReadExact", Private);
        foreach (bool ends in new[] { true, false })
        {
            string how = ends ? "an early end" : "a failed read";
            FailingStream input = new FailingStream { Feed = Encoding.ASCII.GetBytes("secret"), EndAfterFeed = ends };
            string thrown = null;
            try { read.Invoke(null, new object[] { input, 16 }); }
            catch (TargetInvocationException e) { thrown = e.InnerException.GetType().Name; }
            string expected = ends ? "MalformedRequest" : "IOException";
            Check(thrown == expected, how + " throws " + expected + " (got " + thrown + ")");
            Check(input.Seen.Count == 7 && ReferenceEquals(input.Seen[0], input.Seen[6]),
                "setup: every read went to one buffer");
            Check(input.Seen.Count > 0 && AllZero(input.Seen[0]),
                "the bytes read are wiped after " + how);
        }
    }

    static void WindowsDeviceNamesAreNotToolNames()
    {
        MethodInfo valid = Bridge.GetMethod("ValidToolName", Private);
        Func<string, bool> ok = s => (bool)valid.Invoke(null, new object[] { s });
        foreach (string tool in new[] { "con", "prn", "aux", "nul", "com0", "com1", "com9", "lpt0", "lpt9" })
        {
            Check(!ok(tool), tool + " is a device name");
        }
        foreach (string tool in new[] { "co", "com", "lpt", "com10", "console", "nul-x", "auxiliary", "1nul", "demo-cli" })
        {
            Check(ok(tool), tool + " is a tool name");
        }
    }
}
