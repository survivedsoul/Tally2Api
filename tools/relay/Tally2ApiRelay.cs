// Tally2Api Relay - Windows service that sits between Tally and the Tally2Api server.
//
//   Tally --plain HTTP--> http://localhost:8080 --(queue)--> encrypted chunks over HTTPS --> server
//
// * One service per machine: every user logged in to the server (RDP / terminal server) points
//   Tally at http://localhost:8080 and shares the same queue.
// * Writes (POST) are saved to an encrypted on-disk queue BEFORE anything is sent, so nothing is
//   lost if the network, the server or this PC goes down. They are retried until the server
//   accepts them; only requests the server rejects as invalid (bad data, wrong API key) stop, and
//   those are kept in the "failed" folder so they can be re-sent with "retry-failed".
// * Several requests upload at the same time (Workers), but they are committed to the database in
//   the order Tally sent them, so an older sync can never overwrite a newer one.
// * Bodies are gzipped, split into chunks and sealed with AES-256-CBC + HMAC-SHA256 (RelayKey).
//   The server stages chunks and only touches the DB on commit, inside one transaction.
//
// Built by install.ps1 with the C# compiler that ships with Windows (.NET Framework 4.x, C# 5).
// Commands:  Tally2ApiRelay.exe run | status | retry-failed | genkey     (no args: service mode)

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

[assembly: AssemblyTitle("Tally2Api Relay")]
[assembly: AssemblyVersion("2.0.0.0")]

namespace Tally2ApiRelay
{
    public class Config
    {
        public int Port = 8080;
        public string Target = "https://tally2api.onrender.com";
        public string RelayKey = "";
        public int Workers = 4;               // requests uploading at the same time
        public int ChunkKB = 1024;            // compressed bytes per encrypted chunk
        public int ReplyWaitSec = 90;         // how long Tally is kept waiting for the real answer
        public int RequestTimeoutSec = 120;   // one HTTPS call (Render's free plan can take ~60 s to wake)
        public int MaxBackoffSec = 300;
        public int MaxBodyMB = 30;
        public bool AllowRemote = false;      // true: accept Tally on other PCs of the LAN (open the firewall port too)

        public static string DataDir
        {
            get
            {
                string over = Environment.GetEnvironmentVariable("TALLY2API_RELAY_DATA"); // for testing
                return !string.IsNullOrEmpty(over) ? over
                    : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Tally2ApiRelay");
            }
        }

        public static string FilePath { get { return Path.Combine(DataDir, "config.json"); } }

        public static Config Load()
        {
            if (!File.Exists(FilePath)) throw new Exception("config not found: " + FilePath + " (run install.cmd)");
            var c = new Config();
            var d = Json.Parse(File.ReadAllText(FilePath)) as Dictionary<string, object>;
            if (d == null) throw new Exception("config.json is not a JSON object");
            foreach (var f in typeof(Config).GetFields(BindingFlags.Public | BindingFlags.Instance))
                if (d.ContainsKey(f.Name) && d[f.Name] != null)
                    f.SetValue(c, Convert.ChangeType(d[f.Name], f.FieldType));
            c.Target = c.Target.TrimEnd('/');
            if (c.Workers < 1) c.Workers = 1;
            if (c.ChunkKB < 64) c.ChunkKB = 64;
            if (c.ChunkKB > 1536) c.ChunkKB = 1536;
            return c;
        }
    }

    static class Json
    {
        static JavaScriptSerializer S()
        {
            var s = new JavaScriptSerializer();
            s.MaxJsonLength = int.MaxValue;
            s.RecursionLimit = 512;
            return s;
        }

        public static object Parse(string text) { return S().DeserializeObject(text); }
        public static string Write(object o) { return S().Serialize(o); }

        public static Dictionary<string, object> TryObject(byte[] utf8)
        {
            if (utf8 == null || utf8.Length == 0) return null;
            try { return Parse(Encoding.UTF8.GetString(utf8)) as Dictionary<string, object>; }
            catch { return null; }
        }

        public static byte[] Error(string message, bool retryable)
        {
            var d = new Dictionary<string, object>();
            d["error"] = message;
            d["retryable"] = retryable;
            return Encoding.UTF8.GetBytes(Write(d));
        }
    }

    static class Log
    {
        static readonly object Gate = new object();
        static string day = "";
        public static bool ToConsole;

        public static void Info(string msg) { Write("INFO ", msg); }
        public static void Warn(string msg) { Write("WARN ", msg); }
        public static void Error(string msg) { Write("ERROR", msg); }

        static void Write(string level, string msg)
        {
            var now = DateTime.Now;
            string line = now.ToString("yyyy-MM-dd HH:mm:ss.fff") + "  " + level + "  " + msg;
            lock (Gate)
            {
                if (ToConsole) Console.WriteLine(line);
                try
                {
                    string dir = Path.Combine(Config.DataDir, "logs");
                    string today = now.ToString("yyyyMMdd");
                    if (today != day)
                    {
                        day = today;
                        Directory.CreateDirectory(dir);
                        foreach (var f in Directory.GetFiles(dir, "relay-*.log"))
                            if (File.GetLastWriteTime(f) < now.AddDays(-30)) File.Delete(f);
                    }
                    File.AppendAllText(Path.Combine(dir, "relay-" + today + ".log"), line + Environment.NewLine);
                }
                catch { }
            }
        }
    }

    // Same format as relay.js: 0x01 | iv(16) | AES-256-CBC ciphertext | HMAC-SHA256(0x01|len(aad)|aad|iv|ct)
    class Box
    {
        readonly byte[] enc, mac;

        public Box(string base64Key)
        {
            byte[] master;
            try { master = Convert.FromBase64String((base64Key ?? "").Trim()); }
            catch { master = new byte[0]; }
            if (master.Length != 32) throw new Exception("RelayKey must be 32 random bytes, base64-encoded (Tally2ApiRelay.exe genkey)");
            using (var h = new HMACSHA256(master))
            {
                enc = h.ComputeHash(Encoding.ASCII.GetBytes("tally2api-relay/enc"));
                mac = h.ComputeHash(Encoding.ASCII.GetBytes("tally2api-relay/mac"));
            }
        }

        byte[] Tag(string aad, byte[] iv, byte[] buf, int off, int len)
        {
            byte[] a = Encoding.UTF8.GetBytes(aad);
            byte[] head = new byte[5 + a.Length + 16];
            head[0] = 1;
            head[1] = (byte)(a.Length >> 24); head[2] = (byte)(a.Length >> 16);
            head[3] = (byte)(a.Length >> 8); head[4] = (byte)a.Length;
            Buffer.BlockCopy(a, 0, head, 5, a.Length);
            Buffer.BlockCopy(iv, 0, head, 5 + a.Length, 16);
            using (var h = new HMACSHA256(mac))
            {
                h.TransformBlock(head, 0, head.Length, null, 0);
                h.TransformFinalBlock(buf, off, len);
                return h.Hash;
            }
        }

        public byte[] Seal(string aad, byte[] plain)
        {
            byte[] iv, ct;
            using (var aes = Aes.Create())
            {
                aes.Key = enc; aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7;
                aes.GenerateIV(); iv = aes.IV;
                using (var e = aes.CreateEncryptor()) ct = e.TransformFinalBlock(plain, 0, plain.Length);
            }
            byte[] tag = Tag(aad, iv, ct, 0, ct.Length);
            var o = new byte[1 + 16 + ct.Length + 32];
            o[0] = 1;
            Buffer.BlockCopy(iv, 0, o, 1, 16);
            Buffer.BlockCopy(ct, 0, o, 17, ct.Length);
            Buffer.BlockCopy(tag, 0, o, 17 + ct.Length, 32);
            return o;
        }

        public byte[] Open(string aad, byte[] box)
        {
            if (box == null || box.Length < 1 + 16 + 16 + 32 || box[0] != 1) return null;
            int ctLen = box.Length - 1 - 16 - 32;
            if (ctLen % 16 != 0) return null;
            var iv = new byte[16];
            Buffer.BlockCopy(box, 1, iv, 0, 16);
            byte[] expect = Tag(aad, iv, box, 17, ctLen);
            int diff = 0;
            for (int i = 0; i < 32; i++) diff |= expect[i] ^ box[17 + ctLen + i];
            if (diff != 0) return null;
            using (var aes = Aes.Create())
            {
                aes.Key = enc; aes.IV = iv; aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7;
                using (var d = aes.CreateDecryptor()) return d.TransformFinalBlock(box, 17, ctLen);
            }
        }
    }

    class Reply
    {
        public int Status;
        public string ContentType = "application/json; charset=utf-8";
        public byte[] Body;

        public static Reply Err(int status, string message, bool retryable)
        {
            var r = new Reply();
            r.Status = status;
            r.Body = Json.Error(message, retryable);
            return r;
        }
    }

    class Job
    {
        public string Id;
        public long Seq;
        public string Method;
        public string Path;
        public Dictionary<string, string> Headers = new Dictionary<string, string>();
        public byte[] Body;
        public long ReceivedAt;   // unix ms: when Tally handed it to the relay
        public string File;
        public int Attempts;
        public string LastError;

        // runtime only
        public byte[] Packed;
        public string Sha256;
        public bool[] Sent;
        public readonly TaskCompletionSource<Reply> Done = new TaskCompletionSource<Reply>();

        public int ChunkCount(int chunkSize) { return Packed.Length == 0 ? 0 : (Packed.Length + chunkSize - 1) / chunkSize; }

        public byte[] Serialize()
        {
            var d = new Dictionary<string, object>();
            d["id"] = Id; d["seq"] = Seq.ToString(); d["method"] = Method; d["path"] = Path;
            d["headers"] = Headers; d["receivedAt"] = ReceivedAt.ToString();
            d["body"] = Convert.ToBase64String(Body);
            return Encoding.UTF8.GetBytes(Json.Write(d));
        }

        public static Job Deserialize(byte[] utf8)
        {
            var d = (Dictionary<string, object>)Json.Parse(Encoding.UTF8.GetString(utf8));
            var j = new Job();
            j.Id = (string)d["id"]; j.Seq = long.Parse((string)d["seq"]);
            j.Method = (string)d["method"]; j.Path = (string)d["path"];
            j.ReceivedAt = long.Parse((string)d["receivedAt"]);
            j.Body = Convert.FromBase64String((string)d["body"]);
            var h = d["headers"] as Dictionary<string, object>;
            if (h != null) foreach (var kv in h) j.Headers[kv.Key] = Convert.ToString(kv.Value);
            return j;
        }
    }

    // A failure talking to the server. Permanent = retrying the same request can never succeed.
    class RelayFailure : Exception
    {
        public readonly bool Permanent;
        public readonly int Status;
        public readonly TimeSpan? RetryAfter;
        public Reply Reply;   // the server's own answer, when there is one

        public RelayFailure(string message, bool permanent, int status, TimeSpan? retryAfter) : base(message)
        {
            Permanent = permanent; Status = status; RetryAfter = retryAfter;
        }
    }

    class HttpResult
    {
        public int Status;
        public byte[] Body;
        public string ContentType;
        public TimeSpan? RetryAfter;
    }

    // Writes reach the database in the order Tally sent them (lowest sequence number first).
    class CommitGate
    {
        readonly SortedSet<long> pending = new SortedSet<long>();
        readonly Dictionary<long, TaskCompletionSource<bool>> waiters = new Dictionary<long, TaskCompletionSource<bool>>();

        public void Add(long seq) { lock (pending) pending.Add(seq); }

        public Task WaitTurn(long seq, CancellationToken ct)
        {
            lock (pending)
            {
                if (pending.Count == 0 || pending.Min == seq) return Task.FromResult(true);
                var t = new TaskCompletionSource<bool>();
                waiters[seq] = t;
                ct.Register(delegate { t.TrySetCanceled(); });
                return t.Task;
            }
        }

        public void Leave(long seq)
        {
            TaskCompletionSource<bool> next = null;
            lock (pending)
            {
                pending.Remove(seq);
                waiters.Remove(seq);
                if (pending.Count > 0 && waiters.TryGetValue(pending.Min, out next)) waiters.Remove(pending.Min);
            }
            if (next != null) Task.Run(delegate { next.TrySetResult(true); });
        }

        public int Count { get { lock (pending) return pending.Count; } }
    }

    class Relay
    {
        static readonly string[] PassHeaders = { "authorization", "x-timestamp", "x-signature", "content-type" };

        readonly Config cfg;
        readonly Box box;
        readonly HttpClient http;
        readonly HttpListener listener = new HttpListener();
        readonly CancellationTokenSource cts = new CancellationTokenSource();
        readonly ConcurrentQueue<Job> queue = new ConcurrentQueue<Job>();
        readonly SemaphoreSlim queued = new SemaphoreSlim(0);
        readonly SemaphoreSlim readSlots;
        readonly CommitGate gate = new CommitGate();
        readonly List<Task> workers = new List<Task>();
        readonly object seqLock = new object();
        readonly string queueDir, failedDir;
        readonly Random rng = new Random();
        long lastSeq;
        int active;
        long delivered, rejected;

        public Relay(Config c)
        {
            cfg = c;
            box = new Box(c.RelayKey);
            readSlots = new SemaphoreSlim(Math.Max(2, c.Workers));
            queueDir = Path.Combine(Config.DataDir, "queue");
            failedDir = Path.Combine(Config.DataDir, "failed");
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | (SecurityProtocolType)12288; // TLS 1.2 + 1.3 where available
            ServicePointManager.DefaultConnectionLimit = Math.Max(16, c.Workers * 4);
            ServicePointManager.Expect100Continue = false;
            http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseProxy = true });
            http.Timeout = TimeSpan.FromSeconds(c.RequestTimeoutSec);
            http.DefaultRequestHeaders.UserAgent.ParseAdd("Tally2ApiRelay/2.0");
        }

        public void Start()
        {
            Directory.CreateDirectory(queueDir);
            Directory.CreateDirectory(failedDir);

            if (cfg.AllowRemote) listener.Prefixes.Add("http://+:" + cfg.Port + "/");
            else
            {
                listener.Prefixes.Add("http://localhost:" + cfg.Port + "/");
                listener.Prefixes.Add("http://127.0.0.1:" + cfg.Port + "/");
            }
            listener.IgnoreWriteExceptions = true;
            try { listener.Start(); }
            catch (HttpListenerException e)
            {
                throw new Exception("cannot listen on port " + cfg.Port + ": " + e.Message +
                    " (port in use, e.g. by the old tally-relay.ps1? or not running as administrator/service)");
            }

            int loaded = LoadQueue();
            for (int i = 0; i < cfg.Workers; i++) workers.Add(Task.Run(new Func<Task>(Worker)));
            Task.Run(new Func<Task>(AcceptLoop));
            Log.Info("relay started: http://localhost:" + cfg.Port + "  ->  " + cfg.Target + "   workers=" + cfg.Workers +
                     (loaded > 0 ? "   resuming " + loaded + " queued request(s)" : ""));
        }

        public void Stop()
        {
            Log.Info("relay stopping; unfinished requests stay queued on disk and resume on next start");
            cts.Cancel();
            try { listener.Stop(); } catch { }
            try { Task.WaitAll(workers.ToArray(), 15000); } catch { }
        }

        // ---------------- queue ----------------

        long NextSeq()
        {
            lock (seqLock)
            {
                lastSeq = Math.Max(lastSeq + 1, DateTime.UtcNow.Ticks);
                return lastSeq;
            }
        }

        int LoadQueue()
        {
            var files = Directory.GetFiles(queueDir, "*.job").OrderBy(f => f, StringComparer.Ordinal).ToList();
            int n = 0;
            foreach (var f in files)
            {
                try
                {
                    var j = Job.Deserialize(ProtectedData.Unprotect(File.ReadAllBytes(f), null, DataProtectionScope.LocalMachine));
                    j.File = f;
                    lock (seqLock) lastSeq = Math.Max(lastSeq, j.Seq);
                    Enqueue(j);
                    n++;
                }
                catch (Exception e)
                {
                    Log.Error("unreadable queue file " + Path.GetFileName(f) + " moved to failed: " + e.Message);
                    try { File.Move(f, Path.Combine(failedDir, Path.GetFileName(f) + ".unreadable")); } catch { }
                }
            }
            foreach (var t in Directory.GetFiles(queueDir, "*.tmp")) try { File.Delete(t); } catch { }
            return n;
        }

        void Persist(Job j)
        {
            j.File = Path.Combine(queueDir, j.Seq.ToString("D20") + "-" + j.Id + ".job");
            string tmp = j.File + ".tmp";
            File.WriteAllBytes(tmp, ProtectedData.Protect(j.Serialize(), null, DataProtectionScope.LocalMachine));
            File.Move(tmp, j.File);
        }

        void Enqueue(Job j)
        {
            gate.Add(j.Seq);
            queue.Enqueue(j);
            queued.Release();
        }

        async Task Worker()
        {
            while (true)
            {
                try { await queued.WaitAsync(cts.Token); }
                catch (OperationCanceledException) { return; }
                Job j;
                if (!queue.TryDequeue(out j)) continue;
                Interlocked.Increment(ref active);
                try { await RunWrite(j); }
                catch (Exception e) { Log.Error("worker: " + e); }
                finally { Interlocked.Decrement(ref active); }
            }
        }

        // Retries until the server gives a final answer (saved, or rejected for good).
        async Task RunWrite(Job j)
        {
            bool haveTurn = false;
            try
            {
                while (!cts.IsCancellationRequested)
                {
                    j.Attempts++;
                    TimeSpan? retryAfter = null;
                    try
                    {
                        Prepare(j);
                        await UploadMissing(j);
                        if (!haveTurn)
                        {
                            await gate.WaitTurn(j.Seq, cts.Token);
                            haveTurn = true;
                        }
                        Reply r = await Commit(j);
                        Finish(j, r, true, null);
                        return;
                    }
                    catch (RelayFailure f)
                    {
                        if (f.Permanent)
                        {
                            Finish(j, ToReply(f), false, f.Message);
                            return;
                        }
                        j.LastError = f.Message;
                        retryAfter = f.RetryAfter;
                    }
                    catch (Exception e)
                    {
                        if (cts.IsCancellationRequested) return;
                        j.LastError = Describe(e);
                    }

                    var delay = Backoff(j.Attempts, retryAfter);
                    Log.Warn(Tag(j) + " attempt " + j.Attempts + " failed: " + j.LastError + "  (retrying in " + (int)delay.TotalSeconds + "s)");
                    try { await Task.Delay(delay, cts.Token); }
                    catch (OperationCanceledException) { return; }
                }
            }
            finally
            {
                gate.Leave(j.Seq);
            }
        }

        void Finish(Job j, Reply r, bool ok, string why)
        {
            try
            {
                if (ok) { if (j.File != null) File.Delete(j.File); }
                else if (j.File != null)
                {
                    string dest = Path.Combine(failedDir, Path.GetFileName(j.File));
                    File.Move(j.File, dest);
                    File.WriteAllText(dest + ".txt", DateTime.Now.ToString("s") + "  HTTP " + r.Status + "  " + why + Environment.NewLine +
                        "Fix the cause, then run:  Tally2ApiRelay.exe retry-failed" + Environment.NewLine);
                }
            }
            catch (Exception e) { Log.Error(Tag(j) + " could not update queue file: " + e.Message); }

            if (ok) Interlocked.Increment(ref delivered); else Interlocked.Increment(ref rejected);
            string result = ok ? "delivered" : "REJECTED (kept in failed folder)";
            string detail = Encoding.UTF8.GetString(r.Body ?? new byte[0]);
            if (detail.Length > 300) detail = detail.Substring(0, 300) + "...";
            string msg = Tag(j) + " " + result + " after " + j.Attempts + " attempt(s): HTTP " + r.Status + " " + detail;
            if (ok) Log.Info(msg); else Log.Error(msg);
            j.Done.TrySetResult(r);
        }

        // ---------------- reads (GET): retried until Tally's wait runs out ----------------

        async Task<Reply> RunRead(Job j)
        {
            var deadline = DateTime.UtcNow.AddSeconds(cfg.ReplyWaitSec);
            await readSlots.WaitAsync(cts.Token);
            try
            {
                while (true)
                {
                    j.Attempts++;
                    TimeSpan? retryAfter = null;
                    try
                    {
                        Prepare(j);
                        await UploadMissing(j);
                        return await Commit(j);
                    }
                    catch (RelayFailure f)
                    {
                        if (f.Permanent) return ToReply(f);
                        j.LastError = f.Message;
                        retryAfter = f.RetryAfter;
                    }
                    catch (Exception e)
                    {
                        if (cts.IsCancellationRequested) throw;
                        j.LastError = Describe(e);
                    }
                    var delay = Backoff(j.Attempts, retryAfter);
                    if (DateTime.UtcNow + delay >= deadline)
                        return Reply.Err(504, "relay: server not reachable, try again later (" + j.LastError + ")", true);
                    Log.Warn(Tag(j) + " attempt " + j.Attempts + " failed: " + j.LastError);
                    await Task.Delay(delay, cts.Token);
                }
            }
            finally { readSlots.Release(); }
        }

        // ---------------- protocol ----------------

        int ChunkSize { get { return cfg.ChunkKB * 1024; } }

        void Prepare(Job j)
        {
            if (j.Packed != null) return;
            if (j.Body.Length == 0) j.Packed = new byte[0];
            else
            {
                using (var ms = new MemoryStream())
                {
                    using (var gz = new GZipStream(ms, CompressionLevel.Optimal, true)) gz.Write(j.Body, 0, j.Body.Length);
                    j.Packed = ms.ToArray();
                }
            }
            using (var sha = SHA256.Create())
                j.Sha256 = BitConverter.ToString(sha.ComputeHash(j.Packed)).Replace("-", "").ToLowerInvariant();
            j.Sent = new bool[j.ChunkCount(ChunkSize)];
        }

        async Task UploadMissing(Job j)
        {
            int total = j.Sent.Length;
            for (int i = 0; i < total; i++)
            {
                if (j.Sent[i]) continue;
                int off = i * ChunkSize;
                int len = Math.Min(ChunkSize, j.Packed.Length - off);
                var part = new byte[len];
                Buffer.BlockCopy(j.Packed, off, part, 0, len);
                byte[] sealedPart = box.Seal("chunk|" + j.Id + "|" + i + "|" + total, part);

                var extra = new Dictionary<string, string>();
                extra["X-Relay-Total"] = total.ToString();
                var r = await Send(HttpMethod.Put, "/api/relay/" + j.Id + "/chunks/" + i, sealedPart, extra);
                if (r.Status != 200) throw Failure("upload chunk " + (i + 1) + "/" + total, r);
                j.Sent[i] = true;
            }
        }

        async Task<Reply> Commit(Job j)
        {
            var env = new Dictionary<string, object>();
            env["v"] = 1; env["id"] = j.Id; env["method"] = j.Method; env["path"] = j.Path;
            env["headers"] = j.Headers; env["receivedAt"] = j.ReceivedAt;
            env["total"] = j.Sent.Length; env["size"] = j.Packed.Length; env["sha256"] = j.Sha256; env["gzip"] = true;
            byte[] sealedEnv = box.Seal("commit|" + j.Id, Encoding.UTF8.GetBytes(Json.Write(env)));

            for (int round = 0; ; round++)
            {
                var r = await Send(HttpMethod.Post, "/api/relay/" + j.Id + "/commit", sealedEnv, null);
                if (r.Status == 200 && r.ContentType != null && r.ContentType.StartsWith("application/octet-stream"))
                    return OpenReply(j, r.Body);

                // Server lost some chunks (restart / expiry): resend just those and commit again.
                var info = Json.TryObject(r.Body);
                if (r.Status == 409 && info != null && info.ContainsKey("missing") && round < 3)
                {
                    var missing = info["missing"] as object[];
                    if (missing != null && missing.Length > 0)
                    {
                        foreach (var m in missing)
                        {
                            int idx = Convert.ToInt32(m);
                            if (idx >= 0 && idx < j.Sent.Length) j.Sent[idx] = false;
                        }
                        Log.Warn(Tag(j) + " server is missing " + missing.Length + " chunk(s); resending");
                        await UploadMissing(j);
                        continue;
                    }
                }
                throw Failure("commit", r);
            }
        }

        // The server's real answer to the request. Retryable answers throw so the caller retries.
        Reply OpenReply(Job j, byte[] sealedReply)
        {
            byte[] plain = box.Open("reply|" + j.Id, sealedReply);
            if (plain == null) throw new RelayFailure("reply failed verification (RelayKey mismatch?)", false, 502, null);
            Dictionary<string, object> d;
            using (var gz = new GZipStream(new MemoryStream(plain), CompressionMode.Decompress))
            using (var ms = new MemoryStream())
            {
                gz.CopyTo(ms);
                d = Json.TryObject(ms.ToArray());
            }
            if (d == null) throw new RelayFailure("unreadable reply from server", false, 502, null);

            var reply = new Reply();
            reply.Status = Convert.ToInt32(d["status"]);
            reply.Body = Encoding.UTF8.GetBytes(Convert.ToString(d["body"]));
            if (d.ContainsKey("contentType")) reply.ContentType = Convert.ToString(d["contentType"]);
            bool retryable = d.ContainsKey("retryable") && d["retryable"] is bool && (bool)d["retryable"];

            if (reply.Status >= 200 && reply.Status < 300) return reply;
            string err = ErrorText(reply.Body) ?? ("HTTP " + reply.Status);
            var f = new RelayFailure("server: " + err, !retryable, reply.Status, null);
            f.Reply = reply; // permanent: Tally gets the server's own error
            throw f;
        }

        RelayFailure Failure(string what, HttpResult r)
        {
            var info = Json.TryObject(r.Body);
            string err = info != null && info.ContainsKey("error") ? Convert.ToString(info["error"]) : null;
            if (err == null && r.Status == 404) err = "relay endpoint not found (server not updated or RELAY_KEY not set on the server)";
            // Only an explicit "retryable": false from our server stops retries. Anything else
            // (proxy errors, Render waking up, rate limits, timeouts) is temporary.
            bool permanent = info != null && info.ContainsKey("retryable") && info["retryable"] is bool && !(bool)info["retryable"];
            return new RelayFailure(what + ": HTTP " + r.Status + (err != null ? " " + err : ""), permanent, r.Status, r.RetryAfter);
        }

        static Reply ToReply(RelayFailure f)
        {
            return f.Reply ?? Reply.Err(f.Status >= 400 ? f.Status : 502, "relay: " + f.Message, false);
        }

        static string ErrorText(byte[] body)
        {
            var d = Json.TryObject(body);
            return d != null && d.ContainsKey("error") ? Convert.ToString(d["error"]) : null;
        }

        async Task<HttpResult> Send(HttpMethod method, string path, byte[] body, Dictionary<string, string> headers)
        {
            using (var msg = new HttpRequestMessage(method, cfg.Target + path))
            {
                msg.Content = new ByteArrayContent(body);
                msg.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                if (headers != null) foreach (var kv in headers) msg.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
                using (var resp = await http.SendAsync(msg, cts.Token))
                {
                    var r = new HttpResult();
                    r.Status = (int)resp.StatusCode;
                    r.Body = await resp.Content.ReadAsByteArrayAsync();
                    r.ContentType = resp.Content.Headers.ContentType != null ? resp.Content.Headers.ContentType.MediaType : null;
                    var ra = resp.Headers.RetryAfter;
                    if (ra != null)
                    {
                        if (ra.Delta.HasValue) r.RetryAfter = ra.Delta;
                        else if (ra.Date.HasValue) r.RetryAfter = ra.Date.Value - DateTimeOffset.UtcNow;
                    }
                    return r;
                }
            }
        }

        TimeSpan Backoff(int attempt, TimeSpan? retryAfter)
        {
            double max = cfg.MaxBackoffSec;
            double s = Math.Min(max, Math.Pow(2, Math.Min(attempt, 12)));   // 2, 4, 8 ... capped
            lock (rng) s = s * (0.75 + rng.NextDouble() * 0.5);               // jitter: users don't retry in lockstep
            if (retryAfter.HasValue && retryAfter.Value.TotalSeconds > s) s = Math.Min(max, retryAfter.Value.TotalSeconds);
            return TimeSpan.FromSeconds(Math.Max(1, s));
        }

        static string Describe(Exception e)
        {
            if (e is TaskCanceledException) return "timed out waiting for the server";
            var msgs = new List<string>();
            for (var x = e; x != null; x = x.InnerException)
                if (!msgs.Contains(x.Message)) msgs.Add(x.Message);
            return string.Join(" -> ", msgs);
        }

        static string Tag(Job j) { return "[" + j.Method + " " + j.Path + " " + j.Id.Substring(0, 8) + "]"; }

        // ---------------- local HTTP side (what Tally talks to) ----------------

        async Task AcceptLoop()
        {
            while (!cts.IsCancellationRequested)
            {
                HttpListenerContext ctx;
                try { ctx = await listener.GetContextAsync(); }
                catch (Exception e)
                {
                    if (cts.IsCancellationRequested || !listener.IsListening) return;
                    Log.Error("accept: " + e.Message);
                    Thread.Sleep(200); // C# 5: no await inside catch
                    continue;
                }
                var ignored = Task.Run(() => Handle(ctx));
            }
        }

        async Task Handle(HttpListenerContext ctx)
        {
            var sw = Stopwatch.StartNew();
            var req = ctx.Request;
            string method = req.HttpMethod.ToUpperInvariant();
            string path = req.RawUrl;
            Reply reply = null;
            string note = "";
            try
            {
                if (!cfg.AllowRemote && !IPAddress.IsLoopback(req.RemoteEndPoint.Address))
                    reply = Reply.Err(403, "relay: only local clients are allowed", false);
                else if (method == "GET" && (path == "/relay/status" || path == "/relay/status/"))
                    reply = Status();
                else
                {
                    long max = (long)cfg.MaxBodyMB * 1024 * 1024;
                    byte[] body = req.ContentLength64 > max ? null : await ReadBody(req.InputStream, max);
                    if (body == null) reply = Reply.Err(413, "request too large (max 25 MB); send fewer vouchers per request", false);
                    else
                    {
                        var j = new Job();
                        j.Id = Guid.NewGuid().ToString("N");
                        j.Method = method;
                        j.Path = path;
                        j.Body = body;
                        j.ReceivedAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                        foreach (var name in PassHeaders)
                        {
                            string v = req.Headers[name];
                            if (v != null) j.Headers[name] = v;
                        }

                        if (method == "GET" || method == "HEAD")
                        {
                            reply = await RunRead(j);
                        }
                        else
                        {
                            j.Seq = NextSeq();
                            Persist(j);          // on disk before we try: survives crashes and reboots
                            Enqueue(j);
                            var finished = await Task.WhenAny(j.Done.Task, Task.Delay(TimeSpan.FromSeconds(cfg.ReplyWaitSec), cts.Token));
                            if (finished == j.Done.Task) reply = j.Done.Task.Result;
                            else
                            {
                                note = "queued (" + j.LastError + ")";
                                var d = new Dictionary<string, object>();
                                d["ok"] = true; d["queued"] = true; d["id"] = j.Id;
                                d["message"] = "accepted by the relay; it will be delivered automatically when the server is reachable";
                                reply = new Reply();
                                reply.Status = 202;
                                reply.Body = Encoding.UTF8.GetBytes(Json.Write(d));
                            }
                        }
                    }
                }
            }
            catch (Exception e)
            {
                note = Describe(e);
                reply = Reply.Err(502, "relay: " + note, true);
            }

            try
            {
                var resp = ctx.Response;
                resp.StatusCode = reply.Status;
                resp.ContentType = reply.ContentType;
                resp.KeepAlive = false;
                resp.ContentLength64 = reply.Body.Length;
                if (method != "HEAD") await resp.OutputStream.WriteAsync(reply.Body, 0, reply.Body.Length);
                resp.Close();
            }
            catch (Exception e) { note += " (could not answer Tally: " + e.Message + ")"; try { ctx.Response.Abort(); } catch { } }

            string line = method + " " + path + " -> " + reply.Status + "  " + sw.ElapsedMilliseconds + "ms  " + note;
            if (reply.Status >= 200 && reply.Status < 300 && path.StartsWith("/relay/status")) return;
            if (reply.Status >= 200 && reply.Status < 300) Log.Info(line); else Log.Warn(line);
        }

        static async Task<byte[]> ReadBody(Stream s, long max)
        {
            using (var ms = new MemoryStream())
            {
                var buf = new byte[81920];
                int n;
                while ((n = await s.ReadAsync(buf, 0, buf.Length)) > 0)
                {
                    if (ms.Length + n > max) return null;
                    ms.Write(buf, 0, n);
                }
                return ms.ToArray();
            }
        }

        Reply Status()
        {
            var d = new Dictionary<string, object>();
            d["ok"] = true;
            d["target"] = cfg.Target;
            d["queued"] = gate.Count;
            d["uploading"] = active;
            d["failed"] = Directory.GetFiles(failedDir, "*.job").Length;
            d["deliveredSinceStart"] = delivered;
            d["rejectedSinceStart"] = rejected;
            var r = new Reply();
            r.Status = 200;
            r.Body = Encoding.UTF8.GetBytes(Json.Write(d));
            return r;
        }
    }

    class RelayService : ServiceBase
    {
        public const string Name = "Tally2ApiRelay";
        Relay relay;

        public RelayService() { ServiceName = Name; CanStop = true; CanShutdown = true; AutoLog = true; }

        protected override void OnStart(string[] args)
        {
            try
            {
                relay = new Relay(Config.Load());
                relay.Start();
            }
            catch (Exception e)
            {
                Log.Error("start failed: " + e.Message);
                throw;
            }
        }

        protected override void OnStop() { if (relay != null) relay.Stop(); }
        protected override void OnShutdown() { OnStop(); }
    }

    static class Program
    {
        static int Main(string[] args)
        {
            string cmd = args.Length > 0 ? args[0].ToLowerInvariant().TrimStart('-', '/') : "";
            if (cmd == "" && !Environment.UserInteractive)
            {
                ServiceBase.Run(new RelayService());
                return 0;
            }
            try
            {
                switch (cmd)
                {
                    case "run": return RunConsole();
                    case "genkey": Console.WriteLine(NewKey()); return 0;
                    case "status": return PrintStatus();
                    case "retry-failed": return RetryFailed();
                    default:
                        Console.WriteLine("Tally2Api Relay\n\n" +
                            "  Tally2ApiRelay.exe run            run in this window (for testing; stop the service first)\n" +
                            "  Tally2ApiRelay.exe status         show queue / failed counts\n" +
                            "  Tally2ApiRelay.exe retry-failed   re-send requests the server rejected (after fixing the cause)\n" +
                            "  Tally2ApiRelay.exe genkey         print a new RelayKey\n\n" +
                            "Config: " + Config.FilePath + "\nLogs:   " + Path.Combine(Config.DataDir, "logs"));
                        return cmd == "" || cmd == "help" || cmd == "?" ? 0 : 2;
                }
            }
            catch (Exception e)
            {
                Console.Error.WriteLine("error: " + e.Message);
                return 1;
            }
        }

        static string NewKey()
        {
            var k = new byte[32];
            using (var r = RandomNumberGenerator.Create()) r.GetBytes(k);
            return Convert.ToBase64String(k);
        }

        static int RunConsole()
        {
            Log.ToConsole = true;
            var relay = new Relay(Config.Load());
            relay.Start();
            var stop = new ManualResetEvent(false);
            Console.CancelKeyPress += delegate(object s, ConsoleCancelEventArgs e) { e.Cancel = true; stop.Set(); };
            Console.WriteLine("Press Ctrl+C to stop.");
            stop.WaitOne();
            relay.Stop();
            return 0;
        }

        static int PrintStatus()
        {
            var cfg = Config.Load();
            string svc = "not installed";
            try { using (var sc = new ServiceController(RelayService.Name)) svc = sc.Status.ToString(); } catch { }
            Console.WriteLine("Service:  " + svc);
            Console.WriteLine("Target:   " + cfg.Target);
            Console.WriteLine("Listen:   http://localhost:" + cfg.Port + "/api/sales");
            try
            {
                using (var c = new HttpClient())
                {
                    c.Timeout = TimeSpan.FromSeconds(5);
                    Console.WriteLine("Live:     " + c.GetStringAsync("http://127.0.0.1:" + cfg.Port + "/relay/status").Result);
                }
            }
            catch
            {
                Console.WriteLine("Live:     relay not answering on port " + cfg.Port);
                Console.WriteLine("Queued:   " + Directory.GetFiles(Path.Combine(Config.DataDir, "queue"), "*.job").Length);
            }
            var failed = Path.Combine(Config.DataDir, "failed");
            if (Directory.Exists(failed))
                foreach (var t in Directory.GetFiles(failed, "*.job.txt")) Console.WriteLine("Failed:   " + Path.GetFileName(t) + "  " + File.ReadAllText(t).Split('\n')[0].Trim());
            return 0;
        }

        static int RetryFailed()
        {
            string failed = Path.Combine(Config.DataDir, "failed"), queue = Path.Combine(Config.DataDir, "queue");
            int n = 0;
            if (Directory.Exists(failed))
                foreach (var f in Directory.GetFiles(failed, "*.job"))
                {
                    File.Move(f, Path.Combine(queue, Path.GetFileName(f)));
                    if (File.Exists(f + ".txt")) File.Delete(f + ".txt");
                    n++;
                }
            Console.WriteLine(n + " request(s) moved back to the queue.");
            if (n == 0) return 0;
            using (var sc = new ServiceController(RelayService.Name))
            {
                if (sc.Status == ServiceControllerStatus.Running)
                {
                    sc.Stop(); sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
                }
                sc.Start(); sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
            }
            Console.WriteLine("Service restarted; they are being re-sent now.");
            return 0;
        }
    }
}
