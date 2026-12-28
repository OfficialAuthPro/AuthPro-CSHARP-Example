// AuthPro C# library. One file; works in .NET 6+, .NET Framework 4.7.2+ and Unity 2021+ (C# 9).
//
//   var app = new AuthPro.Api(name, ownerid, version, url, publicKey);
//   if (!await app.InitAsync()) Console.WriteLine(app.Response.Message);
//   await app.LicenseAsync(key);   // or LoginAsync / RegisterAsync / UpgradeAsync
//
// Every call reports its outcome in Response.Success / Response.Message and never throws.
// Copy the five values from the dashboard: Settings > Application credentials.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace AuthPro
{
    public class Subscription
    {
        public string Name = "";    // the level, e.g. "default" or "premium"
        public string Expiry = "";  // local time "DD-MM-YYYY HH:MM:SS", or "Lifetime"
        public bool Active;         // enabled and unexpired at login
        public override string ToString() => $"{Name} ({Expiry}){(Active ? "" : " inactive")}";
    }

    public class UserData
    {
        public string Username = "", Ip = "", Hwid = "", CreateDate = "", LastLogin = "";
        public List<Subscription> Subscriptions = new List<Subscription>();
    }

    public class AppData
    {
        public string NumUsers = "", NumOnlineUsers = "", NumKeys = "", Version = "", DownloadLink = "";
    }

    public class ChannelMessage
    {
        public string Author = "", Message = "", Timestamp = "";
    }

    public class ResponseData
    {
        public bool Success;
        public string Message = "";
        public List<ChannelMessage> ChannelData = new List<ChannelMessage>();
    }

    public sealed class Api : IDisposable
    {
        public readonly string Name, OwnerId, Version, Url, PublicKey;
        /// <summary>Overrides GetHwid() when set before InitAsync.</summary>
        public string Hwid = "";

        public ResponseData Response = new ResponseData();
        public UserData UserData = new UserData();
        public AppData AppData = new AppData();

        const int MaxResponseBytes = 51 * 1024 * 1024;
        readonly HttpClient http;
        readonly object gate = new object();
        string appId = "", session = "";
        CancellationTokenSource monitorStop;
        Task monitorTask;
        volatile bool revoked;

        public Api(string name, string ownerId, string version, string url, string publicKey)
        {
            Name = name; OwnerId = ownerId; Version = version; Url = (url ?? "").TrimEnd('/'); PublicKey = publicKey ?? "";
            // Redirects could forward credentials elsewhere.
            http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(10), MaxResponseContentBufferSize = MaxResponseBytes };
        }

        public void Dispose() { StopSessionMonitor(); http.Dispose(); }

        // ---------------- transport ----------------
        sealed class Reply
        {
            public int Status;
            public byte[] Body = new byte[0];
            public bool SignatureInvalid;
            public bool NotFound;  // an unsigned 404: no application has this name and ownerid
            public int RetryAfter;
            public Dictionary<string, object> Object() => Json.Parse(Encoding.UTF8.GetString(Body)) as Dictionary<string, object>;
        }

        async Task<Reply> SendAsync(string path, string body)
        {
            var point = P256.ParsePublicKey(PublicKey);
            if (point == null) return new Reply { SignatureInvalid = true };
            var nonceBytes = new byte[16];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(nonceBytes);
            string nonce = Hex(nonceBytes);
            byte[] requestBytes = Encoding.UTF8.GetBytes(body);
            try
            {
                using (var request = new HttpRequestMessage(HttpMethod.Post, Url + path))
                {
                    request.Content = new ByteArrayContent(requestBytes);
                    request.Content.Headers.TryAddWithoutValidation("Content-Type", "application/json");
                    request.Headers.TryAddWithoutValidation("Accept", "application/json");
                    request.Headers.TryAddWithoutValidation("X-AuthPro-Nonce", nonce);
                    request.Headers.TryAddWithoutValidation("X-AuthPro-Signature-Version", "2");
                    using (var response = await http.SendAsync(request).ConfigureAwait(false))
                    {
                        byte[] data = await response.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
                        int status = (int)response.StatusCode;
                        int retryAfter = response.Headers.RetryAfter?.Delta is TimeSpan delta ? (int)delta.TotalSeconds : 0;
                        if (point != null)
                        {
                            string signature = Header(response, "X-AuthPro-Signature"), timestamp = Header(response, "X-AuthPro-Timestamp");
                            string message = "AUTHPRO-SIG-V2\n" + nonce + "\n" + timestamp + "\n" + status.ToString(CultureInfo.InvariantCulture) + "\nPOST\n" +
                                request.RequestUri.AbsolutePath + "\n" + Sha256Hex(requestBytes) + "\n" + Sha256Hex(data);
                            // The server cannot sign for an application it cannot find, so an unsigned 404 means a wrong name or ownerid.
                            // Only InitAsync's error message depends on it; the reply is still refused.
                            if (!P256.VerifyHeader(point, Encoding.UTF8.GetBytes(message), signature, timestamp))
                                return new Reply { SignatureInvalid = true, NotFound = status == 404 && signature.Length == 0 };
                        }
                        return new Reply { Status = status, Body = data, RetryAfter = retryAfter };
                    }
                }
            }
            catch (Exception)  // network, TLS, timeout or oversize body: no trustworthy reply
            {
                return new Reply();
            }
        }

        static string Header(HttpResponseMessage response, string name) =>
            response.Headers.TryGetValues(name, out var values) ? values.FirstOrDefault() ?? "" : "";

        Task<Reply> PostAsync(string path, string fields) =>
            SendAsync(path, "{\"project_id\":" + Json.Quote(appId) + ",\"client_version\":" + Json.Quote(Version) + fields + "}");

        static string F(string name, string value) => ",\"" + name + "\":" + Json.Quote(value ?? "");

        string SessionFields() { lock (gate) return F("session_token", session) + F("hwid", Hwid); }
        string Token { get { lock (gate) return session; } set { lock (gate) session = value; } }

        bool Fail(string message) { Response.Success = false; Response.Message = message; return false; }

        bool Ready(bool needSession)
        {
            Response.ChannelData = new List<ChannelMessage>();
            if (appId.Length == 0) return Fail("Application is not initialized; call InitAsync() first");
            if (needSession && Token.Length == 0) return Fail("Not logged in");
            return true;
        }

        static string S(Dictionary<string, object> o, string field) => o != null && o.TryGetValue(field, out var v) && v is string s ? s : "";
        static bool B(Dictionary<string, object> o, string field) => o != null && o.TryGetValue(field, out var v) && v is bool b && b;
        static double N(Dictionary<string, object> o, string field) => o != null && o.TryGetValue(field, out var v) && v is double d ? d : 0;

        // Copies the server's verdict into Response; true for a 2xx JSON object reply.
        bool Finish(Reply reply)
        {
            Response.Success = false;
            if (reply.SignatureInvalid) return Fail("Server response signature is invalid");
            if (reply.Status == 0) return Fail("Could not connect to the server");
            var data = reply.Object();
            if (data == null) return Fail("Invalid server response");
            Response.Message = S(data, "message");
            if (reply.Status == 426) AppData.DownloadLink = S(data, "download_url");
            Response.Success = reply.Status >= 200 && reply.Status < 300;
            if (!Response.Success && Response.Message.Length == 0) Response.Message = "Request failed";
            return Response.Success;
        }

        static string LocalTime(string utc)
        {
            if (string.IsNullOrEmpty(utc)) return "Lifetime";
            return DateTime.TryParse(utc, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var t)
                ? t.ToLocalTime().ToString("dd-MM-yyyy HH:mm:ss", CultureInfo.InvariantCulture) : utc;
        }

        bool FinishLogin(Reply reply, string licenseKey)
        {
            if (!Finish(reply)) return false;
            var data = reply.Object();
            string token = S(data, "session_token");
            if (token.Length == 0) return Fail("Invalid server response");
            StopSessionMonitor();
            Token = token;
            revoked = false;

            var user = new UserData { Ip = S(data, "ip_address"), Hwid = S(data, "hardware_id"), CreateDate = LocalTime(S(data, "first_used_at")) };
            string serverTime = S(data, "server_time");
            if (data.TryGetValue("user_profile", out var p) && p is Dictionary<string, object> profile)
            {
                user.Username = S(profile, "username");
                user.CreateDate = LocalTime(S(profile, "created_at"));
                user.LastLogin = LocalTime(S(profile, "last_seen"));
            }
            else
            {
                user.Username = licenseKey;  // license-only logins have no account name
                user.LastLogin = LocalTime(serverTime);
            }
            if (data.TryGetValue("subscriptions", out var l) && l is List<object> list)
            {
                foreach (var sub in list.OfType<Dictionary<string, object>>())
                {
                    string expires = S(sub, "expires_at");
                    // Both are UTC RFC 3339 from the server, so their first 19 characters compare as times.
                    bool unexpired = expires.Length == 0 || string.CompareOrdinal(Prefix19(expires), Prefix19(serverTime)) > 0;
                    user.Subscriptions.Add(new Subscription { Name = S(sub, "level"), Expiry = LocalTime(expires), Active = B(sub, "enabled") && unexpired });
                }
            }
            if (user.Subscriptions.Count == 0)
            {
                var sub = data.TryGetValue("subscription", out var s) ? s as Dictionary<string, object> : null;
                string expiry = S(sub, "expires_at");
                user.Subscriptions.Add(new Subscription
                {
                    Name = S(sub, "level").Length > 0 ? S(sub, "level") : "default",
                    Expiry = LocalTime(expiry.Length > 0 ? expiry : S(data, "expires_at")),
                    Active = true,
                });
            }
            UserData = user;
            if (Response.Message.Length == 0 || Response.Message == "authenticated") Response.Message = "Logged in!";
            return true;
        }

        static string Prefix19(string value) => value.Length > 19 ? value.Substring(0, 19) : value;

        // ---------------- public API ----------------

        /// <summary>Finds the application and checks its status and version. Required first.
        /// On an outdated version it returns false and AppData.DownloadLink is set.</summary>
        public async Task<bool> InitAsync()
        {
            appId = "";
            AppData = new AppData();
            const string where = " (dashboard > Settings > Application credentials)";
            if (string.IsNullOrWhiteSpace(Name)) return Fail("name is missing" + where);
            if (string.IsNullOrWhiteSpace(OwnerId)) return Fail("ownerid is missing" + where);
            if (string.IsNullOrWhiteSpace(PublicKey)) return Fail("public key is missing" + where);
            if (P256.ParsePublicKey(PublicKey) == null) return Fail("public key is not valid; copy it again" + where);
            if (!Uri.TryCreate(Url, UriKind.Absolute, out var uri) || uri.Scheme != "https")
                return Fail("url must start with https://");
            if (Hwid.Length == 0)
            {
                try { Hwid = GetHwid(); } catch (Exception) { return Fail("Could not read the hardware ID"); }
            }
            var reply = await SendAsync("/v1/project/status", "{\"name\":" + Json.Quote(Name) + F("ownerid", OwnerId) + F("client_version", Version) + F("hash", ProgramHash()) + "}").ConfigureAwait(false);
            if (reply.NotFound) return Fail("No application matches this name and ownerid" + where);
            if (reply.SignatureInvalid) return Fail("Server response signature is invalid; check the public key" + where);
            if (!Finish(reply)) return false;
            var data = reply.Object();
            AppData.Version = S(data, "version");
            if (B(data, "version_mismatch"))
            {
                AppData.DownloadLink = S(data, "download_url");
                return Fail(S(data, "message").Length > 0 ? S(data, "message") : "Application is outdated; download the latest version");
            }
            if (S(data, "status") != "active") return Fail(S(data, "message").Length > 0 ? S(data, "message") : "Application is currently unavailable");
            appId = S(data, "project_id");
            if (appId.Length == 0) return Fail("Invalid server response");
            Response.Message = "Initialized";
            return true;
        }

        public async Task<bool> LoginAsync(string username, string password) =>
            Ready(false) && FinishLogin(await PostAsync("/v1/user/login", F("username", username) + F("password", password) + F("hwid", Hwid)).ConfigureAwait(false), "");

        /// <summary>Creates an account with a license key and logs it in.</summary>
        public async Task<bool> RegisterAsync(string username, string password, string key) =>
            Ready(false) && FinishLogin(await PostAsync("/v1/user/register-key", F("username", username) + F("password", password) + F("code", key) + F("hwid", Hwid)).ConfigureAwait(false), "");

        /// <summary>Adds a key's time and level to an existing account. Needs the password; does not log in.</summary>
        public async Task<bool> UpgradeAsync(string username, string password, string key)
        {
            if (!Ready(false) || !Finish(await PostAsync("/v1/user/redeem", F("username", username) + F("password", password) + F("code", key) + F("hwid", Hwid)).ConfigureAwait(false))) return false;
            if (Response.Message.Length == 0) Response.Message = "Upgraded successfully";
            return true;
        }

        /// <summary>License-key-only login.</summary>
        public async Task<bool> LicenseAsync(string key) =>
            Ready(false) && FinishLogin(await PostAsync("/v1/auth", F("key", key) + F("hwid", Hwid)).ConfigureAwait(false), key);

        /// <summary>Validates the current session (ban, expiry, HWID, blacklist).</summary>
        public async Task<bool> CheckAsync()
        {
            if (!Ready(true) || !Finish(await PostAsync("/v1/session/check", SessionFields()).ConfigureAwait(false))) return false;
            if (Response.Message.Length == 0) Response.Message = "Session is valid";
            return true;
        }

        /// <summary>True when this machine's HWID or IP address is blacklisted.</summary>
        public async Task<bool> CheckBlackAsync()
        {
            if (!Ready(false)) return false;
            var reply = await PostAsync("/v1/client/blacklist-check", F("hwid", Hwid)).ConfigureAwait(false);
            return Finish(reply) && B(reply.Object(), "blacklisted");
        }

        async Task<string> ReadValueAsync(string path, string name, bool needSession)
        {
            if (!Ready(needSession)) return "";
            var reply = await PostAsync(path, F("name", name) + SessionFields()).ConfigureAwait(false);
            return Finish(reply) ? S(reply.Object(), "value") : "";
        }

        /// <summary>Global application variable. Public variables (dashboard: "Require client authentication"
        /// off) can be read after InitAsync() without a login; the others need a login.</summary>
        public Task<string> VarAsync(string name) => ReadValueAsync("/v1/variable/get", name, false);
        /// <summary>Per-user variable (account logins only).</summary>
        public Task<string> GetVarAsync(string name) => ReadValueAsync("/v1/user/variable/get", name, true);

        public async Task<bool> SetVarAsync(string name, string value) =>
            Ready(true) && Finish(await PostAsync("/v1/user/variable/set", F("name", name) + F("value", value) + SessionFields()).ConfigureAwait(false));

        /// <summary>Bans the logged-in user or license and blacklists this HWID and IP address.</summary>
        public async Task<bool> BanAsync(string reason = "")
        {
            if (!Ready(true) || !Finish(await PostAsync("/v1/user/ban", F("reason", reason) + SessionFields()).ConfigureAwait(false))) return false;
            Token = "";
            return true;
        }

        /// <summary>Writes a line to the dashboard's Client logs tab.</summary>
        public async Task<bool> LogAsync(string message)
        {
            string user = Environment.UserName ?? "";
            if (user.Length > 128) user = user.Substring(0, 128);
            return Ready(true) && Finish(await PostAsync("/v1/log", F("message", message) + F("pc_user", user) + SessionFields()).ConfigureAwait(false));
        }

        /// <summary>Sends a named event (requires a login): it is logged and delivered to dashboard webhooks
        /// subscribed to "client.&lt;name&gt;" or "*". name: 1-128 characters; details: up to 4096.</summary>
        public async Task<bool> EventAsync(string name, string details = "") =>
            Ready(true) && Finish(await PostAsync("/v1/events", F("event", name) + F("details", details) + SessionFields()).ConfigureAwait(false));

        /// <summary>Returns a file's bytes (empty on failure).</summary>
        public async Task<byte[]> DownloadAsync(string fileId)
        {
            if (!Ready(true)) return new byte[0];
            var reply = await PostAsync("/v1/files/download", F("file_id", fileId) + SessionFields()).ConfigureAwait(false);
            if (reply.Status == 200 && !reply.SignatureInvalid)
            {
                Response.Success = true;
                Response.Message = "Downloaded";
                return reply.Body;
            }
            Finish(reply);
            Response.Success = false;
            return new byte[0];
        }

        /// <summary>Calls a dashboard webhook through the server; jsonBody must be a JSON object.
        /// Returns the receiver's response body.</summary>
        public async Task<string> WebhookAsync(string id, string jsonBody = "{}")
        {
            if (!Ready(true)) return "";
            if (!(Json.Parse(jsonBody ?? "") is Dictionary<string, object>)) { Fail("Webhook body must be a JSON object"); return ""; }
            var reply = await PostAsync("/v1/webhooks/call", F("webhook_id", id) + ",\"payload\":" + jsonBody + SessionFields()).ConfigureAwait(false);
            if (!Finish(reply)) return "";
            var data = reply.Object();
            if (N(data, "status_code") >= 400) Fail("Webhook receiver returned an error");
            return S(data, "body");
        }

        /// <summary>Loads up to 100 messages of a channel into Response.ChannelData.</summary>
        public async Task<bool> ChatGetAsync(string channel)
        {
            if (!Ready(true)) return false;
            var reply = await PostAsync("/v1/chat/read", F("room", channel) + ",\"limit\":100" + SessionFields()).ConfigureAwait(false);
            if (reply.Status != 200 || reply.SignatureInvalid || !(Json.Parse(Encoding.UTF8.GetString(reply.Body)) is List<object> messages))
            {
                Finish(reply);
                Response.Success = false;
                return false;
            }
            foreach (var m in messages.OfType<Dictionary<string, object>>())
                Response.ChannelData.Add(new ChannelMessage { Author = S(m, "sender"), Message = S(m, "message"), Timestamp = LocalTime(S(m, "created_at")) });
            Response.Success = true;
            Response.Message = "Loaded messages";
            return true;
        }

        public async Task<bool> ChatSendAsync(string message, string channel) =>
            Ready(true) && Finish(await PostAsync("/v1/chat/send", F("room", channel) + F("message", message) + SessionFields()).ConfigureAwait(false));

        /// <summary>Renames the account. The server ends all its sessions: log in again afterwards.</summary>
        public async Task<bool> ChangeUsernameAsync(string newUsername)
        {
            if (!Ready(true) || !Finish(await PostAsync("/v1/user/change-username", F("new_username", newUsername) + SessionFields()).ConfigureAwait(false))) return false;
            StopSessionMonitor();
            Token = "";
            return true;
        }

        public async Task<bool> ChangePasswordAsync(string currentPassword, string newPassword) =>
            Ready(true) && Finish(await PostAsync("/v1/user/change-password", F("current_password", currentPassword) + F("new_password", newPassword) + SessionFields()).ConfigureAwait(false));

        /// <summary>Fills AppData.NumUsers, NumOnlineUsers and NumKeys.</summary>
        public async Task<bool> FetchStatsAsync()
        {
            if (!Ready(true)) return false;
            var reply = await PostAsync("/v1/stats", SessionFields()).ConfigureAwait(false);
            if (!Finish(reply)) return false;
            var data = reply.Object();
            AppData.NumUsers = ((long)N(data, "users")).ToString(CultureInfo.InvariantCulture);
            AppData.NumKeys = ((long)N(data, "keys")).ToString(CultureInfo.InvariantCulture);
            AppData.NumOnlineUsers = ((long)N(data, "online_users")).ToString(CultureInfo.InvariantCulture);
            return true;
        }

        /// <summary>Usernames of the accounts online in the last 5 minutes (at most 1000). Empty on failure; see Response.</summary>
        public async Task<List<string>> FetchOnlineAsync()
        {
            var users = new List<string>();
            if (!Ready(true)) return users;
            var reply = await PostAsync("/v1/online", SessionFields()).ConfigureAwait(false);
            if (!Finish(reply)) return users;
            if (reply.Object()?.TryGetValue("users", out var list) == true && list is List<object> items)
                users.AddRange(items.OfType<string>());
            return users;
        }

        /// <summary>Ends the session; it is forgotten locally even if the server is unreachable.</summary>
        public async Task<bool> LogoutAsync()
        {
            StopSessionMonitor();
            bool ok = Ready(true) && Finish(await PostAsync("/v1/session/end", SessionFields()).ConfigureAwait(false));
            Token = "";
            return ok;
        }

        // Process-local login retry backoff, 1 s doubling to 60 s (server rate limits stay authoritative).
        static readonly object lockoutGate = new object();
        static int loginFailures;
        static long blockedUntil; // Stopwatch timestamp: immune to system clock changes

        public static bool LockoutActive => LockoutRemainingMs > 0;

        public static long LockoutRemainingMs
        {
            get
            {
                lock (lockoutGate)
                {
                    long left = blockedUntil - System.Diagnostics.Stopwatch.GetTimestamp();
                    return left <= 0 ? 0 : (left * 1000 + System.Diagnostics.Stopwatch.Frequency - 1) / System.Diagnostics.Stopwatch.Frequency;
                }
            }
        }

        public static void RecordLoginFailure()
        {
            lock (lockoutGate)
            {
                loginFailures = Math.Min(loginFailures + 1, 7);
                long seconds = Math.Min(1 << (loginFailures - 1), 60);
                blockedUntil = System.Diagnostics.Stopwatch.GetTimestamp() + seconds * System.Diagnostics.Stopwatch.Frequency;
            }
        }

        public static void ResetLockout()
        {
            lock (lockoutGate) { loginFailures = 0; blockedUntil = 0; }
        }

        /// <summary>True when the logged-in key or account held this level, enabled and unexpired, at login.</summary>
        public bool HasLevel(string level) => UserData.Subscriptions.Any(s => s.Active && s.Name == level);

        public bool SessionRevoked => revoked;

        /// <summary>Checks the session in the background. onRevoked runs once, on a thread-pool thread, when the
        /// server rejects the session or when no verified answer has arrived for 5 minutes (or 3 intervals).
        /// Shorter network errors are retried. onRevoked must not touch Response or UserData.</summary>
        public void StartSessionMonitor(int intervalSeconds = 45, Action onRevoked = null)
        {
            StopSessionMonitor();
            if (Token.Length == 0 || appId.Length == 0) return;
            string fields = SessionFields();
            var interval = TimeSpan.FromSeconds(Math.Min(Math.Max(intervalSeconds, 5), 86400));
            var offlineLimit = TimeSpan.FromSeconds(Math.Max(interval.TotalSeconds * 3, 300));
            var stop = new CancellationTokenSource();
            lock (gate) monitorStop = stop;
            monitorTask = Task.Run(async () =>
            {
                var wait = interval;
                var backoff = TimeSpan.FromSeconds(5);
                var lastOk = DateTime.UtcNow;
                while (true)
                {
                    try { await Task.Delay(wait, stop.Token).ConfigureAwait(false); } catch (OperationCanceledException) { return; }
                    var reply = await PostAsync("/v1/session/check", fields).ConfigureAwait(false);
                    if (stop.IsCancellationRequested) return;
                    if (reply.Status >= 200 && reply.Status < 300)
                    {
                        wait = interval; backoff = TimeSpan.FromSeconds(5); lastOk = DateTime.UtcNow;
                        continue;
                    }
                    if (reply.Status == 401 || reply.Status == 403 || reply.Status == 404 || reply.Status == 426 || DateTime.UtcNow - lastOk >= offlineLimit)
                    {
                        revoked = true;
                        lock (gate)
                        {
                            session = "";
                            if (monitorStop == stop) monitorStop = null;  // so onRevoked may call StopSessionMonitor
                        }
                        try { onRevoked?.Invoke(); } catch (Exception) { }
                        return;
                    }
                    // Network error, bad signature, 429 or 5xx: transient, retry with backoff.
                    wait = backoff < interval ? backoff : interval;
                    if (reply.RetryAfter > 0) wait = TimeSpan.FromSeconds(Math.Max(wait.TotalSeconds, Math.Min(reply.RetryAfter, 3600)));
                    backoff = TimeSpan.FromSeconds(Math.Min(backoff.TotalSeconds * 2, interval.TotalSeconds));
                }
            });
        }

        public void StopSessionMonitor()
        {
            CancellationTokenSource stop;
            lock (gate) { stop = monitorStop; monitorStop = null; }
            if (stop == null) return;
            stop.Cancel();
            try { monitorTask?.Wait(TimeSpan.FromSeconds(15)); } catch (Exception) { }
        }

        /// <summary>SHA-256 of the program, for the application's hash check. Empty if it can't be read.
        /// .NET: the program's own .dll (or the single-file .exe). Unity: GameAssembly.dll (IL2CPP)
        /// or Managed/Assembly-CSharp.dll (Mono); empty in the Editor.</summary>
        public static string ProgramHash()
        {
            try
            {
#if UNITY_5_3_OR_NEWER
                string data = UnityEngine.Application.dataPath;
                string path = System.IO.Path.Combine(System.IO.Path.GetDirectoryName(data) ?? "", "GameAssembly.dll");
                if (!System.IO.File.Exists(path)) path = System.IO.Path.Combine(data, "Managed", "Assembly-CSharp.dll");
#else
                string path = System.Reflection.Assembly.GetEntryAssembly()?.Location;
                if (string.IsNullOrEmpty(path)) path = Environment.ProcessPath; // single-file apps have no .dll on disk
#endif
                if (string.IsNullOrEmpty(path) || !System.IO.File.Exists(path)) return "";
                using (var sha = SHA256.Create())
                using (var file = System.IO.File.OpenRead(path))
                    return string.Concat(sha.ComputeHash(file).Select(b => b.ToString("x2")));
            }
            catch (Exception) { return ""; }
        }

        /// <summary>Windows: "MachineGuid:UserSID", the value the C++ library sends. Linux: "machine-id:uid".
        /// Unity: SystemInfo.deviceUniqueIdentifier. Elsewhere set Hwid yourself.</summary>
        public static string GetHwid()
        {
#if UNITY_5_3_OR_NEWER
            return UnityEngine.SystemInfo.deviceUniqueIdentifier;
#else
            if (Environment.OSVersion.Platform == PlatformID.Win32NT)
            {
#pragma warning disable CA1416  // guarded by the platform check above
                using (var hklm = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64))
                using (var key = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography"))
                {
                    string guid = key?.GetValue("MachineGuid") as string;
                    string sid = System.Security.Principal.WindowsIdentity.GetCurrent().User?.Value;
                    if (string.IsNullOrEmpty(guid) || string.IsNullOrEmpty(sid)) throw new InvalidOperationException("hardware ID unavailable");
                    return guid + ":" + sid;
                }
#pragma warning restore CA1416
            }
            foreach (var path in new[] { "/etc/machine-id", "/var/lib/dbus/machine-id" })
            {
                if (System.IO.File.Exists(path))
                {
                    string id = System.IO.File.ReadAllText(path).Trim();
                    if (id.Length > 0) return id + ":" + Unix.getuid().ToString(CultureInfo.InvariantCulture);
                }
            }
            throw new PlatformNotSupportedException("hardware ID unavailable; set Hwid");
#endif
        }

        static class Unix
        {
            [System.Runtime.InteropServices.DllImport("libc")] public static extern uint getuid();
        }

        static string Hex(byte[] bytes)
        {
            var sb = new StringBuilder(bytes.Length * 2);
            foreach (byte b in bytes) sb.Append(b.ToString("x2", CultureInfo.InvariantCulture));
            return sb.ToString();
        }

        static string Sha256Hex(byte[] data) { using (var sha = SHA256.Create()) return Hex(sha.ComputeHash(data)); }
    }

    /// <summary>ECDSA P-256 / SHA-256 signature verification in managed code. Verifies public data only,
    /// so it has no constant-time requirement.</summary>
    public static class P256
    {
        static readonly BigInteger P = BigInteger.Parse("0ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", NumberStyles.HexNumber);
        static readonly BigInteger N = BigInteger.Parse("0ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", NumberStyles.HexNumber);
        static readonly BigInteger B = BigInteger.Parse("05ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", NumberStyles.HexNumber);
        static readonly BigInteger Gx = BigInteger.Parse("06b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", NumberStyles.HexNumber);
        static readonly BigInteger Gy = BigInteger.Parse("04fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", NumberStyles.HexNumber);

        static BigInteger Mod(BigInteger x, BigInteger m) { var r = x % m; return r.Sign < 0 ? r + m : r; }
        static BigInteger Big(byte[] bytes, int offset, int count)
        {
            var le = new byte[count + 1];  // little-endian with a zero sign byte
            for (int i = 0; i < count; i++) le[i] = bytes[offset + count - 1 - i];
            return new BigInteger(le);
        }

        /// <summary>Parses a 130-hex-char SEC1 uncompressed point; null if malformed or not on the curve.</summary>
        public static BigInteger[] ParsePublicKey(string hex)
        {
            if (hex == null || hex.Length != 130 || !hex.StartsWith("04", StringComparison.Ordinal)) return null;
            var raw = new byte[65];
            for (int i = 0; i < 65; i++)
                if (!byte.TryParse(hex.Substring(i * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out raw[i])) return null;
            BigInteger x = Big(raw, 1, 32), y = Big(raw, 33, 32);
            if (x >= P || y >= P || Mod(y * y - (x * x * x - 3 * x + B), P) != 0) return null;
            return new[] { x, y };
        }

        internal static bool VerifyHeader(BigInteger[] key, byte[] message, string signatureHex, string timestamp)
        {
            if (signatureHex.Length != 128 || timestamp.Length == 0 || timestamp.Length > 19 || !timestamp.All(c => c >= '0' && c <= '9')) return false;
            var signature = new byte[64];
            for (int i = 0; i < 64; i++)
            {
                string pair = signatureHex.Substring(i * 2, 2);
                if (pair != pair.ToLowerInvariant() || !byte.TryParse(pair, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out signature[i])) return false;
            }
            return Verify(key, message, signature);
        }

        /// <summary>Verifies an r || s (64 byte) signature over SHA-256(message).</summary>
        public static bool Verify(BigInteger[] key, byte[] message, byte[] signature)
        {
            if (key == null || signature == null || signature.Length != 64) return false;
            BigInteger r = Big(signature, 0, 32), s = Big(signature, 32, 32);
            if (r.Sign <= 0 || r >= N || s.Sign <= 0 || s >= N) return false;
            byte[] digest;
            using (var sha = SHA256.Create()) digest = sha.ComputeHash(message);
            BigInteger e = Big(digest, 0, 32), w = BigInteger.ModPow(s, N - 2, N);
            BigInteger u1 = Mod(e * w, N), u2 = Mod(r * w, N);
            // Shamir's trick: u1*G + u2*Q in one pass over the bits, in Jacobian coordinates.
            var g = new[] { Gx, Gy, BigInteger.One };
            var q = new[] { key[0], key[1], BigInteger.One };
            var gq = Add(g, q);
            var acc = new[] { BigInteger.Zero, BigInteger.One, BigInteger.Zero };
            for (int bit = 255; bit >= 0; bit--)
            {
                acc = Double(acc);
                bool a = !(u1 >> bit).IsEven, b = !(u2 >> bit).IsEven;
                if (a && b) acc = Add(acc, gq); else if (a) acc = Add(acc, g); else if (b) acc = Add(acc, q);
            }
            if (acc[2].IsZero) return false;
            BigInteger zInv = BigInteger.ModPow(acc[2], P - 2, P);
            BigInteger x = Mod(acc[0] * zInv * zInv, P);
            return Mod(x, N) == r;
        }

        static BigInteger[] Double(BigInteger[] pt)
        {
            if (pt[2].IsZero || pt[1].IsZero) return new[] { BigInteger.Zero, BigInteger.One, BigInteger.Zero };
            BigInteger delta = Mod(pt[2] * pt[2], P), gamma = Mod(pt[1] * pt[1], P), beta = Mod(pt[0] * gamma, P);
            BigInteger alpha = Mod(3 * (pt[0] - delta) * (pt[0] + delta), P);
            BigInteger x3 = Mod(alpha * alpha - 8 * beta, P);
            BigInteger z3 = Mod((pt[1] + pt[2]) * (pt[1] + pt[2]) - gamma - delta, P);
            BigInteger y3 = Mod(alpha * (4 * beta - x3) - 8 * gamma * gamma, P);
            return new[] { x3, y3, z3 };
        }

        static BigInteger[] Add(BigInteger[] p1, BigInteger[] p2)
        {
            if (p1[2].IsZero) return p2;
            if (p2[2].IsZero) return p1;
            BigInteger z1z1 = Mod(p1[2] * p1[2], P), z2z2 = Mod(p2[2] * p2[2], P);
            BigInteger u1 = Mod(p1[0] * z2z2, P), u2 = Mod(p2[0] * z1z1, P);
            BigInteger s1 = Mod(p1[1] * p2[2] * z2z2, P), s2 = Mod(p2[1] * p1[2] * z1z1, P);
            if (u1 == u2) return s1 == s2 ? Double(p1) : new[] { BigInteger.Zero, BigInteger.One, BigInteger.Zero };
            BigInteger h = Mod(u2 - u1, P), rr = Mod(s2 - s1, P), h2 = Mod(h * h, P), h3 = Mod(h * h2, P), u1h2 = Mod(u1 * h2, P);
            BigInteger x3 = Mod(rr * rr - h3 - 2 * u1h2, P);
            BigInteger y3 = Mod(rr * (u1h2 - x3) - s1 * h3, P);
            return new[] { x3, y3, Mod(h * p1[2] * p2[2], P) };
        }
    }

    /// <summary>Minimal JSON reader/writer (Unity has no System.Text.Json). Parse returns
    /// Dictionary&lt;string, object&gt;, List&lt;object&gt;, string, double, bool or null; null also for invalid input.</summary>
    public static class Json
    {
        public static string Quote(string value)
        {
            var sb = new StringBuilder(value.Length + 2).Append('"');
            foreach (char c in value)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture)); else sb.Append(c);
                        break;
                }
            }
            return sb.Append('"').ToString();
        }

        public static object Parse(string text)
        {
            try
            {
                int i = 0;
                object value = Value(text, ref i);
                Ws(text, ref i);
                return i == text.Length ? value : null;
            }
            catch (Exception) { return null; }
        }

        static void Ws(string t, ref int i) { while (i < t.Length && (t[i] == ' ' || t[i] == '\t' || t[i] == '\n' || t[i] == '\r')) i++; }

        static object Value(string t, ref int i)
        {
            Ws(t, ref i);
            char c = t[i];
            if (c == '{')
            {
                var o = new Dictionary<string, object>();
                i++; Ws(t, ref i);
                if (t[i] == '}') { i++; return o; }
                while (true)
                {
                    Ws(t, ref i);
                    string key = Str(t, ref i);
                    Ws(t, ref i);
                    if (t[i++] != ':') throw new FormatException();
                    o[key] = Value(t, ref i);
                    Ws(t, ref i);
                    if (t[i] == ',') { i++; continue; }
                    if (t[i++] == '}') return o;
                    throw new FormatException();
                }
            }
            if (c == '[')
            {
                var a = new List<object>();
                i++; Ws(t, ref i);
                if (t[i] == ']') { i++; return a; }
                while (true)
                {
                    a.Add(Value(t, ref i));
                    Ws(t, ref i);
                    if (t[i] == ',') { i++; continue; }
                    if (t[i++] == ']') return a;
                    throw new FormatException();
                }
            }
            if (c == '"') return Str(t, ref i);
            if (string.CompareOrdinal(t, i, "true", 0, 4) == 0) { i += 4; return true; }
            if (string.CompareOrdinal(t, i, "false", 0, 5) == 0) { i += 5; return false; }
            if (string.CompareOrdinal(t, i, "null", 0, 4) == 0) { i += 4; return null; }
            int start = i;
            while (i < t.Length && "+-0123456789.eE".IndexOf(t[i]) >= 0) i++;
            return double.Parse(t.Substring(start, i - start), NumberStyles.Float, CultureInfo.InvariantCulture);
        }

        static string Str(string t, ref int i)
        {
            if (t[i++] != '"') throw new FormatException();
            var sb = new StringBuilder();
            while (true)
            {
                char c = t[i++];
                if (c == '"') return sb.ToString();
                if (c != '\\') { sb.Append(c); continue; }
                char e = t[i++];
                switch (e)
                {
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'u': sb.Append((char)int.Parse(t.Substring(i, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture)); i += 4; break;
                    default: sb.Append(e); break;  // " \ /
                }
            }
        }
    }
}
