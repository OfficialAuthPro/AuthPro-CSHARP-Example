# AuthPro C# Example

C# example for [AuthPro](https://authpro.cc), the hosted license key and account system. `Console/AuthPro.cs` is the one-file library you copy into your own project; `Console/Program.cs` shows how to use it.

[Documentation](https://authpro.cc/docs#lang-csharp) · [Dashboard](https://authpro.cc/dashboard) · [GitHub](https://github.com/OfficialAuthPro)

## Support

We provide **no support** for adding AuthPro to your applications. If this page and the documentation aren't enough, learn more about C# first.

## Requirements

- .NET 6 or newer, or .NET Framework 4.7.2+. The example targets .NET 8. No NuGet packages.
- Windows or Linux. On other systems, set `app.Hwid` yourself before `InitAsync()`.
- The same file works in Unity (see the Unity example).

## Setup

1. Create an application and a license key in the [dashboard](https://authpro.cc/dashboard).
2. Copy the five values from **Settings > Application credentials** into the top of `Console/Program.cs`.
3. Run `dotnet run --project Console`, choose **[4] License key only**, and enter your key.

Calls never throw. Each returns `bool` (or the value it reads) and sets `app.Response.Success` and `app.Response.Message`. If every call fails with "Server response signature is invalid", check the five values again.

## Initialize

```csharp
using var app = new AuthPro.Api(name, ownerid, version, url, publicKey);
if (!await app.InitAsync())
    Console.WriteLine(app.Response.Message); // app.AppData.DownloadLink is set when outdated
```

## Sign in

```csharp
await app.LoginAsync(username, password);
await app.RegisterAsync(username, password, key);
await app.UpgradeAsync(username, password, key); // adds the key's time and level to the account, doesn't log in
await app.LicenseAsync(key);

if (!app.Response.Success)
    Console.WriteLine(app.Response.Message);
```

## User data

```csharp
var user = app.UserData;
Console.WriteLine($"{user.Username} {user.Ip} {user.Hwid} {user.CreateDate} {user.LastLogin}");
foreach (var sub in user.Subscriptions)
    Console.WriteLine($"{sub.Name} {sub.Expiry} {sub.Active}");

if (app.HasLevel("premium")) { /* ... */ }
```

## Session

```csharp
await app.CheckAsync(); // revalidate now

app.StartSessionMonitor(45, () => Console.WriteLine("Session ended")); // runs once, on a worker thread, if the session ends
app.StopSessionMonitor();
```

## Variables

```csharp
string value = await app.VarAsync("name"); // global variable (public ones work before login)
value = await app.GetVarAsync("name");     // user variable (account logins only)
await app.SetVarAsync("name", "value");
```

## Files

```csharp
byte[] data = await app.DownloadAsync("file_id");
```

## Webhooks

```csharp
string body = await app.WebhookAsync("webhook_id", "{\"key\":\"value\"}"); // the webhook must allow client calls
```

## Logs

```csharp
await app.LogAsync("message"); // shows in the Client logs tab
await app.EventAsync("update_check", "1.2.0"); // also sent to webhooks subscribed to client.update_check
```

## Login retry backoff

```csharp
if (AuthPro.Api.LockoutActive) Console.WriteLine($"Wait {AuthPro.Api.LockoutRemainingMs / 1000 + 1} s");
else if (!await app.LoginAsync(user, pass)) AuthPro.Api.RecordLoginFailure(); // 1 s, doubling up to 60 s
else AuthPro.Api.ResetLockout();
```

## Chat

```csharp
await app.ChatSendAsync("Hello", "general");
await app.ChatGetAsync("general");
foreach (var msg in app.Response.ChannelData)
    Console.WriteLine($"{msg.Author}: {msg.Message} ({msg.Timestamp})");
```

## Account

```csharp
await app.ChangeUsernameAsync("new_name"); // ends every session
await app.ChangePasswordAsync("current", "new");
```

## Blacklist and ban

```csharp
if (await app.CheckBlackAsync()) { /* this device's HWID or IP address is blacklisted */ }
await app.BanAsync("reason"); // disables the account or key and blacklists this HWID and IP address
```

## Statistics

```csharp
await app.FetchStatsAsync();
Console.WriteLine($"{app.AppData.NumUsers} {app.AppData.NumOnlineUsers} {app.AppData.NumKeys}");
List<string> online = await app.FetchOnlineAsync();  // usernames online in the last 5 minutes
```

## Log out

```csharp
await app.LogoutAsync();
```
