// AuthPro C# example: start-up checks, the four ways to sign in, login data, session monitor, logout.
using System;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;

namespace AuthProExample
{
    static class Program
    {
        // Copy these five values from the dashboard: Settings > Application credentials.
        static readonly AuthPro.Api App = new AuthPro.Api(
            name: " ",// Application name
            ownerId: " ",// Owner ID
            version: "1.0",// Version (must match when "Require version match" is on)
            url: "https://authpro.cc",// URL
            publicKey: " ");                 // Public key

        static string Ask(string prompt)
        {
            Console.Write(prompt);
            string line = Console.ReadLine();
            if (line == null) Environment.Exit(0);
            return line.Trim();
        }

        static string AskSecret(string prompt)
        {
            if (Console.IsInputRedirected) return Ask(prompt);
            Console.Write(prompt);
            var text = new System.Text.StringBuilder();
            for (ConsoleKeyInfo key; (key = Console.ReadKey(true)).Key != ConsoleKey.Enter;)
            {
                if (key.Key == ConsoleKey.Backspace) { if (text.Length > 0) { text.Length--; Console.Write("\b \b"); } }
                else if (!char.IsControl(key.KeyChar)) { text.Append(key.KeyChar); Console.Write('*'); }
            }
            Console.WriteLine();
            return text.ToString();
        }

        // Returns true once a login succeeded.
        static async Task<bool> SignIn()
        {
            switch (Ask("\n [1] Login\n [2] Register\n [3] Upgrade\n [4] License key only\n\n Choose option: "))
            {
                case "1": await App.LoginAsync(Ask("\n Enter username: "), AskSecret(" Enter password: ")); break;
                case "2": await App.RegisterAsync(Ask("\n Enter username: "), AskSecret(" Enter password: "), Ask(" Enter license: ")); break;
                case "3":
                    await App.UpgradeAsync(Ask("\n Enter username: "), AskSecret(" Enter password: "), Ask(" Enter license: "));
                    Console.WriteLine("\n " + App.Response.Message);
                    return false;  // upgrading adds time but does not log in
                case "4": await App.LicenseAsync(Ask("\n Enter license: ")); break;
                default:
                    Console.WriteLine("\n Invalid selection");
                    return false;
            }
            if (!App.Response.Success) Console.WriteLine("\n Status: " + App.Response.Message);
            return App.Response.Success;
        }

        static async Task<int> Main()
        {
            Console.Title = "AuthPro C# Example";
            Console.OutputEncoding = System.Text.Encoding.UTF8;
            Console.WriteLine("\n Connecting..");
            if (!await App.InitAsync())
            {
                Console.WriteLine(" Status: " + App.Response.Message);
                string link = App.AppData.DownloadLink;
                // Opened in the browser, never executed.
                if (link.StartsWith("https://", StringComparison.Ordinal) && link.IndexOfAny(new[] { ' ', '"', '\r', '\n' }) < 0)
                    Process.Start(new ProcessStartInfo(link) { UseShellExecute = true });
                Thread.Sleep(1500);
                return 1;
            }
            if (await App.CheckBlackAsync())
            {
                Console.WriteLine(" This device is blacklisted");
                return 1;
            }
            while (!await SignIn()) { }

            var user = App.UserData;
            Console.WriteLine($"\n Logged in!\n\n User data:\n Username: {user.Username}\n IP address: {user.Ip}\n Hardware-Id: {user.Hwid}" +
                              $"\n Create date: {user.CreateDate}\n Last login: {user.LastLogin}\n Subscription(s):");
            foreach (var sub in user.Subscriptions)
                Console.WriteLine($" level: {sub.Name} : expiry: {sub.Expiry}{(sub.Active ? "" : " (expired or disabled)")}");

            // The monitor only signals; the main thread reacts.
            var ended = new TaskCompletionSource<bool>();
            App.StartSessionMonitor(45, () => ended.TrySetResult(true));
            _ = Task.Run(() => { Ask("\n Press Enter to log out.."); ended.TrySetResult(true); });
            await ended.Task;

            if (App.SessionRevoked)
            {
                Console.WriteLine("\n Your session has ended (banned, expired or deleted).");
                return 2;
            }
            await App.LogoutAsync();
            Console.WriteLine(" Logged out.");
            return 0;
        }
    }
}
