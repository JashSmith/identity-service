using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;

namespace Identity.Contracts.Mail;

/// <summary>The mail server values the probe needs; the setup wizard and the console both fill it.</summary>
public sealed record SmtpSetup(
    string? Host,
    int? Port,
    string? From,
    string? Username,
    string? Password,
    string? Security);

/// <summary>
/// Checks an SMTP server without sending a mail: connect, greet, STARTTLS or TLS, and sign in when a user name is
/// given. The wizard calls it before it creates the organization, so a wrong server is found early.
/// </summary>
public static class SmtpProbe
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    public static async Task<(bool Ok, string? Error)> TestAsync(SmtpSetup smtp, CancellationToken ct)
    {
        var host = smtp.Host!.Trim();
        var port = smtp.Port ?? 587;
        var security = Normalize(smtp.Security);

        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cancel.CancelAfter(Timeout);
        Session? session = null;
        try
        {
            using var client = new TcpClient();
            await client.ConnectAsync(host, port, cancel.Token);

            Stream stream = client.GetStream();
            if (security == "ssl")
            {
                var tls = new SslStream(stream, leaveInnerStreamOpen: false);
                await tls.AuthenticateAsClientAsync(host);
                stream = tls;
            }

            session = new Session(stream);
            var greeting = await session.ReadAsync(cancel.Token);
            if (greeting.Code != 220)
                return (false, $"سرور با کد {greeting.Code} پاسخ داد؛ پاسخ آغازین باید ۲۲۰ باشد.");

            await session.CommandAsync($"EHLO {Dns.GetHostName()}", cancel.Token);
            if (session.Last.Code is not (250 or 220))
                return (false, $"معرفی خود به سرور ناموفق بود (کد {session.Last.Code}).");

            if (security == "starttls")
            {
                await session.CommandAsync("STARTTLS", cancel.Token);
                if (session.Last.Code != 220)
                    return (false, $"سرور STARTTLS را نپذیرفت (کد {session.Last.Code}). رمزنگاری را بررسی کنید.");
                var tls = new SslStream(stream, leaveInnerStreamOpen: true);
                await tls.AuthenticateAsClientAsync(host);
                stream = tls;
                session.Dispose();
                session = new Session(stream);
                await session.CommandAsync($"EHLO {Dns.GetHostName()}", cancel.Token);
                if (session.Last.Code != 250)
                    return (false, $"پس از STARTTLS سرور پاسخ نداد (کد {session.Last.Code}).");
            }

            if (!string.IsNullOrWhiteSpace(smtp.Username))
            {
                await session.CommandAsync("AUTH LOGIN", cancel.Token);
                if (session.Last.Code != 334)
                    return (false, $"سرور ورود با نام کاربری را نپذیرفت (کد {session.Last.Code}).");
                await session.CommandAsync(Convert.ToBase64String(Encoding.UTF8.GetBytes(smtp.Username.Trim())), cancel.Token);
                if (session.Last.Code != 334)
                    return (false, "سرور نام کاربری را نپذیرفت.");
                await session.CommandAsync(Convert.ToBase64String(Encoding.UTF8.GetBytes(smtp.Password ?? "")), cancel.Token);
                if (session.Last.Code != 235)
                    return (false, "نام کاربری یا رمز عبور ایمیل درست نیست.");
            }

            await session.CommandAsync("QUIT", cancel.Token);
            return (true, null);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return (false, "سرور در ۱۰ ثانیه پاسخ نداد. آدرس و درگاه را بررسی کنید.");
        }
        catch (SocketException ex)
        {
            return (false, $"اتصال به {host}:{port} برقرار نشد ({ex.SocketErrorCode}).");
        }
        catch (Exception ex) when (ex is IOException or System.Security.Authentication.AuthenticationException or ObjectDisposedException)
        {
            return (false, $"ارتباط امن با سرور برقرار نشد: {ex.Message}");
        }
        finally
        {
            session?.Dispose();
        }
    }

    /// <summary>"none", "starttls" (default) or "ssl"; an unknown value is treated as STARTTLS.</summary>
    public static string Normalize(string? security) => security?.Trim().ToLowerInvariant() switch
    {
        "none" or "ssl" => security.Trim().ToLowerInvariant(),
        _ => "starttls",
    };

    private readonly record struct Reply(int Code, string Text);

    private sealed class Session(Stream stream) : IDisposable
    {
        private readonly StreamReader _reader = new(stream, Encoding.ASCII, false, 1024, leaveOpen: true);
        private readonly StreamWriter _writer = new(stream, Encoding.ASCII, leaveOpen: true) { NewLine = "\r\n", AutoFlush = true };

        public Reply Last { get; private set; }

        public async Task<Reply> CommandAsync(string command, CancellationToken ct)
        {
            await _writer.WriteLineAsync(command.AsMemory(), ct);
            return Last = await ReadAsync(ct);
        }

        public async Task<Reply> ReadAsync(CancellationToken ct)
        {
            var lines = new List<string>();
            while (true)
            {
                var line = await _reader.ReadLineAsync(ct);
                if (line is null) throw new IOException("The server closed the connection.");
                lines.Add(line);
                // A reply is complete when the fourth character is a space: "250 OK" or "250-SIZE ..." plus "250 ...".
                if (line.Length < 4 || line[3] != '-') break;
            }

            var last = lines[^1];
            var code = last.Length >= 3 && int.TryParse(last[..3], out var value) ? value : 0;
            return new Reply(code, string.Join(' ', lines));
        }

        public void Dispose()
        {
            _writer.Dispose();
            _reader.Dispose();
        }
    }
}
