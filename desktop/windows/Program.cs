using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

namespace OpenPass.Desktop;

internal static class Program
{
    [STAThread]
    private static int Main(string[] arguments)
    {
        try
        {
            var origin = VaultLaunch.ParseOrigin(arguments);
            var edge = VaultLaunch.FindInstalledEdge();
            if (edge is null)
            {
                return ShowError("Microsoft Edge is required to open the vault window.");
            }

            var appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrEmpty(appData))
            {
                return ShowError("The Windows user profile is unavailable.");
            }

            using var process = Process.Start(VaultLaunch.EdgeStartInfo(edge, appData, origin));
            return process is null ? ShowError("Windows could not open the vault window.") : 0;
        }
        catch (ArgumentException)
        {
            return ShowError("Open the standalone vault with --origin https://127.0.0.1:8443.\nUse only the HTTPS loopback origin configured for your vault.");
        }
        catch (Win32Exception)
        {
            return ShowError("Windows could not open Microsoft Edge.");
        }
    }

    private static int ShowError(string text)
    {
        MessageBox.Show(text, "openPass Desktop", MessageBoxButtons.OK, MessageBoxIcon.Error);
        return 1;
    }
}

internal static class VaultLaunch
{
    private const string DefaultOrigin = "https://127.0.0.1:8443";

    internal static Uri ParseOrigin(string[] arguments)
    {
        var input = arguments switch
        {
            [] => DefaultOrigin,
            ["--origin", var value] => value,
            _ => throw new ArgumentException("Expected one optional --origin.")
        };

        if (!Uri.TryCreate(input, UriKind.Absolute, out var uri)
            || uri.Scheme != Uri.UriSchemeHttps
            || uri.Host != "127.0.0.1"
            || uri.UserInfo.Length != 0
            || uri.Port < 1)
        {
            throw new ArgumentException("Expected an HTTPS IPv4 loopback origin.");
        }

        // Uri normalizes ambiguous host spellings, paths, and escaped input. Accept the canonical origin only.
        var authority = uri.GetLeftPart(UriPartial.Authority);
        if (input != authority && input != authority + "/")
        {
            throw new ArgumentException("Expected a canonical origin without a path, query or fragment.");
        }

        return uri;
    }

    internal static string? FindInstalledEdge()
    {
        var programDirectories = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)
        };

        return programDirectories.Where(directory => directory.Length != 0)
            .Select(directory => Path.Combine(directory, "Microsoft", "Edge", "Application", "msedge.exe"))
            .FirstOrDefault(File.Exists);
    }

    internal static ProcessStartInfo EdgeStartInfo(string executable, string appData, Uri origin)
    {
        var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(origin.AbsoluteUri)));
        var profile = Path.Combine(appData, "openPass", "Desktop", "Profiles", digest);
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false
        };
        start.ArgumentList.Add("--user-data-dir=" + profile);
        start.ArgumentList.Add("--no-first-run");
        start.ArgumentList.Add("--app=" + origin.AbsoluteUri);
        return start;
    }
}
