using OpenPass.Desktop;

static void Require(bool condition, string assertion)
{
    if (!condition)
    {
        throw new InvalidOperationException(assertion);
    }
}

static void Reject(params string[] inputs)
{
    try
    {
        VaultLaunch.ParseOrigin(inputs);
    }
    catch (ArgumentException)
    {
        return;
    }

    throw new InvalidOperationException("The launcher accepted an invalid command line.");
}

var defaultOrigin = VaultLaunch.ParseOrigin([]);
Require(defaultOrigin.AbsoluteUri == "https://127.0.0.1:8443/", "Default launch origin");
var explicitOrigin = VaultLaunch.ParseOrigin(["--origin", "https://127.0.0.1:8443/"]);
Require(explicitOrigin == defaultOrigin, "A trailing root slash preserves the origin");
var separateVault = VaultLaunch.ParseOrigin(["--origin", "https://127.0.0.1:9443"]);
Require(VaultLaunch.ParseOrigin(["--origin", "https://127.0.0.1"]).Port == 443, "Allow the default HTTPS port");

foreach (var input in new[]
{
    "http://127.0.0.1:8443", "https://localhost:8443", "https://[::1]:8443",
    "https://127.1:8443", "https://2130706433:8443", "https://127.0.0.1:0",
    "https://127.0.0.1.attacker.invalid:8443", "https://attacker.invalid@127.0.0.1:8443",
    "https://127.0.0.1:8443/folder", "https://127.0.0.1:8443/a/..",
    "https://127.0.0.1:8443/?next=other", "https://127.0.0.1:8443/#fragment",
    " https://127.0.0.1:8443", "https://127.0.0.1:8443 --remote-debugging-port=9222",
    "file:///C:/index.html"
})
{
    Reject("--origin", input);
}

Reject("--origin");
Reject("--app=https://elsewhere.invalid");
Reject("--origin", "https://127.0.0.1:8443", "--additional-argument");

const string appData = @"C:\Users\Example User\AppData\Local";
const string edge = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";
var launch = VaultLaunch.EdgeStartInfo(edge, appData, defaultOrigin);
Require(!launch.UseShellExecute && launch.FileName == edge, "Launch the installed executable without shell evaluation");
Require(launch.ArgumentList.Count == 3, "Pass only the profile, first-run and app arguments");
Require(launch.ArgumentList[0].StartsWith(@"--user-data-dir=C:\Users\Example User\AppData\Local\openPass\Desktop\Profiles\", StringComparison.Ordinal),
    "Keep dedicated profile data in a single argument, including spaces in the path");
Require(launch.ArgumentList[1] == "--no-first-run", "Use the dedicated profile without the first-run prompt");
Require(launch.ArgumentList[2] == "--app=https://127.0.0.1:8443/", "Open only the approved root URL");
Require(launch.ArgumentList.SequenceEqual(VaultLaunch.EdgeStartInfo(edge, appData, explicitOrigin).ArgumentList),
    "Repeat launches for the same origin reuse the same profile");
Require(launch.ArgumentList[0] != VaultLaunch.EdgeStartInfo(edge, appData, separateVault).ArgumentList[0],
    "Different service origins receive separate profiles");
Console.WriteLine("Windows desktop launcher checks passed.");
