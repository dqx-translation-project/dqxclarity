using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json;
using DqxClarity.Models;

namespace DqxClarity.Services;

// Thrown when the update is refused before anything is touched because
// dqxclarity is running from a folder that isn't its own (Desktop, Downloads,
// a drive root, ...). The message is meant to be shown to the user as is.
public sealed class UpdateBlockedException(string message) : Exception(message);

public class UpdateService
{
    private static HttpClient Http() =>
        new() { DefaultRequestHeaders = { { "User-Agent", "dqxclarity-launcher" } } };

    private static string ExeDir()
    {
        var exe = Environment.ProcessPath ?? throw new Exception("Cannot determine executable path");
        return Path.GetDirectoryName(exe) ?? throw new Exception("Cannot determine executable directory");
    }

    private static string AssemblyVersion()
    {
        var v = Assembly.GetEntryAssembly()?.GetName().Version;
        return v is null ? "0.0.0" : $"{v.Major}.{v.Minor}.{v.Build}";
    }

    // True when the release is strictly newer than the running build. CheckAsync
    // reports any release whose version merely differs (fine for showing the
    // Update button); the automatic update on launch uses this as well, so a
    // locally built dev version newer than the latest release isn't silently
    // replaced by that older release.
    public static bool IsNewer(UpdateInfo info) =>
        Version.TryParse(info.Version.TrimStart('v'), out var release) &&
        Version.TryParse(AssemblyVersion(), out var current) &&
        release > current;

    public async Task<UpdateInfo?> CheckAsync()
    {
        try
        {
            var curVer = AssemblyVersion();

            using var http = Http();
            var resp = await http.GetAsync(
                "https://api.github.com/repos/dqx-translation-project/dqxclarity/releases/latest");
            if (!resp.IsSuccessStatusCode) return null;

            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
            var root = doc.RootElement;
            var tag = root.GetProperty("tag_name").GetString() ?? "";
            var newVer = tag.TrimStart('v');
            var body = root.GetProperty("body").GetString() ?? "";

            if (string.IsNullOrEmpty(newVer) || newVer == curVer) return null;
            return new UpdateInfo(tag, body);
        }
        catch { return null; }
    }

    // Updating replaces the files the release zip contains and nothing else.
    // It used to clear the whole folder first (every file, every subfolder
    // except a few preserved ones) -- which, with dqxclarity.exe sitting
    // directly on the Desktop or in Downloads, deleted everything there,
    // permanently (no Recycle Bin). Now files the release doesn't ship are
    // never touched; leftovers from older releases simply stay. On top of that,
    // the update is refused outright from a shared folder (see
    // CheckInstallFolder), so a folder like the Desktop is never written to.
    // restartArgs: command-line arguments for the updated dqxclarity it starts
    // (e.g. "/r" so an automatic update on launch still runs the game after).
    public async Task RunUpdaterAsync(string tag, IProgress<(long received, long total)>? progress = null,
                                      string? restartArgs = null)
    {
        var exeDir = ExeDir();
        CheckInstallFolder(exeDir);

        var currentExe = Environment.ProcessPath!;
        var bakPath = currentExe + ".bak";
        var tempZip = Path.Combine(Path.GetTempPath(), "dqxclarity_update.zip");

        try
        {
            var url = $"https://github.com/dqx-translation-project/dqxclarity/releases/download/{tag}/dqxclarity.zip";
            using var http = Http();
            using (var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead))
            {
                resp.EnsureSuccessStatusCode();
                var total = resp.Content.Headers.ContentLength ?? -1L;
                using var stream = await resp.Content.ReadAsStreamAsync();
                using var fs = new FileStream(tempZip, FileMode.Create, FileAccess.Write, FileShare.None);
                var buf = new byte[81920];
                long received = 0;
                int read;
                while ((read = await stream.ReadAsync(buf)) > 0)
                {
                    await fs.WriteAsync(buf.AsMemory(0, read));
                    received += read;
                    progress?.Report((received, total));
                }
            }

            var exeDirSlash = exeDir + Path.DirectorySeparatorChar;
            var preserved = new[]
            {
                Path.GetFullPath(Path.Combine(exeDir, "misc_files")) + Path.DirectorySeparatorChar,
                Path.GetFullPath(Path.Combine(exeDir, "logs")) + Path.DirectorySeparatorChar,
                Path.GetFullPath(Path.Combine(exeDir, "language-packs")) + Path.DirectorySeparatorChar,
                Path.GetFullPath(Path.Combine(exeDir, "user_settings.ini")),
            };

            using (var archive = ZipFile.OpenRead(tempZip))
            {
                // Validate entries and build extraction list (zip-slip protection)
                var entries = new List<(ZipArchiveEntry entry, string dest)>();
                foreach (var entry in archive.Entries)
                {
                    var rel = entry.FullName.StartsWith("dqxclarity/", StringComparison.OrdinalIgnoreCase)
                        ? entry.FullName["dqxclarity/".Length..]
                        : entry.FullName;

                    if (string.IsNullOrEmpty(rel) || rel.EndsWith('/')) continue;

                    var dest = Path.GetFullPath(Path.Combine(exeDir, rel));
                    if (!dest.StartsWith(exeDirSlash, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidOperationException($"Zip-slip detected: {entry.FullName}");

                    entries.Add((entry, dest));
                }

                bool renamed = false;
                try
                {
                    if (File.Exists(bakPath)) File.Delete(bakPath);
                    File.Move(currentExe, bakPath);
                    renamed = true;

                    // Overwrite only what the release ships, skipping preserved
                    // paths. Nothing else in the folder is deleted.
                    foreach (var (entry, dest) in entries)
                    {
                        if (IsPreserved(dest, preserved)) continue;
                        Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                        entry.ExtractToFile(dest, overwrite: true);
                    }
                }
                catch
                {
                    if (renamed && File.Exists(bakPath) && !File.Exists(currentExe))
                        File.Move(bakPath, currentExe);
                    throw;
                }
            }

            Process.Start(new ProcessStartInfo(currentExe, restartArgs ?? "") { UseShellExecute = true });
            Environment.Exit(0);
        }
        finally
        {
            try { File.Delete(tempZip); } catch { }
        }
    }

    // Refuses to update when dqxclarity is running straight out of a shared
    // folder rather than a folder of its own: the user profile, Desktop,
    // Documents, Downloads, a drive root, Windows or Program Files itself.
    // Only an exact match counts -- a dqxclarity folder inside any of these
    // (Desktop\dqxclarity, Program Files\dqxclarity) is fine.
    private static void CheckInstallFolder(string exeDir)
    {
        // Anywhere inside OneDrive is refused, not just its top folder (normally
        // dqxclarity won't even start there -- see OneDriveCheck).
        if (OneDriveCheck.FindContainingOneDrive(exeDir) is { } oneDrive)
            throw new UpdateBlockedException(OneDriveCheck.Message(exeDir, oneDrive));

        var dir = Normalize(exeDir);

        if (Normalize(Path.GetPathRoot(dir) ?? "") == dir)
            throw Blocked(exeDir);

        var shared = new List<string?>
        {
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory),
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            Environment.GetFolderPath(Environment.SpecialFolder.MyMusic),
            Environment.GetFolderPath(Environment.SpecialFolder.MyPictures),
            Environment.GetFolderPath(Environment.SpecialFolder.MyVideos),
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            DownloadsFolder(),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
        };

        foreach (var folder in shared)
        {
            if (string.IsNullOrEmpty(folder)) continue;
            if (Normalize(folder) == dir) throw Blocked(exeDir);
        }
    }

    private static UpdateBlockedException Blocked(string exeDir) => new(
        $"dqxclarity is running directly from \"{exeDir}\", which is a shared folder, not a folder of its own.\n\n" +
        "To update, create a new folder (for example \"dqxclarity\"), move dqxclarity.exe and its " +
        "misc_files, logs and language-packs folders and user_settings.ini into it, then run dqxclarity " +
        "from there and update again.");

    private static string Normalize(string path) =>
        Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).ToUpperInvariant();

    // The real Downloads folder (it can be moved, e.g. to another drive);
    // Environment.SpecialFolder has no entry for it.
    private static string? DownloadsFolder()
    {
        if (!OperatingSystem.IsWindows()) return null;
        var downloads = new Guid("374DE290-123F-4565-9164-39C4925E467B"); // FOLDERID_Downloads
        if (SHGetKnownFolderPath(downloads, 0, IntPtr.Zero, out var ptr) != 0) return null;
        try { return Marshal.PtrToStringUni(ptr); }
        finally { Marshal.FreeCoTaskMem(ptr); }
    }

    [DllImport("shell32.dll")]
    private static extern int SHGetKnownFolderPath(
        [MarshalAs(UnmanagedType.LPStruct)] Guid rfid, uint dwFlags, IntPtr hToken, out IntPtr ppszPath);

    private static bool IsPreserved(string fullPath, string[] preserved) =>
        Array.Exists(preserved, p =>
            fullPath.StartsWith(p, StringComparison.OrdinalIgnoreCase) ||
            fullPath.Equals(p.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase));
}
