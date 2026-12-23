using Microsoft.Win32;

namespace DqxClarity.Services;

// Detects whether dqxclarity is inside a folder synced by OneDrive. That's not
// supported: dqxclarity writes to its database (misc_files\clarity_dialog.db)
// and logs constantly while running, and OneDrive syncing, locking or turning
// those files into cloud-only placeholders under it causes corruption and
// failures that are hard to trace. Program.Main refuses to start from such a
// folder, and UpdateService refuses to update there.
//
// OneDrive roots come from where OneDrive itself records them: the OneDrive /
// OneDriveConsumer / OneDriveCommercial environment variables and each
// account's UserFolder under HKCU\Software\Microsoft\OneDrive\Accounts. As a
// fallback (a synced folder OneDrive hasn't recorded in either place, e.g. an
// older client), any folder named "OneDrive" or "OneDrive - <organisation>" in
// the path counts too.
public static class OneDriveCheck
{
    // The OneDrive folder that contains `path`, or null when it isn't in one.
    public static string? FindContainingOneDrive(string path)
    {
        string full;
        try { full = Path.GetFullPath(path); }
        catch { return null; }

        foreach (var root in KnownRoots())
        {
            if (IsSameOrInside(full, root)) return root;
        }

        // Fallback: a path segment that looks like a OneDrive folder.
        var parts = full.Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries);
        for (var i = 0; i < parts.Length; i++)
        {
            var p = parts[i];
            if (p.Equals("OneDrive", StringComparison.OrdinalIgnoreCase) ||
                p.StartsWith("OneDrive - ", StringComparison.OrdinalIgnoreCase))
            {
                var prefix = string.Join(Path.DirectorySeparatorChar, parts.Take(i + 1));
                if (full.StartsWith(@"\\", StringComparison.Ordinal)) prefix = @"\\" + prefix;
                return prefix;
            }
        }
        return null;
    }

    private static IEnumerable<string> KnownRoots()
    {
        var roots = new List<string>();
        foreach (var name in new[] { "OneDrive", "OneDriveConsumer", "OneDriveCommercial" })
        {
            var v = Environment.GetEnvironmentVariable(name);
            if (!string.IsNullOrWhiteSpace(v)) roots.Add(v);
        }

        try
        {
            using var accounts = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\OneDrive\Accounts");
            if (accounts != null)
            {
                foreach (var sub in accounts.GetSubKeyNames())
                {
                    using var key = accounts.OpenSubKey(sub);
                    if (key?.GetValue("UserFolder") is string folder && !string.IsNullOrWhiteSpace(folder))
                        roots.Add(folder);
                }
            }
        }
        catch { /* no registry access (e.g. Wine): the env vars and fallback still apply */ }

        return roots;
    }

    private static bool IsSameOrInside(string full, string root)
    {
        string r;
        try { r = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar); }
        catch { return false; }
        if (r.Length == 0) return false;
        return full.Equals(r, StringComparison.OrdinalIgnoreCase) ||
               full.StartsWith(r + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    public static string Message(string exeDir, string oneDriveRoot) =>
        $"dqxclarity is inside a folder synced by OneDrive:\n\n{exeDir}\n\n" +
        $"(OneDrive folder: {oneDriveRoot})\n\n" +
        "dqxclarity historically has had issues running from any OneDrive directories. " +
        "Please move it to a different, non-OneDrive directory before launching it. (e.g. C:\\dqxclarity)";
}
