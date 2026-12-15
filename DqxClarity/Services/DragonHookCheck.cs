using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

namespace DqxClarity.Services;

// Checks, once the game is running, that DragonHook (the game folder's
// version.dll) actually loaded, and if not, says why.
//
// DragonHook gets into the game by being named version.dll: Windows loads the
// game folder's copy because the game asks for "version.dll". But if something
// has already loaded Windows' own version.dll into the game first, the game
// gets that one and DragonHook is skipped -- menus and other client text stay
// Japanese, with no error anywhere. The usual cause is a Windows compatibility
// setting on DQXGame.exe: compatibility settings make Windows load extra DLLs
// into the game at start-up, and those load the system's version.dll. That
// includes "Disable fullscreen optimizations", and shims Windows adds by itself
// after a crash (e.g. $ IgnoreFreeLibrary<NvTelemetryAPI32.dll>, after GeForce
// Experience's overlay crashed the game).
//
// When DragonHook is installed (a version.dll in the game folder) and the game
// has only Windows' copy loaded, the log gets a warning listing the
// compatibility settings found for DQXGame.exe, for this user and for all
// users (HKCU / HKLM ...\AppCompatFlags\Layers).
internal static class DragonHookCheck
{
    private const string LayersKey = @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers";

    // Lines for the log when DragonHook didn't load, or null when it did, isn't
    // installed, or it can't be told. Waits a little for the game's start-up
    // to finish loading its DLLs.
    public static async Task<string[]?> CheckAsync(int pid)
    {
        for (var attempt = 0; attempt < 10; attempt++)
        {
            var result = CheckOnce(pid);
            if (result.Decided) return result.Warning;
            await Task.Delay(500).ConfigureAwait(false);
        }
        return null;
    }

    private static (bool Decided, string[]? Warning) CheckOnce(int pid)
    {
        var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, false, (uint)pid);
        if (h == IntPtr.Zero) return (true, null);
        try
        {
            var exe = ProcessImagePath(h);
            if (exe == null) return (true, null);
            var proxy = Path.Combine(Path.GetDirectoryName(exe) ?? "", "version.dll");
            if (!File.Exists(proxy)) return (true, null);            // DragonHook not installed

            var loaded = ModulePaths(h, "version.dll");
            if (loaded.Count == 0) return (false, null);             // still starting up
            if (loaded.Any(p => SamePath(p, proxy))) return (true, null);  // DragonHook is in

            return (true, Warning(exe, loaded[0], CompatFlags(exe)));
        }
        finally { CloseHandle(h); }
    }

    internal static string[] Warning(string exe, string loadedPath, IReadOnlyList<(string Scope, string Flags)> flags)
    {
        var lines = new List<string>
        {
            "DragonHook didn't load, so menus and other game text won't be translated: the game is using " +
            $"Windows' own version.dll ({loadedPath}) instead of the one in its folder.",
        };
        var settings = flags.SelectMany(f => Describe(f.Flags).Select(name => (f.Scope, Name: name))).ToList();
        if (settings.Count == 0)
        {
            lines.Add("No Windows compatibility settings were found for DQXGame.exe, so another program is " +
                      "probably loading version.dll into the game first.");
            return lines.ToArray();
        }
        lines.Add("This is usually caused by Windows compatibility settings on DQXGame.exe. Found:");
        foreach (var (scope, name) in settings)
            lines.Add($"  - {name} ({scope})");
        lines.Add("Untick these on DQXGame.exe's Properties > Compatibility tab (including \"Change settings " +
                  "for all users\"). Entries added by Windows itself can only be removed in the registry, under " +
                  $"HKEY_CURRENT_USER (or HKEY_LOCAL_MACHINE)\\{LayersKey}, value \"{exe}\".");
        if (flags.Any(f => f.Flags.Contains("NvTelemetry", StringComparison.OrdinalIgnoreCase)))
            lines.Add("The NvTelemetryAPI32.dll entry was added after GeForce Experience's in-game overlay crashed " +
                      "the game: turn that overlay off (or switch to the NVIDIA app) before removing it, or the crash " +
                      "comes back.");
        return lines.ToArray();
    }

    // The compatibility settings recorded for this exe: (who they apply to, the raw value).
    internal static IReadOnlyList<(string Scope, string Flags)> CompatFlags(string exePath)
    {
        var found = new List<(string, string)>();
        foreach (var (hive, scope) in new[] { (RegistryHive.CurrentUser, "this user"), (RegistryHive.LocalMachine, "all users") })
        {
            try
            {
                using var root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
                using var key = root.OpenSubKey(LayersKey);
                if (key == null) continue;
                foreach (var name in key.GetValueNames())
                    if (SamePath(name, exePath) && key.GetValue(name) is string value && value.Trim().Length > 0)
                        found.Add((scope, value.Trim()));
            }
            catch { /* unreadable: nothing to report from there */ }
        }
        return found;
    }

    // A Layers value ("~ DISABLEDXMAXIMIZEDWINDOWEDMODE RUNASADMIN", "$ IgnoreFreeLibrary<x.dll>")
    // as the settings a user would recognise. "Run as administrator" is left
    // out: it only changes the game's privileges, doesn't load anything into it,
    // and so can't be what kept DragonHook from loading.
    internal static IEnumerable<string> Describe(string value)
    {
        foreach (var token in value.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            if (token is "~" or "$") continue;
            var t = token.ToUpperInvariant();
            if (t == "DISABLEDXMAXIMIZEDWINDOWEDMODE") yield return "Disable fullscreen optimizations";
            else if (t == "RUNASADMIN") continue;
            else if (t is "HIGHDPIAWARE" or "DPIUNAWARE" or "GDIDPISCALING") yield return $"High DPI setting ({token})";
            else if (t.StartsWith("WIN") || t.StartsWith("VISTA") || t.StartsWith("NT4") || t.StartsWith("WINXP"))
                yield return $"Compatibility mode ({token})";
            else if (t is "256COLOR" or "16BITCOLOR" or "640X480") yield return $"Reduced colour/resolution mode ({token})";
            else if (token.Contains('<')) yield return $"Fix added by Windows after a crash: {token}";
            else yield return token;
        }
    }

    private static bool SamePath(string a, string b)
    {
        try { return string.Equals(Path.GetFullPath(a), Path.GetFullPath(b), StringComparison.OrdinalIgnoreCase); }
        catch { return string.Equals(a, b, StringComparison.OrdinalIgnoreCase); }
    }

    // ---- process inspection ----------------------------------------------------------

    private static string? ProcessImagePath(IntPtr h)
    {
        var sb = new StringBuilder(1024);
        var size = (uint)sb.Capacity;
        return QueryFullProcessImageNameW(h, 0, sb, ref size) ? sb.ToString() : null;
    }

    // Full paths of the game's 32-bit modules with this file name.
    private static List<string> ModulePaths(IntPtr h, string name)
    {
        const uint LIST_MODULES_32BIT = 0x01;
        var result = new List<string>();
        K32EnumProcessModulesEx(h, null, 0, out var needed, LIST_MODULES_32BIT);
        if (needed == 0) return result;
        var mods = new IntPtr[needed / (uint)IntPtr.Size];
        if (!K32EnumProcessModulesEx(h, mods, needed, out _, LIST_MODULES_32BIT)) return result;
        var sb = new StringBuilder(1024);
        foreach (var mod in mods)
        {
            sb.Clear();
            if (K32GetModuleFileNameExW(h, mod, sb, (uint)sb.Capacity) > 0 &&
                Path.GetFileName(sb.ToString()).Equals(name, StringComparison.OrdinalIgnoreCase))
                result.Add(sb.ToString());
        }
        return result;
    }

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint PROCESS_VM_READ = 0x0010;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inheritHandle, uint pid);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(IntPtr h, uint flags, StringBuilder name, ref uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool K32EnumProcessModulesEx(IntPtr h, IntPtr[]? modules, uint cb, out uint needed, uint filter);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern uint K32GetModuleFileNameExW(IntPtr h, IntPtr module, StringBuilder name, uint size);
}
