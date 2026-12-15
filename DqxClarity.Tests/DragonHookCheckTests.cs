using DqxClarity.Services;
using Xunit;

namespace DqxClarity.Tests;

// DragonHookCheck's report: Windows compatibility settings named the way the
// Compatibility tab names them, and the warning built from them.
public class DragonHookCheckTests
{
    [Fact]
    public void CompatibilitySettingsAreNamed()
    {
        Assert.Equal(
            new[] { "Disable fullscreen optimizations", "Compatibility mode (WIN7RTM)" },
            DragonHookCheck.Describe("~ DISABLEDXMAXIMIZEDWINDOWEDMODE RUNASADMIN WIN7RTM"));
        Assert.Equal(
            new[] { "Fix added by Windows after a crash: IgnoreFreeLibrary<NvTelemetryAPI32.dll>" },
            DragonHookCheck.Describe("$ IgnoreFreeLibrary<NvTelemetryAPI32.dll>"));
    }

    [Fact]
    public void WarningListsTheSettingsAndTheNvidiaNote()
    {
        var lines = DragonHookCheck.Warning(@"D:\Games\DQX\Game\DQXGame.exe", @"C:\Windows\SysWOW64\version.dll",
            new[] { ("this user", "~ DISABLEDXMAXIMIZEDWINDOWEDMODE"), ("this user", "$ IgnoreFreeLibrary<NvTelemetryAPI32.dll>") });

        Assert.Contains(@"C:\Windows\SysWOW64\version.dll", lines[0]);
        Assert.Contains("  - Disable fullscreen optimizations (this user)", lines);
        Assert.Contains(lines, l => l.StartsWith("  - Fix added by Windows after a crash"));
        Assert.Contains(lines, l => l.Contains("GeForce Experience"));
    }

    [Fact]
    public void RunAsAdministratorAloneCountsAsNoSettings()
    {
        // Run as administrator can't block DragonHook, so it isn't listed --
        // and with nothing else set, the warning says no settings were found.
        Assert.Empty(DragonHookCheck.Describe("~ RUNASADMIN"));
        var lines = DragonHookCheck.Warning(@"D:\DQXGame.exe", @"C:\Windows\SysWOW64\version.dll",
            new[] { ("this user", "~ RUNASADMIN") });
        Assert.Contains("No Windows compatibility settings", lines[1]);
    }

    [Fact]
    public void WarningWithoutSettingsSaysSo()
    {
        var lines = DragonHookCheck.Warning(@"D:\DQXGame.exe", @"C:\Windows\SysWOW64\version.dll",
            Array.Empty<(string, string)>());
        Assert.Equal(2, lines.Length);
        Assert.Contains("No Windows compatibility settings", lines[1]);
    }
}
