using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using Avalonia;
using Avalonia.Win32;
using DqxClarity.Services;

namespace DqxClarity;

internal sealed class Program
{
    [DllImport("user32.dll")]   private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")]   private static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("shell32.dll")]  private static extern int SetCurrentProcessExplicitAppUserModelID([MarshalAs(UnmanagedType.LPWStr)] string appId);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);

    private const uint MB_OK_ICONERROR = 0x00000010;

    private const int SW_RESTORE = 9;

    [STAThread]
    public static void Main(string[] args)
    {
        var bak = (Environment.ProcessPath ?? "") + ".bak";
        if (File.Exists(bak))
            for (int i = 0; i < 5; i++)
            {
                try { File.Delete(bak); break; }
                catch { Thread.Sleep(200); }
            }

        // Refuse to start from a OneDrive-synced folder -- see OneDriveCheck.
        // Checked before anything (Avalonia, the database, logs) touches the
        // folder. A plain message box, since the UI isn't up yet.
        var exeDir = Path.GetDirectoryName(Environment.ProcessPath ?? "") ?? "";
        if (exeDir.Length > 0 && OneDriveCheck.FindContainingOneDrive(exeDir) is { } oneDrive)
        {
            MessageBoxW(IntPtr.Zero, OneDriveCheck.Message(exeDir, oneDrive), "dqxclarity", MB_OK_ICONERROR);
            return;
        }

        SetCurrentProcessExplicitAppUserModelID("dqxclarity.launcher");

        // Single-instance guard
        using var mutex = new Mutex(true, "DqxClarityLauncher-{A3F2C1D0-4B5E-4F6A-8C7D-9E0B1A2C3D4E}", out var isNew);
        if (!isNew)
        {
            BringExistingInstanceToFront();
            return;
        }

        BuildAvaloniaApp(args).StartWithClassicDesktopLifetime(args);
    }

    private static void BringExistingInstanceToFront()
    {
        var current  = Process.GetCurrentProcess();
        var existing = Process.GetProcessesByName(current.ProcessName)
            .FirstOrDefault(p => p.Id != current.Id && p.MainWindowHandle != IntPtr.Zero);
        if (existing == null) return;

        var hwnd = existing.MainWindowHandle;
        ShowWindow(hwnd, SW_RESTORE);      // un-minimise if minimised
        SetForegroundWindow(hwnd);         // bring to front / activate
    }

    public static AppBuilder BuildAvaloniaApp(string[] args) =>
        AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .With(new Win32PlatformOptions
            {
                // Software rendering avoids DirectComposition/GPU issues in Wine/Proton
                RenderingMode = [Win32RenderingMode.Software]
            })
            .UseSkia()
            .LogToTrace();
}
