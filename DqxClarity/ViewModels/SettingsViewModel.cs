using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Text.Encodings.Web;
using System.Text.Json;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using DqxClarity.Models;
using DqxClarity.Services;
using DqxClarity.Services.Auth;

namespace DqxClarity.ViewModels;

public partial class SettingsViewModel : ObservableObject
{
    private readonly ConfigService   _cfg;
    private readonly PatchService    _patch;
    private readonly DatabaseService _db;
    private readonly ValidateService _validate;
    private readonly LanguagePackService _languagePacks;
    private readonly string          _saveFolderPath;
    private UpdateService?           _updateSvc;
    public Text2ClipboardViewModel Text2Clipboard { get; }

    public event Action<List<string>>? RunRequested; // args list
    public event Action<string>? OpenUrl;
    public event Func<string, string, Task>? ShowInfoRequested;
    public event Func<string, string, Task<bool>>? ShowConfirmRequested;

    /// <summary>Invoked to let the view show a file picker; returns the chosen .zip path or null.</summary>
    public event Func<Task<string?>>? PickZipFileRequested;

    /// <summary>Invoked to let the view show a save-file picker for a .clpk; returns the chosen path or null.</summary>
    public event Func<string, Task<string?>>? SaveClpkFileRequested;

    // Set by MainViewModel when [launcher] usenativetranslation=True so the
    // direct-login launch path injects clarityhook.dll into DQXGame.exe.
    public Action<IntPtr>? PostInjectCallback { get; set; }

    // ── Launcher settings ────────────────────────────────────────────────────
    [ObservableProperty] private bool _nameplatesPlayer;
    [ObservableProperty] private bool _nameplatesNpc;
    [ObservableProperty] private bool _nameplatesMonster;
    [ObservableProperty] private bool _debugLogging;
    [ObservableProperty] private bool _communityLogging;

    // ── Language Packs ────────────────────────────────────────────────────
    // version.dll (the in-game loader, aka "DragonHook") is added/removed on demand via the
    // Install/Remove buttons; its presence on disk — not a persisted flag — is the source of
    // truth for "support installed".
    [ObservableProperty] private bool   _languagePackSupportInstalled;
    [ObservableProperty] private bool   _languagePacksLoading;
    [ObservableProperty] private string _languagePackStatus = "";
    [ObservableProperty] private bool   _languagePackStatusIsError;
    public ObservableCollection<LanguagePack> LanguagePacks { get; } = [];
    public ObservableCollection<LanguagePackCatalogEntry> AvailablePacks { get; } = [];
    private readonly HashSet<string> _savedActiveLanguagePacks = new(StringComparer.OrdinalIgnoreCase);
    private bool _languagePacksScanned;
    private bool _languagePackFirstRunChecked;

    // ── Build language pack (CLPK) tool ───────────────────────────────────
    [ObservableProperty] private string _clpkInputZipPath = "";
    [ObservableProperty] private string _clpkAuthor = "";
    [ObservableProperty] private string _clpkLanguage = "en";
    [ObservableProperty] private string _clpkDownloadUrl = "";
    // Optional text settings stamped into the header (see ClpkTextOptions). The two
    // numbers are text boxes so "blank" can mean "use the default".
    [ObservableProperty] private bool   _clpkDisableTextNormalization;
    [ObservableProperty] private string _clpkMaxCharsPerLine = "";
    [ObservableProperty] private string _clpkMaxLinesPerBox = "";
    // GitHub repo to use instead of dqx-custom-translations. Blank = the default.
    [ObservableProperty] private string _clpkCustomTranslationsUrl = "";
    // Whether the "Additional Plugin Options" above are shown. View-only; not saved.
    [ObservableProperty] private bool   _showClpkPluginOptions;
    [ObservableProperty] private string _clpkBuildStatus = "";
    [ObservableProperty] private bool   _clpkBuildStatusIsError;

    private void SetClpkBuildStatus(string message, bool isError = false)
    {
        ClpkBuildStatus = message;
        ClpkBuildStatusIsError = isError;
    }

    [RelayCommand]
    private async Task PickClpkInput()
    {
        if (PickZipFileRequested == null) return;
        var path = await PickZipFileRequested.Invoke();
        if (string.IsNullOrWhiteSpace(path)) return;
        ClpkInputZipPath = path;
    }

    // Blank (or only spaces) -> true with null. A whole number the check accepts
    // -> true with that number. Anything else -> false.
    private static bool TryParseOptionalNumber(string? text, Func<int, bool> isValid, out int? value)
    {
        value = null;
        if (string.IsNullOrWhiteSpace(text)) return true;
        if (!int.TryParse(text.Trim(), System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out var n) || !isValid(n))
            return false;
        value = n;
        return true;
    }

    [RelayCommand]
    private async Task BuildClpk()
    {
        if (string.IsNullOrWhiteSpace(ClpkInputZipPath))
        {
            SetClpkBuildStatus("Choose an input .zip first.", true);
            return;
        }
        if (SaveClpkFileRequested == null) return;

        // Blank = leave it out of the pack (dqxclarity then uses the default).
        if (!TryParseOptionalNumber(ClpkMaxCharsPerLine, ClpkTextOptions.IsValidCharsPerLine, out var maxChars))
        {
            SetClpkBuildStatus(
                $"Max characters per line must be a whole number from {ClpkTextOptions.MinCharsPerLine} to " +
                $"{ClpkTextOptions.MaxCharsPerLineLimit}, or blank for the default ({ClpkTextOptions.DefaultMaxCharsPerLine}).", true);
            return;
        }
        if (!TryParseOptionalNumber(ClpkMaxLinesPerBox, ClpkTextOptions.IsValidLinesPerBox, out var maxLines))
        {
            SetClpkBuildStatus(
                $"Max lines per dialogue box must be a whole number from {ClpkTextOptions.MinLinesPerBox} to " +
                $"{ClpkTextOptions.MaxLinesPerBoxLimit}, or blank for the default ({ClpkTextOptions.DefaultMaxLinesPerBox}).", true);
            return;
        }

        if (!string.IsNullOrWhiteSpace(ClpkCustomTranslationsUrl)
            && !Updates.TranslationConstants.TryGetCustomTranslationsZipUrl(ClpkCustomTranslationsUrl, out _))
        {
            SetClpkBuildStatus(
                "Custom translations URL must be a GitHub repo link, like https://github.com/<organization>/<repo>, " +
                "a direct https link to a .zip file, or blank for the default (dqx-custom-translations).", true);
            return;
        }

        try
        {
            var suggested = Path.GetFileNameWithoutExtension(ClpkInputZipPath) + ".clpk";
            var outputPath = await SaveClpkFileRequested.Invoke(suggested);
            if (string.IsNullOrWhiteSpace(outputPath)) return;

            SetClpkBuildStatus("Building...");
            await _languagePacks.BuildClpkAsync(ClpkInputZipPath, outputPath,
                ClpkAuthor, ClpkLanguage, ClpkDownloadUrl,
                ClpkDisableTextNormalization, maxChars, maxLines, ClpkCustomTranslationsUrl);
            SetClpkBuildStatus($"Built {Path.GetFileName(outputPath)}.");
        }
        catch (Exception ex)
        {
            SetClpkBuildStatus($"Build failed: {ex.Message}", true);
        }
    }

    // version.dll add/remove lives in the Game → Install "Patch" fieldset alongside the launcher/config
    // patches, so it shares the Patching flag and PatchStatus surface (see RunPatch).
    public bool CanInstallSupport => DqxDirValid && !LanguagePackSupportInstalled && !Patching;
    public bool CanRemoveSupport  => DqxDirValid &&  LanguagePackSupportInstalled && !Patching;

    partial void OnLanguagePackSupportInstalledChanged(bool value)
    {
        OnPropertyChanged(nameof(CanInstallSupport));
        OnPropertyChanged(nameof(CanRemoveSupport));
    }

    private void RefreshLanguagePackSupportInstalled() =>
        LanguagePackSupportInstalled = DqxDirValid && _languagePacks.IsSupportInstalled(DqxDir);

    [RelayCommand]
    private Task InstallLanguagePackSupport() => RunPatch(async installDir =>
    {
        var fileNames = GetActiveLanguagePackFileNames();
        await Task.Run(() =>
        {
            _languagePacks.EnableSupport(installDir);
            _languagePacks.RebuildGameModsFromActive(installDir, fileNames);
        });
        LanguagePackSupportInstalled = true;
    });

    [RelayCommand]
    private Task RemoveLanguagePackSupport() => RunPatch(async installDir =>
    {
        await Task.Run(() => _languagePacks.DisableSupport(installDir));
        LanguagePackSupportInstalled = false;
    });

    [ObservableProperty] private bool _automaticUpdates;

    partial void OnAutomaticUpdatesChanged(bool value)
    {
        try { _cfg.SaveAutomaticLanguagePackUpdates(value); } catch { }
    }

    // dqxclarity itself (not language packs): check for a new release on every
    // launch and install it without asking. Saved immediately, like
    // AutomaticUpdates, since it's read at the next launch whether or not the
    // user clicks Run in between. See MainViewModel's startup.
    [ObservableProperty] private bool _autoUpdateOnLaunch;

    partial void OnAutoUpdateOnLaunchChanged(bool value)
    {
        try { _cfg.SaveAutoUpdateOnLaunch(value); } catch { }
    }

    /// <summary>
    /// Run on startup (fire-and-forget). When automatic updates are enabled, checks every pack with
    /// a download URL and silently downloads + applies any that changed (sha-verified), re-extracting
    /// active packs into Game\mods. Never throws; offline/placeholder URLs simply no-op.
    /// </summary>
    public async Task RunAutomaticUpdatesIfEnabledAsync()
    {
        if (!AutomaticUpdates) return;

        try
        {
            if (!_languagePacksScanned)
                await ScanLanguagePacks();

            var updatedAnyActive = false;
            foreach (var pack in LanguagePacks.Where(p => p.CanActivate && !string.IsNullOrWhiteSpace(p.DownloadUrl)).ToList())
            {
                try
                {
                    var check = await _languagePacks.CheckForUpdateAsync(pack);
                    if (!check.UpdateAvailable) continue;

                    await _languagePacks.ApplyUpdateAsync(pack, check.DownloadedBytes);
                    if (pack.IsActive) updatedAnyActive = true;
                }
                catch { /* one pack failing must not stop the rest */ }
            }

            // Reflect new versions/metadata in the list.
            await ScanLanguagePacks();

            // Re-extract into Game\mods if an active pack changed and support is installed.
            // Not while the game is running: it holds some of those files open, so the
            // rebuild would delete part of Game\mods and then fail -- the Run check
            // (EnsureGameModsFolderComplete) applies the update at the next Run instead.
            if (updatedAnyActive && LanguagePackSupportInstalled && DqxDirValid && !IsDqxRunning())
            {
                var activePacks = LanguagePacks.Where(m => m.IsActive && m.CanActivate).ToList();
                if (activePacks.Count > 0)
                {
                    try
                    {
                        var count = await Task.Run(() => _languagePacks.RebuildGameModsFolder(DqxDir, activePacks));
                        SetLanguagePackStatus($"Automatic update applied. Game\\mods rebuilt: {activePacks.Count} pack(s), {count} file(s).");
                    }
                    catch (Exception ex) { SetLanguagePackStatus(ex.Message, true); }
                }
            }
        }
        catch { /* never let startup auto-update throw */ }
    }

    // ── Translation ───────────────────────────────────────────────────────
    public record TranslateServiceOption(string Value, string Display);

    public static IReadOnlyList<TranslateServiceOption> TranslateServiceOptions { get; } =
    [
        // disable translation entirely
        new("none",             "None"),
        // key-based (alphabetical)
        new("chatgpt",          "ChatGPT"),
        new("deepl",            "DeepL"),
        new("google",           "Google Translate"),
        new("libretranslate",   "LibreTranslate"),
        new("ollama",           "Ollama"),
        new("openaicompat",     "OpenAI-compatible (custom URL)"),
        // free (alphabetical)
        new("googlefree",       "Google Translate Mobile (free)"),
        new("googletranslatepa","Google Translate API (free)"),
        new("yandex",           "Yandex (free)"),
    ];

    [ObservableProperty] private TranslateServiceOption? _selectedTranslateService;
    [ObservableProperty] private string _translateKey      = "";
    [ObservableProperty] private string _chatGptModel     = "gpt-4o-mini";
    [ObservableProperty] private string _ollamaUrl         = "http://localhost:11434";
    [ObservableProperty] private string _ollamaModel       = "llama3";
    [ObservableProperty] private string _openAiCompatUrl   = "http://localhost:8080/v1";
    [ObservableProperty] private string _openAiCompatModel = "";
    [ObservableProperty] private string _openAiCompatKey   = "";
    [ObservableProperty] private string _openAiCompatPrompt = "";
    [ObservableProperty] private bool   _openAiCompatBatch;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(OpenAiCompatParamsError))]
    private string _openAiCompatParams = "";

    // Shown under the model parameters box while what's typed isn't a JSON object.
    public string OpenAiCompatParamsError
    {
        get
        {
            if (!ShowOpenAiCompatFields) return "";
            return ParamsError(OpenAiCompatParams);
        }
    }

    [ObservableProperty] private bool   _logTranslations;
    [ObservableProperty] private string _ollamaPrompt = "";
    [ObservableProperty] private bool   _ollamaBatch;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(OllamaParamsError))]
    private string _ollamaParams = "";

    // Same, for the Ollama model parameters box.
    public string OllamaParamsError => ShowOllamaFields ? ParamsError(OllamaParams) : "";

    private static string ParamsError(string text)
    {
        DqxClarity.Translation.Backends.LlmShared.ParseParams(text, out var error);
        return error == null ? "" : char.ToUpperInvariant(error[0]) + error[1..] + ".";
    }
    [ObservableProperty] private string _libreTranslateUrl = "https://libretranslate.com";
    [ObservableProperty] private bool   _useCommunityApi;
    [ObservableProperty] private string _communityApiKey   = "";

    public bool ShowKeyField =>
        SelectedTranslateService?.Value is "deepl" or "google" or "chatgpt" or "libretranslate";

    public bool ShowOllamaFields =>
        SelectedTranslateService?.Value == "ollama";

    public bool ShowOpenAiCompatFields =>
        SelectedTranslateService?.Value == "openaicompat";

    public bool ShowChatGptModel =>
        SelectedTranslateService?.Value == "chatgpt";

    public bool ShowLibreTranslateUrl =>
        SelectedTranslateService?.Value == "libretranslate";

    public bool IsFreeService =>
        SelectedTranslateService?.Value is "googlefree" or "googletranslatepa" or "yandex";

    public bool IsNoneService =>
        SelectedTranslateService?.Value == "none";

    public bool ShowValidateButton =>
        SelectedTranslateService?.Value is "deepl" or "google";

    partial void OnSelectedTranslateServiceChanged(TranslateServiceOption? value)
    {
        OnPropertyChanged(nameof(ShowKeyField));
        OnPropertyChanged(nameof(ShowOllamaFields));
        OnPropertyChanged(nameof(ShowOpenAiCompatFields));
        OnPropertyChanged(nameof(OpenAiCompatParamsError));
        OnPropertyChanged(nameof(OllamaParamsError));
        OnPropertyChanged(nameof(ShowChatGptModel));
        OnPropertyChanged(nameof(ShowLibreTranslateUrl));
        OnPropertyChanged(nameof(IsFreeService));
        OnPropertyChanged(nameof(IsNoneService));
        OnPropertyChanged(nameof(ShowValidateButton));
        OnPropertyChanged(nameof(CanValidate));
    }

    // ── Theme ─────────────────────────────────────────────────────────────
    [ObservableProperty] private string  _selectedTheme = "rosie";
    [ObservableProperty] private Bitmap? _characterImage;

    partial void OnSelectedThemeChanged(string value)
    {
        ThemeService.Apply(value);
        CharacterImage = LoadCharacterImage(value);
        try { _cfg.SaveTheme(value); } catch { }
    }

    private static Bitmap? LoadCharacterImage(string theme)
    {
        try
        {
            var uri = new Uri(ThemeService.GetCharacterImageUri(theme));
            return new Bitmap(AssetLoader.Open(uri));
        }
        catch { return null; }
    }

    // ── Game tab ──────────────────────────────────────────────────────────
    [ObservableProperty] private string _dqxDir = "";
    [NotifyPropertyChangedFor(nameof(CanInstallSupport))]
    [NotifyPropertyChangedFor(nameof(CanRemoveSupport))]
    [ObservableProperty] private bool   _dqxDirValid;
    [ObservableProperty] private string _dqxDirError = "";
    [ObservableProperty] private bool   _simultaneousLaunch;
    [ObservableProperty] private bool   _directLogin;
    [ObservableProperty] private string _gameSubTab = "install";

    partial void OnDqxDirValidChanged(bool value)
    {
        if (!value && GameSubTab == "launch")
            GameSubTab = "install";
    }

    partial void OnSimultaneousLaunchChanged(bool value)
    {
        if (value && DirectLogin) DirectLogin = false;
    }

    partial void OnDirectLoginChanged(bool value)
    {
        if (value && SimultaneousLaunch) SimultaneousLaunch = false;
        try { _cfg.SaveDirectLogin(value); } catch { }
    }

    [RelayCommand]
    private void ActivateGameSubTab(string subTab) => GameSubTab = subTab;

    // ── Accounts ──────────────────────────────────────────────────────────
    private DqxAuthService? _addAccountAuth;

    public ObservableCollection<Models.SavedPlayer> Accounts { get; } = [];
    [ObservableProperty] private Models.SavedPlayer? _selectedAccount;
    [ObservableProperty] private bool   _showAddAccountForm;
    [ObservableProperty] private string _newAccountUsername  = "";
    [ObservableProperty] private string _newAccountPassword  = "";
    [ObservableProperty] private bool   _newAccountNeedsOtp;
    [ObservableProperty] private string _newAccountOtp       = "";
    [ObservableProperty] private bool   _addingAccount;
    [ObservableProperty] private string _addAccountError     = "";

    public event Func<Task<string?>>? ShowOtpDialogRequested;

    public bool CanDeleteSelectedAccount => SelectedAccount != null && !SelectedAccount.IsTrialAccount;

    private async Task LoadTrialAccountAsync(int savedAccountNumber)
    {
        var info = await PlayerListReader.ReadTrialInfoAsync(_saveFolderPath);
        if (info == null) return;

        await Avalonia.Threading.Dispatcher.UIThread.InvokeAsync(() =>
        {
            var trial = new Models.SavedPlayer { Number = 0, IsTrialAccount = true };
            Accounts.Add(trial);
            if (savedAccountNumber == 0 || SelectedAccount == null)
                SelectedAccount = trial;
        });
    }

    public bool IsTrialAccountSelected => SelectedAccount?.IsTrialAccount == true;

    partial void OnSelectedAccountChanged(Models.SavedPlayer? value)
    {
        try { _cfg.SaveDirectLoginAccountNumber(value?.Number ?? 0); } catch { }
        OnPropertyChanged(nameof(CanDeleteSelectedAccount));
        OnPropertyChanged(nameof(IsTrialAccountSelected));
    }

    [RelayCommand]
    private void ToggleAddAccountForm()
    {
        ShowAddAccountForm = !ShowAddAccountForm;
        NewAccountUsername = "";
        NewAccountPassword = "";
        NewAccountNeedsOtp = false;
        NewAccountOtp      = "";
        AddAccountError    = "";
        _addAccountAuth    = null;
    }

    [RelayCommand]
    private void CancelAddAccount()
    {
        ShowAddAccountForm = false;
        NewAccountUsername = "";
        NewAccountPassword = "";
        NewAccountNeedsOtp = false;
        NewAccountOtp      = "";
        AddAccountError    = "";
        _addAccountAuth    = null;
    }

    [RelayCommand]
    private async Task SubmitNewAccount()
    {
        if (string.IsNullOrWhiteSpace(NewAccountUsername) || string.IsNullOrWhiteSpace(NewAccountPassword))
        {
            AddAccountError = "Username and password are required.";
            return;
        }

        AddAccountError = "";
        AddingAccount   = true;

        _addAccountAuth = new DqxAuthService();
        var r1 = await _addAccountAuth.BeginNewLoginAsync();
        if (r1.Status == AuthStatus.Error)
        {
            AddAccountError = r1.ErrorMessage ?? "Failed to connect to login server.";
            AddingAccount   = false;
            return;
        }

        var r2 = await _addAccountAuth.SubmitCredentialsAsync(NewAccountUsername, NewAccountPassword);

        if (r2.Status == AuthStatus.NeedsOtp)
        {
            NewAccountNeedsOtp = true;
            AddingAccount      = false;
            return;
        }

        FinishAddAccount(r2);
    }

    [RelayCommand]
    private async Task SubmitNewAccountOtp()
    {
        if (_addAccountAuth == null) return;
        AddAccountError = "";
        AddingAccount   = true;
        var r = await _addAccountAuth.SubmitOtpAsync(NewAccountOtp);
        FinishAddAccount(r);
    }

    private void FinishAddAccount(AuthResult result)
    {
        if (result.Status != AuthStatus.Success)
        {
            AddAccountError = result.ErrorMessage ?? "Login failed. Check your credentials.";
            AddingAccount   = false;
            return;
        }

        var nextNumber = _cfg.NextPlayerNumber(Accounts.ToList());
        if (nextNumber == null)
        {
            AddAccountError = "All 4 character slots are already in use.";
            AddingAccount   = false;
            return;
        }

        var player = new Models.SavedPlayer
        {
            Number   = nextNumber.Value,
            Username = NewAccountUsername,
            Password = NewAccountPassword,
        };

        _cfg.SavePlayer(player);

        Accounts.Add(player);
        SelectedAccount    = player;
        ShowAddAccountForm = false;
        NewAccountUsername = "";
        NewAccountPassword = "";
        NewAccountNeedsOtp = false;
        NewAccountOtp      = "";
        AddAccountError    = "";
        AddingAccount      = false;
        _addAccountAuth    = null;
    }

    [RelayCommand]
    private async Task DeleteAccount()
    {
        if (SelectedAccount == null) return;

        if (ShowConfirmRequested != null)
        {
            var confirmed = await ShowConfirmRequested(
                "Remove account",
                $"Remove \"{SelectedAccount.Username}\" from the account list?");
            if (!confirmed) return;
        }

        _cfg.RemovePlayer(SelectedAccount.Number);
        Accounts.Remove(SelectedAccount);
        SelectedAccount = Accounts.FirstOrDefault();
    }

    [NotifyPropertyChangedFor(nameof(CanInstallSupport))]
    [NotifyPropertyChangedFor(nameof(CanRemoveSupport))]
    [ObservableProperty] private bool   _patching;
    [ObservableProperty] private string _patchStatus = "";
    [ObservableProperty] private bool   _patchIsError;
    [ObservableProperty] private long   _patchDownloaded;
    [ObservableProperty] private long   _patchTotal;

    // ── Maintenance ───────────────────────────────────────────────────────
    private readonly MaintenanceService _maintenance;
    [ObservableProperty] private bool             _checkingMaintenance    = true;
    [ObservableProperty] private bool             _refreshOnCooldown;
    [ObservableProperty] private string           _refreshCountdownText   = "";
    [ObservableProperty] private MaintenanceState _serverState            = MaintenanceState.Unknown;
    [ObservableProperty] private string           _serverMessage          = "";

    public bool ServerIsUp      => !CheckingMaintenance && ServerState == MaintenanceState.Up;
    public bool ServerIsDown    => !CheckingMaintenance && ServerState == MaintenanceState.Down;
    public bool ServerIsUnknown => !CheckingMaintenance && ServerState == MaintenanceState.Unknown;

    partial void OnCheckingMaintenanceChanged(bool value)
    {
        OnPropertyChanged(nameof(ServerIsUp));
        OnPropertyChanged(nameof(ServerIsDown));
        OnPropertyChanged(nameof(ServerIsUnknown));
        CheckMaintenanceCommand.NotifyCanExecuteChanged();
    }

    partial void OnRefreshOnCooldownChanged(bool value) =>
        CheckMaintenanceCommand.NotifyCanExecuteChanged();

    partial void OnServerStateChanged(MaintenanceState value)
    {
        OnPropertyChanged(nameof(ServerIsUp));
        OnPropertyChanged(nameof(ServerIsDown));
        OnPropertyChanged(nameof(ServerIsUnknown));
    }

    private bool CanCheckMaintenance() => !CheckingMaintenance && !RefreshOnCooldown;

    private async Task FetchMaintenanceStatus()
    {
        CheckingMaintenance = true;
        var (state, message) = await _maintenance.CheckAsync();
        ServerState         = state;
        ServerMessage       = message ?? "";
        CheckingMaintenance = false;
    }

    private async Task RunRefreshCooldown()
    {
        RefreshOnCooldown = true;
        for (var i = 10; i > 0; i--)
        {
            RefreshCountdownText = $"({i})";
            await Task.Delay(1000);
        }
        RefreshCountdownText = "";
        RefreshOnCooldown    = false;
    }

    [RelayCommand(CanExecute = nameof(CanCheckMaintenance))]
    private async Task CheckMaintenance()
    {
        await FetchMaintenanceStatus();
        _ = RunRefreshCooldown();
    }

    // ── UI state ─────────────────────────────────────────────────────────
    [ObservableProperty] private string _activeTab = "general";
    [ObservableProperty] private string _statusMsg = "";
    [ObservableProperty] private bool   _validating;
    [ObservableProperty] private string _hintText = "";
    [ObservableProperty] private bool   _updaterRunning;
    [ObservableProperty] private bool   _showDbHelp;
    [ObservableProperty] private bool   _showCommunityApiInfo;
    // ── Name overrides ────────────────────────────────────────────────────
    public ObservableCollection<NamePair> PlayerNames { get; } = [];
    public ObservableCollection<NamePair> MytownNames { get; } = [];
    [ObservableProperty] private string _overridesSaveError = "";
    [ObservableProperty] private bool   _overridesSaveSuccess;
    private bool _nameOverridesLoaded;
    private bool _nameOverridesDirty;

    // ── Database ──────────────────────────────────────────────────────────
    [ObservableProperty] private bool   _dbLoading;
    [ObservableProperty] private string _dbError = "";
    [ObservableProperty] private string _dbSelectedTable = "";
    [ObservableProperty] private string _dbRowCount = "";
    [ObservableProperty] private string _dbFilter = "";
    public ObservableCollection<string>  DbTables  { get; } = [];
    public ObservableCollection<string>  DbColumns { get; } = [];

    // Plain lists — no per-item change notifications; the view resets ItemsSource in bulk.
    private List<DbRow> _dbRows         = [];
    private List<DbRow> _dbFilteredRows = [];
    public  IReadOnlyList<DbRow> DbRows         => _dbRows;
    public  IReadOnlyList<DbRow> DbFilteredRows => _dbFilteredRows;

    [ObservableProperty] private UpdateInfo? _updateInfo;
    public string Version { get; private set; } = "???";

    partial void OnUpdateInfoChanged(UpdateInfo? value)
    {
        OnPropertyChanged(nameof(UpdateBarText));
        OnPropertyChanged(nameof(UpdateButtonText));
    }

    partial void OnHintTextChanged(string value) =>
        OnPropertyChanged(nameof(UpdateBarText));

    public string UpdateBarText => HintText;

    /// <summary>
    /// Label for the update button, e.g. "Update to 1.2.3".
    /// </summary>
    public string UpdateButtonText =>
        UpdateInfo != null ? $"Update to {UpdateInfo.Version}" : "";

    public void SetUpdateInfo(UpdateInfo info) => UpdateInfo = info;

    public SettingsViewModel(
        AppConfig config,
        string version,
        UpdateInfo? updateInfo,
        Text2ClipboardViewModel text2Clipboard,
        ConfigService cfg,
        PatchService patch,
        DatabaseService db,
        ValidateService validate,
        MaintenanceService maintenance,
        LanguagePackService languagePacks)
    {
        Text2Clipboard    = text2Clipboard;
        TranslationsDisabled = config.Launcher.DisableTranslations;
        _cfg         = cfg;
        _patch       = patch;
        _db          = db;
        _validate    = validate;
        _maintenance = maintenance;
        _languagePacks = languagePacks;

        Version    = version;
        _updateInfo = updateInfo;

        _nameplatesPlayer  = config.Launcher.NameplatesPlayer;
        _nameplatesNpc     = config.Launcher.NameplatesNpc;
        _nameplatesMonster = config.Launcher.NameplatesMonster;
        _debugLogging      = config.Launcher.DebugLogging;
        _communityLogging  = config.Launcher.CommunityLogging;
        _selectedTheme     = config.Launcher.Theme;
        _characterImage    = LoadCharacterImage(_selectedTheme);
        _automaticUpdates    = config.Launcher.AutomaticLanguagePackUpdates;
        _autoUpdateOnLaunch  = config.Launcher.AutoUpdateOnLaunch;
        foreach (var fileName in config.Launcher.ActiveLanguagePacks)
            _savedActiveLanguagePacks.Add(fileName);
        try { _languagePacks.EnsureSourceLanguagePacksFolder(); } catch { }

        var savedService = config.Translation.TranslateService;
        _selectedTranslateService = TranslateServiceOptions.FirstOrDefault(o => o.Value == savedService)
                                    ?? TranslateServiceOptions.First(o => o.Value == "none");
        _translateKey       = config.Translation.TranslateKey;
        _chatGptModel      = config.Translation.ChatGptModel;
        _ollamaUrl          = config.Translation.OllamaUrl;
        _ollamaModel        = config.Translation.OllamaModel;
        _logTranslations    = config.Translation.LogTranslations;
        _ollamaPrompt       = config.Translation.OllamaPrompt;
        _ollamaBatch        = config.Translation.OllamaBatch;
        _ollamaParams       = config.Translation.OllamaParams;
        _openAiCompatUrl    = config.Translation.OpenAiCompatUrl;
        _openAiCompatModel  = config.Translation.OpenAiCompatModel;
        _openAiCompatKey    = config.Translation.OpenAiCompatKey;
        _openAiCompatPrompt = config.Translation.OpenAiCompatPrompt;
        _openAiCompatBatch  = config.Translation.OpenAiCompatBatch;
        _openAiCompatParams = config.Translation.OpenAiCompatParams;
        _libreTranslateUrl  = config.Translation.LibreTranslateUrl;
        _useCommunityApi   = config.Translation.EnableCommunityApi;
        _communityApiKey   = config.Translation.CommunityApiKey;

        _dqxDir           = config.Game.InstallDirectory;
        _saveFolderPath   = config.Game.SaveFolderPath;
        _simultaneousLaunch = config.Launcher.SimultaneousLaunch;
        _directLogin        = config.Launcher.DirectLogin;

        foreach (var p in config.Players)
            Accounts.Add(p);
        _selectedAccount = Accounts.FirstOrDefault(a => a.Number == config.Launcher.DirectLoginAccountNumber)
                           ?? Accounts.FirstOrDefault();

        _ = LoadTrialAccountAsync(config.Launcher.DirectLoginAccountNumber);

        // Resolve + validate the game directory on launch so the Game tab is usable
        // immediately. If the saved path is empty, fall back to the default install
        // location. If nothing resolves, surface an error instead of silently hiding
        // the tab contents.
        if (string.IsNullOrEmpty(_dqxDir) && cfg.ValidateDqxDir(ConfigService.DefaultDqxDir, out _))
        {
            _dqxDir = ConfigService.DefaultDqxDir;
            try { cfg.SaveGameDir(_dqxDir); } catch { }
        }

        if (!string.IsNullOrEmpty(_dqxDir))
        {
            _dqxDirValid = cfg.ValidateDqxDir(_dqxDir, out var dqxErr);
            if (!_dqxDirValid) _dqxDirError = dqxErr;
            else InitializeLanguagePacksFolder();
        }
        else
        {
            _dqxDirError = $"DQX installation not found at the default location ({ConfigService.DefaultDqxDir}). Browse to your DQX installation folder to continue.";
            SetLanguagePackStatus("dqxclarity\\language-packs is ready. Set a valid DQX folder path before activating language packs.");
        }

        _languagePackSupportInstalled = _dqxDirValid && languagePacks.IsSupportInstalled(_dqxDir);

        if (_languagePackSupportInstalled)
        {
            var supportDir = _dqxDir;
            _ = Task.Run(() =>
            {
                try
                {
                    if (languagePacks.RefreshSupportDllIfStale(supportDir) == LanguagePackService.SupportRefreshResult.Updated)
                        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                            SetLanguagePackStatus("Updated version.dll (language pack support) to the latest version."));
                }
                catch { /* best-effort; never block startup */ }
            });
        }

        _ = FetchMaintenanceStatus();

        _patch.Progress += (downloaded, total) =>
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                PatchDownloaded = downloaded;
                PatchTotal = total;
            });

        static void WirePair(NamePair p, Action setDirty) =>
            p.PropertyChanged += (_, _) => setDirty();

        PlayerNames.CollectionChanged += (_, e) =>
        {
            _nameOverridesDirty = true;
            if (e.NewItems != null)
                foreach (NamePair p in e.NewItems) WirePair(p, () => _nameOverridesDirty = true);
        };
        MytownNames.CollectionChanged += (_, e) =>
        {
            _nameOverridesDirty = true;
            if (e.NewItems != null)
                foreach (NamePair p in e.NewItems) WirePair(p, () => _nameOverridesDirty = true);
        };
    }

    // ── Tab activation ───────────────────────────────────────────────────

    [RelayCommand]
    private async Task ActivateTab(string tab)
    {
        if (ActiveTab == "nameoverrides" && tab != "nameoverrides" && _nameOverridesDirty)
            await PromptSaveNameOverrides();

        ActiveTab = tab;

        if (tab == "nameoverrides" && !_nameOverridesLoaded)
        {
            _nameOverridesLoaded = true;
            _ = LoadNamePairsAsync();
        }
        else if (tab == "game")
        {
            RefreshLanguagePackSupportInstalled();
        }
        else if (tab == "languagepacks")
        {
            RefreshLanguagePackSupportInstalled();
            await ScanLanguagePacks();
            // Fire-and-forget first-run default English download so it never blocks the UI.
            _ = EnsureDefaultLanguagePackAsync();
            await CheckLanguagePackUpdates();
        }
    }

    private async Task PromptSaveNameOverrides()
    {
        if (ShowConfirmRequested == null) return;
        var save = await ShowConfirmRequested(
            "Unsaved Changes",
            "You have unsaved name override changes. Save them now?");
        if (save) SaveNameOverrides();
    }

    // ── Validation ────────────────────────────────────────────────────────

    partial void OnValidatingChanged(bool value) => OnPropertyChanged(nameof(CanValidate));

    public bool CanValidate =>
        !Validating && (SelectedTranslateService?.Value is "deepl" or "google");

    [RelayCommand]
    private async Task ValidateKey()
    {
        Validating = true;
        StatusMsg = "Validating…";
        try
        {
            var svc = SelectedTranslateService?.Value;
            if (svc == "deepl")
                StatusMsg = await _validate.ValidateDeepLKey(TranslateKey);
            else if (svc == "google")
                StatusMsg = await _validate.ValidateGoogleKey(TranslateKey);
            else
                StatusMsg = "Select DeepL or Google Translate to validate.";
        }
        catch (Exception ex)
        {
            StatusMsg = ex.Message;
        }
        Validating = false;
    }

    // ── Run ───────────────────────────────────────────────────────────────

    // The translation settings as they currently stand on screen. Run() saves this,
    // and MainViewModel uses it to rebuild the translation backend on every Run.
    public TranslationConfig BuildTranslationConfig()
    {
        var (langCode, langName) = ResolveTargetLanguage();
        return new()
        {
            TranslateService   = SelectedTranslateService?.Value ?? "",
            TranslateKey       = TranslateKey,
            ChatGptModel       = ChatGptModel,
            OllamaUrl          = OllamaUrl,
            OllamaModel        = OllamaModel,
            LogTranslations    = LogTranslations,
            OllamaPrompt       = OllamaPrompt,
            OllamaBatch        = OllamaBatch,
            OllamaParams       = OllamaParams,
            OpenAiCompatUrl    = OpenAiCompatUrl,
            OpenAiCompatModel  = OpenAiCompatModel,
            OpenAiCompatKey    = OpenAiCompatKey,
            OpenAiCompatPrompt = OpenAiCompatPrompt,
            OpenAiCompatBatch  = OpenAiCompatBatch,
            OpenAiCompatParams = OpenAiCompatParams,
            LibreTranslateUrl  = LibreTranslateUrl,
            EnableCommunityApi = UseCommunityApi,
            CommunityApiKey    = CommunityApiKey,
            TargetLanguage     = langCode,
            TargetLanguageName = langName,
            TextOptions        = ResolvePackTextOptions(),
            CustomTranslationsUrl = ResolvePackCustomTranslationsUrl(),
            LanguagePackPath   = ResolveActivePackPath(),
        };
    }

    // The custom translations repo link from the same top active pack's header,
    // as stored; null when there's no active pack or it doesn't name one (every
    // pack built before this option existed), meaning dqx-custom-translations.
    public string? ResolvePackCustomTranslationsUrl() =>
        _languagePacks.ReadCustomTranslationsUrl(GetActiveLanguagePackFileNames().FirstOrDefault());

    // Full path of the top active pack, which may bundle its own name files
    // (monsters, items, ...); null when no pack is active.
    public string? ResolveActivePackPath() =>
        _languagePacks.GetPackPath(GetActiveLanguagePackFileNames().FirstOrDefault());

    // Text settings (normalisation, dialogue box size) come straight from the
    // header of the highest-priority active language pack -- the same pack that
    // decides the translation language -- every time this is built, so they
    // follow a pack update without anything needing to be toggled. Defaults when
    // no pack is active or the pack doesn't set them.
    private ClpkTextOptions ResolvePackTextOptions() =>
        _languagePacks.ReadTextOptions(GetActiveLanguagePackFileNames().FirstOrDefault());

    // The machine-translation language always comes from [translation] target_language /
    // target_language_name in user_settings.ini, never straight from the pack list. Turning a
    // pack on/off or reordering packs writes the top active pack's language there
    // (SaveActiveLanguagePackSelection), so normally the two agree -- but a user who edits the
    // ini by hand to pick a different language keeps that choice until they next change their
    // packs, same as before 6.0. Missing/blank keys fall back to English (ConfigService).
    // "French (fr)" -- the translation language, for messages about the
    // per-language translation caches (e.g. the Purge confirmation).
    public string TranslationLanguageLabel
    {
        get
        {
            var (code, name) = ResolveTargetLanguage();
            return string.IsNullOrWhiteSpace(name) ? code : $"{name} ({code})";
        }
    }

    private (string Code, string Name) ResolveTargetLanguage()
    {
        try
        {
            var saved = _cfg.Load().Translation;
            return (saved.TargetLanguage, saved.TargetLanguageName);
        }
        catch { return ("en", "English"); }
    }

    public bool TranslationsDisabled { get; }

    private static bool IsDqxRunning()
    {
        try
        {
            var procs = Process.GetProcessesByName("DQXGame");
            var running = procs.Length > 0;
            foreach (var p in procs) p.Dispose();
            return running;
        }
        catch { return false; }
    }

    [RelayCommand]
    public async Task Run()
    {
        if (_nameOverridesDirty)
            await PromptSaveNameOverrides();

        var svc = SelectedTranslateService?.Value;
        var missing = new List<string>();
        if (svc is "deepl" or "google" or "chatgpt" && string.IsNullOrWhiteSpace(TranslateKey))
            missing.Add(SelectedTranslateService?.Display ?? "Translation service");
        if (UseCommunityApi && string.IsNullOrWhiteSpace(CommunityApiKey))
            missing.Add("Community API");

        if (missing.Count > 0)
        {
            if (ShowInfoRequested != null)
                await ShowInfoRequested("Missing API Keys",
                    $"The following enabled API services have no key entered:\n\n  • {string.Join("\n  • ", missing)}\n\nEnter the missing key(s) before running.");
            return;
        }

        if (!TranslationsDisabled && IsDqxRunning())
        {
            if (ShowInfoRequested != null)
                await ShowInfoRequested("Dragon Quest X is already running",
                    "dqxclarity cannot be run while Dragon Quest X is already running. Either launch dqxclarity " +
                    "prior to launching the game, or enable the \"Log into DQX directly with dqxclarity\" feature " +
                    "under Game > Launch to launch the two simultaneously.");
            return;
        }

        // Before anything launches: make sure Game\mods really holds the active packs'
        // files, and re-extract them if not (see EnsureGameModsFolderComplete). Waits
        // for a background pack update that's still rebuilding the folder.
        if (LanguagePackSupportInstalled && DqxDirValid && !IsDqxRunning())
        {
            var activeFileNames = GetActiveLanguagePackFileNames();
            if (activeFileNames.Count > 0)
            {
                try { await Task.Run(() => _languagePacks.EnsureGameModsFolderComplete(DqxDir, activeFileNames)); }
                catch (Exception ex) { SetLanguagePackStatus(ex.Message, true); }
            }
        }

        var launcherCfg = new LauncherConfig
        {
            NameplatesPlayer         = NameplatesPlayer,
            NameplatesNpc            = NameplatesNpc,
            NameplatesMonster        = NameplatesMonster,
            DebugLogging             = DebugLogging,
            CommunityLogging         = CommunityLogging,
            SimultaneousLaunch       = SimultaneousLaunch,
            DirectLogin              = DirectLogin,
            DirectLoginAccountNumber = SelectedAccount?.Number ?? 0,
            Theme                    = SelectedTheme,
            // Save() writes these two straight from this object too, so leaving
            // them unset would reset them on every Run (AutomaticLanguagePackUpdates
            // to its default of true, AutoUpdateOnLaunch to false).
            AutomaticLanguagePackUpdates = AutomaticUpdates,
            AutoUpdateOnLaunch       = AutoUpdateOnLaunch,
            // ConfigService.Save() writes this field straight from whatever's on this
            // object -- it doesn't fall back to the existing ini value the way
            // seenwelcomemessage/bannercollapsed/languagepackfirstrundone do (matches
            // main exactly: see main's ConfigService.Save()). Leaving this unset here
            // defaults to LauncherConfig's empty list and silently wipes
            // "activelanguagepacks" in user_settings.ini on every single Run -- which
            // is exactly the checkbox-unchecks-on-every-launch bug this fixes. Main's
            // SettingsViewModel.Run() always populates this the same way.
            ActiveLanguagePacks      = GetActiveLanguagePackFileNames(),
        };
        var translation = BuildTranslationConfig();
        try { _cfg.Save(launcherCfg, translation); } catch { }

        // Community logging is handed to PacketWarden.dll through an env var that
        // the game inherits when it is created -- so it has to reflect THIS Run's
        // checkbox before the game is launched below. Direct login and
        // simultaneous launch both start the game from here, before RunRequested
        // fires, so refreshing it only in the RunRequested handler left the value
        // from the previous Run in place (unchecking the box had no effect).
        Environment.SetEnvironmentVariable(
            "DQXCLARITY_COMMUNITY_LOGGING",
            CommunityLogging ? "1" : null);

        // Same for debug logging: DQXCLARITY_FORWARD_ALL is read by PacketWarden.dll
        // when it hooks the game, so it must match this Run's checkbox before the
        // game is created below.
        Environment.SetEnvironmentVariable(
            "DQXCLARITY_FORWARD_ALL",
            DebugLogging ? "1" : null);

        if (DirectLogin)
        {
            if (SelectedAccount == null)
            {
                if (ShowInfoRequested != null)
                    await ShowInfoRequested("No account selected",
                        "Select an account from the Accounts list under Game → Launch before running.");
                return;
            }

            if (SelectedAccount.IsTrialAccount)
            {
                StatusMsg = "Logging in…";
                var trialInfo = await PlayerListReader.ReadTrialInfoAsync(_saveFolderPath);
                if (trialInfo == null)
                {
                    StatusMsg = "";
                    if (ShowInfoRequested != null)
                        await ShowInfoRequested("Login failed", "Easy Play account data not found in player list.");
                    return;
                }

                var trialAuth = new DqxTrialAuthService();
                var tr = await trialAuth.AuthenticateAsync(trialInfo.Id, trialInfo.Token);
                StatusMsg = "";

                if (!tr.Success)
                {
                    if (ShowInfoRequested != null)
                        await ShowInfoRequested("Login failed", tr.ErrorMessage ?? "Trial account login failed.");
                    return;
                }

                if (tr.NewDeviceToken != null)
                    await PlayerListReader.UpdateTrialTokenAsync(tr.NewDeviceToken, _saveFolderPath);

                try
                {
                    new GameLaunchService().Launch(DqxDir, tr.SessionId!, 99, postInject: PostInjectCallback);
                }
                catch (Exception ex)
                {
                    if (ShowInfoRequested != null)
                        await ShowInfoRequested("Launch failed", ex.Message);
                    return;
                }
            }
            else
            {
                StatusMsg = "Logging in…";
                var auth = new DqxAuthService();
                var r1 = await auth.BeginNewLoginAsync();
                if (r1.Status == AuthStatus.Error)
                {
                    StatusMsg = "";
                    if (ShowInfoRequested != null)
                        await ShowInfoRequested("Login failed", r1.ErrorMessage ?? "Failed to connect to the login server.");
                    return;
                }

                var r2 = await auth.SubmitCredentialsAsync(SelectedAccount.Username, SelectedAccount.Password);

                if (r2.Status == AuthStatus.NeedsOtp)
                {
                    StatusMsg = "";
                    var otp = ShowOtpDialogRequested != null ? await ShowOtpDialogRequested() : null;
                    if (string.IsNullOrEmpty(otp)) return;
                    r2 = await auth.SubmitOtpAsync(otp);
                }

                StatusMsg = "";
                AuthResult finalResult = r2;

                if (finalResult.Status != AuthStatus.Success)
                {
                    if (ShowInfoRequested != null)
                        await ShowInfoRequested("Login failed",
                            finalResult.ErrorMessage ?? "Login failed. Check your username and password.");
                    return;
                }

                try
                {
                    // The game's -PlayerNumber is 0-based: the DQX launcher's players
                    // 1-4 keep their settings in Players\00-03, and the launcher starts
                    // player N with N - 1. Accounts here are numbered 1-4 (and 0 is the
                    // Easy Play/trial entry), so convert at launch. Passing the number
                    // as-is put every account in the next account's slot: shared window
                    // position, character-select cursor and launcher name. (#508 fixed
                    // this by numbering accounts 0-3; that was lost in #546.)
                    var gameLauncher = new GameLaunchService();
                    gameLauncher.Launch(DqxDir, finalResult.SessionId!, SelectedAccount.Number - 1,
                                        postInject: PostInjectCallback);
                }
                catch (Exception ex)
                {
                    if (ShowInfoRequested != null)
                        await ShowInfoRequested("Launch failed", ex.Message);
                    return;
                }
            }
        }
        else if (SimultaneousLaunch && !string.IsNullOrEmpty(DqxDir))
        {
            try { _cfg.LaunchDqx(DqxDir); } catch { }
        }

        var args = new List<string>();
        if (NameplatesPlayer)  args.Add("--nameplates-player");
        if (NameplatesNpc)     args.Add("--nameplates-npc");
        if (NameplatesMonster) args.Add("--nameplates-monster");
        if (DebugLogging)     args.Add("--debug");
        // CommunityLogging is NOT added here -- unlike these other flags, it's
        // wired through the DQXCLARITY_COMMUNITY_LOGGING env var set in
        // MainViewModel.EnsureNativeRuntime(), read directly from
        // _config.Launcher.CommunityLogging (matching DebugLogging's own
        // DQXCLARITY_FORWARD_ALL env var). This args list is never actually
        // consumed by RunRequested's handler (see OnRunRequested's `_ignored`
        // parameter), so adding it here would do nothing.
        if (!string.IsNullOrEmpty(svc) && svc != "none") args.Add("--communication-window");

        RunRequested?.Invoke(args);
        await Task.CompletedTask;
    }

    // ── Name overrides ────────────────────────────────────────────────────

    private NamePair MakePlayerPair(string ja, string en) =>
        new(ja, en, p => PlayerNames.Remove(p));

    private NamePair MakeMytownPair(string ja, string en) =>
        new(ja, en, p => MytownNames.Remove(p));

    private async Task LoadNamePairsAsync()
    {
        var raw = _cfg.ReadNameOverrides();

        JsonDocument? doc = null;
        try { doc = JsonDocument.Parse(raw); }
        catch { }

        if (doc == null)
        {
            if (raw.StartsWith("misc_files/"))
                return; // file doesn't exist yet — empty collections is the right state

            if (ShowConfirmRequested != null)
                await ShowConfirmRequested(
                    "Invalid JSON",
                    "name_overrides.json contains invalid JSON and cannot be loaded.\n\nStart over with a clean, empty format?");
            // Either answer: leave collections empty. User can save to overwrite the broken file.
            return;
        }

        if (doc.RootElement.TryGetProperty("player_names", out var pn))
            foreach (var kv in pn.EnumerateObject())
                PlayerNames.Add(MakePlayerPair(kv.Name, kv.Value.GetString() ?? ""));

        if (doc.RootElement.TryGetProperty("mytown_names", out var mn))
            foreach (var kv in mn.EnumerateObject())
                MytownNames.Add(MakeMytownPair(kv.Name, kv.Value.GetString() ?? ""));

        _nameOverridesDirty = false;
    }

    [RelayCommand]
    private void AddPlayerName() => PlayerNames.Add(MakePlayerPair("", ""));

    [RelayCommand]
    private void AddMytownName() => MytownNames.Add(MakeMytownPair("", ""));

    [RelayCommand]
    private void SaveNameOverrides()
    {
        OverridesSaveError   = "";
        OverridesSaveSuccess = false;

        try
        {
            var playerDict = new Dictionary<string, string>();
            foreach (var p in PlayerNames.Where(p => !string.IsNullOrWhiteSpace(p.Japanese)))
                playerDict[p.Japanese] = p.Preferred;

            var mytownDict = new Dictionary<string, string>();
            foreach (var p in MytownNames.Where(p => !string.IsNullOrWhiteSpace(p.Japanese)))
                mytownDict[p.Japanese] = p.Preferred;

            var json = JsonSerializer.Serialize(
                new { player_names = playerDict, mytown_names = mytownDict },
                new JsonSerializerOptions
                {
                    WriteIndented = true,
                    Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
                });

            _cfg.SaveNameOverrides(json);
            _nameOverridesDirty  = false;
            OverridesSaveSuccess = true;
            _ = Task.Delay(2000).ContinueWith(_ =>
                Avalonia.Threading.Dispatcher.UIThread.Post(() => OverridesSaveSuccess = false));
        }
        catch (Exception ex)
        {
            OverridesSaveError = $"Save failed: {ex.Message}";
        }
    }

    // ── Database ──────────────────────────────────────────────────────────

    [RelayCommand]
    private async Task ReadDatabase()
    {
        DbLoading = true;
        DbError = "";
        DbTables.Clear(); DbColumns.Clear();
        _dbRows = []; _dbFilteredRows = [];
        OnPropertyChanged(nameof(DbFilteredRows));
        DbSelectedTable = "";
        DbRowCount = "";
        try
        {
            var tables = await Task.Run(() => _db.ReadTables());
            foreach (var t in tables) DbTables.Add(t);
        }
        catch (Exception ex) { DbError = ex.Message; }
        DbLoading = false;
    }

    [RelayCommand]
    private async Task LoadDbTable(string? table)
    {
        if (string.IsNullOrEmpty(table)) return;
        DbSelectedTable = table;
        DbFilter = "";
        DbColumns.Clear();
        _dbRows = []; _dbFilteredRows = [];
        OnPropertyChanged(nameof(DbFilteredRows));
        DbRowCount = "";
        DbLoading = true;
        try
        {
            var data = await Task.Run(() => _db.ReadTable(table));
            string? shownLanguage = null;
            if (table is "dialog" or "quests" or "story_so_far" or "walkthrough")
            {
                var jaIdx = data.Columns.IndexOf("ja");
                var enIdx = data.Columns.IndexOf("en");
                var langIdx = data.Columns.IndexOf("lang");
                var keep  = new[] { jaIdx, enIdx }.Where(i => i >= 0).ToList();

                // These caches hold one row per line per language: show the rows
                // for the current translation language only.
                var rows = data.Rows;
                if (langIdx >= 0)
                {
                    shownLanguage = DqxClarity.Data.ClarityDb.NormalizeLanguage(ResolveTargetLanguage().Code);
                    rows = rows.Where(r => langIdx < r.Values.Count
                                           && string.Equals(r.Values[langIdx], shownLanguage, StringComparison.OrdinalIgnoreCase))
                               .ToList();
                }

                if (keep.Count < data.Columns.Count)
                    data = new DbTableData
                    {
                        Columns = keep.Select(i => data.Columns[i]).ToList(),
                        Rows    = rows.Select(r => new DbRow
                        {
                            RowId  = r.RowId,
                            Values = keep.Select(i => i < r.Values.Count ? r.Values[i] : null).ToList(),
                        }).ToList(),
                    };
            }
            foreach (var c in data.Columns) DbColumns.Add(c);
            _dbRows = data.Rows;                       // bulk assign — no per-row notifications
            DbRowCount = shownLanguage != null
                ? $"{data.Rows.Count:N0} rows read ({shownLanguage})"
                : $"{data.Rows.Count:N0} rows read";
            OnPropertyChanged(nameof(DbColumns));      // triggers RebuildDbGrid in code-behind
            ApplyFilter();
        }
        catch (Exception ex) { DbError = ex.Message; }
        DbLoading = false;
    }

    partial void OnDbFilterChanged(string value) => ApplyFilter();

    private void ApplyFilter()
    {
        var f = DbFilter.Trim().ToLowerInvariant();
        _dbFilteredRows = string.IsNullOrEmpty(f)
            ? new List<DbRow>(_dbRows)
            : _dbRows.Where(r => r.Values.Any(v => v?.ToLowerInvariant().Contains(f) == true)).ToList();
        OnPropertyChanged(nameof(DbFilteredRows));     // code-behind resets ItemsSource in bulk
    }

    [RelayCommand]
    private async Task ConfirmDbDelete()
    {
        var ids = new HashSet<long>(_dbRows.Where(r => r.Selected).Select(r => r.RowId));
        try
        {
            await Task.Run(() => _db.DeleteRows(DbSelectedTable, ids));
            _dbRows.RemoveAll(r => ids.Contains(r.RowId));
            DbRowCount = $"{_dbRows.Count:N0} rows read";
            ApplyFilter();                             // rebuilds filtered list and notifies view
        }
        catch (Exception ex) { DbError = ex.Message; }
    }

    [RelayCommand]
    private async Task PurgeDialogCache()
    {
        try
        {
            var lang = ResolveTargetLanguage().Code;
            await Task.Run(() => _db.PurgeDialogCache(lang));
            if (DbSelectedTable == "dialog")
            {
                DbColumns.Clear();
                _dbRows = []; _dbFilteredRows = [];
                OnPropertyChanged(nameof(DbFilteredRows));
                DbSelectedTable = "";
                DbRowCount = "";
            }
        }
        catch (Exception ex) { DbError = ex.Message; }
    }

    // ── Language Packs tab ───────────────────────────────────────────────

    private void SetLanguagePackStatus(string message, bool isError = false)
    {
        LanguagePackStatus = message;
        LanguagePackStatusIsError = isError;
    }

    private void InitializeLanguagePacksFolder()
    {
        if (!DqxDirValid) return;
        try
        {
            _languagePacks.EnsureFolders(DqxDir);
            RefreshLanguagePackSupportInstalled();
            SetLanguagePackStatus(LanguagePackSupportInstalled
                ? "Language pack support is installed."
                : "Language pack folders ready. Add DragonHook on the Game tab to load packs in-game.");
        }
        catch (Exception ex)
        {
            SetLanguagePackStatus(ex.Message, true);
        }
    }

    [RelayCommand]
    private async Task ScanLanguagePacks()
    {
        LanguagePacksLoading = true;
        try
        {
            var activeFileNames = LanguagePacks
                .Where(m => m.IsActive)
                .Select(m => Path.GetFileName(m.Path))
                .Where(name => !string.IsNullOrWhiteSpace(name))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            activeFileNames.UnionWith(_savedActiveLanguagePacks);

            var files = await Task.Run(() => _languagePacks.ScanLanguagePacks());
            LanguagePacks.Clear();
            foreach (var file in files)
            {
                file.IsActive = activeFileNames.Contains(Path.GetFileName(file.Path));
                if (file.IsActive && file.CanActivate)
                    file.Status = "Active";
                LanguagePacks.Add(file);
            }
            _languagePacksScanned = true;
            RefreshAvailablePacks();
            SetLanguagePackStatus(files.Count == 0 ? "No .zip language packs found in dqxclarity\\language-packs." : $"{files.Count} .zip language pack(s) found in dqxclarity\\language-packs.");
        }
        catch (Exception ex)
        {
            SetLanguagePackStatus(ex.Message, true);
        }
        LanguagePacksLoading = false;
    }

    [RelayCommand]
    private async Task CheckLanguagePackUpdates()
    {
        LanguagePacksLoading = true;
        try
        {
            var checkable = LanguagePacks.Where(m => m.CanActivate).ToList();
            if (checkable.Count == 0)
            {
                SetLanguagePackStatus("No valid language packs to check.");
                return;
            }

            await _languagePacks.CheckUpdatesAsync(checkable);

            // HasUpdate is what the check sets (its Status text is just "Update available",
            // which the old StartsWith("Update available:") test never matched -- so this
            // used to report "no updates" while the Download button was showing).
            var pending = checkable.Where(m => m.HasUpdate).ToList();

            // With Automatic updates on there is no reason to leave a Download button
            // waiting: this check runs every time the tab is opened (and the daily pack
            // may have been published since the launcher started), so apply what it found.
            if (AutomaticUpdates && pending.Count > 0)
            {
                var applied = 0;
                foreach (var pack in pending)
                {
                    await DownloadLanguagePackUpdate(pack);
                    if (!pack.HasUpdate) applied++;
                }
                // On a failure DownloadLanguagePackUpdate has already set the error status.
                if (applied == pending.Count)
                    SetLanguagePackStatus($"{applied} language pack update(s) installed automatically.");
                return;
            }

            SetLanguagePackStatus(pending.Count == 0
                ? "No language pack updates found."
                : $"{pending.Count} language pack update(s) available.");
        }
        catch (Exception ex)
        {
            SetLanguagePackStatus(ex.Message, true);
        }
        finally
        {
            LanguagePacksLoading = false;
        }
    }

    private void RefreshAvailablePacks()
    {
        var notInstalled = LanguagePackCatalog.NotInstalled(LanguagePacks);
        AvailablePacks.Clear();
        foreach (var entry in notInstalled)
            AvailablePacks.Add(entry);
    }

    [RelayCommand]
    private async Task DownloadCatalogPack(LanguagePackCatalogEntry? entry)
    {
        if (entry == null) return;
        LanguagePacksLoading = true;
        try
        {
            SetLanguagePackStatus($"Downloading {entry.LanguageDisplay}...");
            await _languagePacks.DownloadCatalogPackAsync(entry);
        }
        catch (Exception ex)
        {
            SetLanguagePackStatus($"Could not download {entry.LanguageDisplay}: {ex.Message}", true);
            LanguagePacksLoading = false;
            return;
        }
        LanguagePacksLoading = false;

        await ScanLanguagePacks();
        SetLanguagePackStatus($"Downloaded {entry.LanguageDisplay}.");
    }

    [RelayCommand]
    private async Task LoadPackFromDisk()
    {
        if (PickZipFileRequested == null) return;

        var path = await PickZipFileRequested.Invoke();
        if (string.IsNullOrWhiteSpace(path)) return;

        LanguagePacksLoading = true;
        LanguagePack imported;
        try
        {
            imported = await Task.Run(() => _languagePacks.ImportZipFromDisk(path));
        }
        catch (Exception ex)
        {
            SetLanguagePackStatus($"Could not import zip: {ex.Message}", true);
            LanguagePacksLoading = false;
            return;
        }
        LanguagePacksLoading = false;

        await ScanLanguagePacks();
        SetLanguagePackStatus($"Imported {imported.LanguageDisplay}.");
    }

    /// <summary>
    /// On the very first run, attempt to fetch and activate the default English catalog pack.
    /// Never throws to the caller; always marks first-run done afterward so it doesn't retry.
    /// </summary>
    public async Task EnsureDefaultLanguagePackAsync()
    {
        if (_languagePackFirstRunChecked) return;
        _languagePackFirstRunChecked = true;

        try
        {
            if (_cfg.Load().Launcher.LanguagePackFirstRunDone)
                return;

            var defaultEntry = LanguagePackCatalog.Default;
            if (defaultEntry == null)
                return;

            // Make sure we have an up-to-date view of what's already installed.
            if (!_languagePacksScanned)
            {
                try { await ScanLanguagePacks(); } catch { }
            }

            // Download the default pack if it isn't present yet (placeholder URL fails gracefully).
            if (!LanguagePackCatalog.IsInstalled(defaultEntry, LanguagePacks))
            {
                try
                {
                    await _languagePacks.DownloadCatalogPackAsync(defaultEntry);
                    await ScanLanguagePacks();
                }
                catch (Exception ex)
                {
                    SetLanguagePackStatus($"Couldn't fetch the default English pack (no URL configured yet). {ex.Message}");
                }
            }

            // Enable it by default. Activation is just a persisted selection now, so this works even
            // before a game folder exists (the unpack is deferred).
            var pack = LanguagePacks.FirstOrDefault(p =>
                string.Equals(p.Language, defaultEntry.Language, StringComparison.OrdinalIgnoreCase));
            if (pack != null && pack.CanActivate && !pack.IsActive)
                await SetLanguagePackActive(pack, true);
        }
        catch
        {
            // Never let first-run setup throw to the caller.
        }
        finally
        {
            try { _cfg.SaveLanguagePackFirstRunDone(true); } catch { }
        }
    }

    public async Task DownloadLanguagePackUpdate(LanguagePack pack)
    {
        if (!pack.HasUpdate)
            return;

        var wasActive = pack.IsActive;
        try
        {
            LanguagePacksLoading = true;
            pack.Status = "Downloading update...";

            var updated = await _languagePacks.DownloadUpdateAsync(pack);
            pack.Author = updated.Author;
            pack.Language = updated.Language;
            pack.Updated = updated.Updated;
            pack.DownloadUrl = updated.DownloadUrl;
            pack.CanActivate = updated.CanActivate;
            pack.HasUpdate = false;
            pack.IsActive = wasActive;
            pack.Status = wasActive ? "Active" : "Ready";

            if (wasActive && DqxDirValid)
            {
                var activePacks = LanguagePacks.Where(m => m.IsActive && m.CanActivate).ToList();
                var count = await Task.Run(() => _languagePacks.RebuildGameModsFolder(DqxDir, activePacks));
                SetLanguagePackStatus($"Updated {pack.LanguageDisplay}. Game\\mods rebuilt: {count} file(s) extracted.");
            }
            else
            {
                SetLanguagePackStatus($"Updated {pack.LanguageDisplay}.");
            }
        }
        catch (Exception ex)
        {
            pack.Status = $"Update failed: {ex.Message}";
            SetLanguagePackStatus(ex.Message, true);
        }
        finally
        {
            LanguagePacksLoading = false;
        }
    }

    // Activating a pack is just a persisted selection — it does NOT require the game folder.
    // The unpack into Game\mods is deferred until the folder is set (see ApplyActivePacksToGame /
    // the run path), so packs can be installed and enabled before a game folder exists.
    public async Task SetLanguagePackActive(LanguagePack pack, bool enabled)
    {
        var previousState = pack.IsActive;
        pack.IsActive = enabled;

        try
        {
            LanguagePacksLoading = true;
            SaveActiveLanguagePackSelection();

            // Only unpack into the game folder if it's set; otherwise the selection is deferred.
            if (DqxDirValid)
            {
                var activePacks = LanguagePacks.Where(m => m.IsActive && m.CanActivate).ToList();
                await Task.Run(() => _languagePacks.RebuildGameModsFolder(DqxDir, activePacks));
            }

            foreach (var item in LanguagePacks.Where(m => m.CanActivate))
                item.Status = item.IsActive ? "Active" : "Ready";

            SetLanguagePackStatus(ActiveSelectionStatus());
        }
        catch (Exception ex)
        {
            // Roll back and re-persist the prior selection (e.g. on a file-conflict during unpack).
            pack.IsActive = previousState;
            SaveActiveLanguagePackSelection();
            foreach (var item in LanguagePacks.Where(m => m.CanActivate))
                item.Status = item.IsActive ? "Active" : "Ready";
            SetLanguagePackStatus(ex.Message, true);
        }
        finally
        {
            LanguagePacksLoading = false;
        }
    }

    private string ActiveSelectionStatus()
    {
        var count = LanguagePacks.Count(m => m.IsActive && m.CanActivate);
        if (count == 0) return "No language packs active.";
        return DqxDirValid
            ? $"{count} language pack(s) active."
            : $"{count} language pack(s) active — they'll be applied to the game once you set the game folder.";
    }

    /// <summary>Unpacks the saved active packs into Game\mods. No-op without a valid game folder.</summary>
    private async Task ApplyActivePacksToGameAsync()
    {
        if (!DqxDirValid) return;
        var fileNames = GetActiveLanguagePackFileNames();
        if (fileNames.Count == 0) return;
        try
        {
            await Task.Run(() => _languagePacks.RebuildGameModsFromActive(DqxDir, fileNames));
        }
        catch (Exception ex)
        {
            SetLanguagePackStatus($"Could not apply language packs to the game: {ex.Message}", true);
        }
    }

    private List<string> GetActiveLanguagePackFileNames()
    {
        // Order follows the LanguagePacks collection (precedence / extraction order),
        // not alphabetical — reordering the list changes the persisted order.
        if (!_languagePacksScanned)
            return _savedActiveLanguagePacks.ToList();

        return LanguagePacks
            .Where(m => m.IsActive && m.CanActivate)
            .Select(m => Path.GetFileName(m.Path))
            .Where(name => !string.IsNullOrWhiteSpace(name))
            .Select(name => name!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>
    /// Cheap visual move within the list — safe to call repeatedly while dragging.
    /// Does NOT persist or rebuild Game\mods; call <see cref="CommitLanguagePackOrderAsync"/>
    /// once on drop to persist the final order. Returns true if the position changed.
    /// </summary>
    public bool MoveLanguagePack(LanguagePack pack, int newIndex)
    {
        var oldIndex = LanguagePacks.IndexOf(pack);
        if (oldIndex < 0) return false;

        newIndex = Math.Clamp(newIndex, 0, LanguagePacks.Count - 1);
        if (newIndex == oldIndex) return false;

        LanguagePacks.Move(oldIndex, newIndex);
        return true;
    }

    /// <summary>
    /// Persists the new order on drop. Order only affects which active pack is primary (it drives the
    /// runtime translation language); it does NOT change the unpacked files, since conflicting outputs
    /// between active packs are rejected rather than overwritten — so no Game\mods rebuild is needed.
    /// </summary>
    public Task CommitLanguagePackOrderAsync()
    {
        SaveActiveLanguagePackSelection();
        var top = LanguagePacks.FirstOrDefault(m => m.IsActive && m.CanActivate);
        SetLanguagePackStatus(top != null
            ? $"Reordered. {top.LanguageDisplay} is the primary translation language."
            : ActiveSelectionStatus());
        return Task.CompletedTask;
    }

    private void SaveActiveLanguagePackSelection()
    {
        var fileNames = GetActiveLanguagePackFileNames();
        _savedActiveLanguagePacks.Clear();
        _savedActiveLanguagePacks.UnionWith(fileNames);
        _cfg.SaveActiveLanguagePacks(fileNames);

        // The highest-priority active pack (top of the list) drives the runtime translation target.
        var top = LanguagePacks.FirstOrDefault(m => m.IsActive && m.CanActivate);
        try { _cfg.SaveTargetLanguage(top?.Language ?? "", top?.LanguageDisplay ?? ""); } catch { }
    }

    // ── Game tab ──────────────────────────────────────────────────────────

    public Task SetDqxDir(string dir)
    {
        DqxDirError = "";
        DqxDirValid = false;
        if (_cfg.ValidateDqxDir(dir, out var err))
        {
            DqxDir = dir;
            DqxDirValid = true;
            try { _cfg.SaveGameDir(dir); } catch { }
            InitializeLanguagePacksFolder();
            // Apply any packs that were activated before a game folder existed.
            _ = ApplyActivePacksToGameAsync();
        }
        else
        {
            DqxDir = dir;
            DqxDirError = err;
        }
        return Task.CompletedTask;
    }

    [RelayCommand]
    private void ClearDqxDir()
    {
        DqxDir      = "";
        DqxDirValid = false;
        DqxDirError = "";
        try { _cfg.SaveGameDir(""); } catch { }
    }

    [RelayCommand]
    private async Task OpenDqx()
    {
        try { _cfg.LaunchDqx(DqxDir); }
        catch (Exception ex)
        {
            if (ShowInfoRequested != null)
                await ShowInfoRequested("Executable not found", ex.Message);
        }
    }

    [RelayCommand]
    private async Task OpenDqxConfig()
    {
        try { _cfg.LaunchDqxConfig(DqxDir); }
        catch (Exception ex)
        {
            if (ShowInfoRequested != null)
                await ShowInfoRequested("Executable not found", ex.Message);
        }
    }

    private async Task RunPatch(Func<string, Task> patchFn)
    {
        Patching = true;
        PatchStatus = "";
        PatchIsError = false;
        PatchDownloaded = 0;
        PatchTotal = 0;
        try
        {
            await patchFn(DqxDir);
            Patching = false;
            PatchStatus = "Done!";
            _ = Task.Delay(3000).ContinueWith(_ =>
                Avalonia.Threading.Dispatcher.UIThread.Post(() => PatchStatus = ""));
        }
        catch (Exception ex)
        {
            Patching = false;
            PatchStatus = ex.Message;
            PatchIsError = true;
        }
    }

    [RelayCommand] private Task PatchLauncher()   => RunPatch(_patch.PatchLauncher);
    [RelayCommand] private Task RestoreLauncher()  => RunPatch(_patch.RestoreLauncher);
    [RelayCommand] private Task PatchConfig()      => RunPatch(_patch.PatchConfig);
    [RelayCommand] private Task RestoreConfig()    => RunPatch(_patch.RestoreConfig);

    // ── Update ────────────────────────────────────────────────────────────

    public void SetUpdateService(UpdateService svc) => _updateSvc = svc;

    [RelayCommand]
    private async Task RunUpdater()
    {
        if (UpdateInfo == null || UpdaterRunning || _updateSvc == null) return;
        UpdaterRunning = true;
        try { await _updateSvc.RunUpdaterAsync(UpdateInfo.Version); }
        catch { UpdaterRunning = false; }
    }

    // ── Wiki / GitHub ─────────────────────────────────────────────────────

    [RelayCommand]
    private void OpenWiki() =>
        OpenUrl?.Invoke("https://dqx-translation-project.github.io/");

    [RelayCommand]
    private void OpenGitHub() =>
        OpenUrl?.Invoke("https://github.com/dqx-translation-project/dqxclarity");

    [RelayCommand]
    private void OpenLogFolder()
    {
        try
        {
            var appDir = Path.GetDirectoryName(Environment.ProcessPath ?? "") ?? "";
            var logsDir = Path.Combine(appDir, "logs");
            if (!Directory.Exists(logsDir)) Directory.CreateDirectory(logsDir);
            Process.Start(new ProcessStartInfo(logsDir) { UseShellExecute = true });
        }
        catch { }
    }
}
