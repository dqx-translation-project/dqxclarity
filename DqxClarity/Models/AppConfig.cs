using CommunityToolkit.Mvvm.ComponentModel;

namespace DqxClarity.Models;

public class LauncherConfig
{
    public bool NameplatesPlayer { get; set; } = true;
    public bool NameplatesNpc { get; set; } = true;
    public bool NameplatesMonster { get; set; } = true;
    public bool DebugLogging { get; set; }
    public bool CommunityLogging { get; set; }
    public bool SimultaneousLaunch { get; set; }
    public bool DirectLogin { get; set; }
    public int DirectLoginAccountNumber { get; set; }
    public string Theme { get; set; } = "rosie";
    public bool SeenWelcomeMessage { get; set; }
    public bool BannerCollapsed { get; set; }
    public bool AutoUpdateOnLaunch { get; set; }

    // ── Language packs (CLPK / DragonHook) ─────────────────────────────
    public bool LanguagePackFirstRunDone { get; set; }
    public bool AutomaticLanguagePackUpdates { get; set; } = true;
    public List<string> ActiveLanguagePacks { get; set; } = [];

    // Hidden from the GUI, must be entered in the .ini file manually.
    public bool DisableTranslations { get; set; }
}

/// <summary>A scanned language pack (.clpk) entry shown in the Language tab's list. Observable so
/// the list UI (active checkbox, update status, etc.) updates live as scans/downloads/updates run.</summary>
public partial class LanguagePack : ObservableObject
{
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(LanguageDisplay))]
    private string _language = "";

    /// <summary>Human-readable language name (e.g. "English"); this is the pack's display identity.</summary>
    public string LanguageDisplay => LanguageNames.DisplayName(Language);

    [ObservableProperty] private string _author = "";
    [ObservableProperty] private string _updated = "";   // display form of the CLPK builtAt timestamp
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private string _path = "";
    [ObservableProperty] private string _downloadUrl = "";
    [ObservableProperty] private bool _hasUpdate;
    [ObservableProperty] private bool _isActive;
    [ObservableProperty] private bool _canActivate;
}

public class TranslationConfig
{
    public string TranslateService   { get; set; } = "none";
    public string TranslateKey       { get; set; } = "";
    public string ChatGptModel       { get; set; } = "gpt-4o-mini";
    public bool   LogTranslations    { get; set; }   // logs/translations.log (VerboseLoggingBackend)
    public string OllamaUrl          { get; set; } = "http://localhost:11434";
    public string OllamaModel        { get; set; } = "llama3";
    public string OllamaPrompt       { get; set; } = "";   // empty = the built-in prompt
    public bool   OllamaBatch        { get; set; }
    public string OllamaParams       { get; set; } = "";   // JSON object of extra request fields
    // "OpenAI-compatible" service: any server with a /v1/chat/completions API.
    public string OpenAiCompatUrl    { get; set; } = "http://localhost:8080/v1";
    public string OpenAiCompatModel  { get; set; } = "";
    public string OpenAiCompatKey    { get; set; } = "";
    public string OpenAiCompatPrompt { get; set; } = "";   // empty = the built-in prompt
    public bool   OpenAiCompatBatch  { get; set; }
    public string OpenAiCompatParams { get; set; } = "";   // JSON object of extra request fields
    public string LibreTranslateUrl  { get; set; } = "https://libretranslate.com";
    public bool   EnableCommunityApi { get; set; }
    public string CommunityApiKey    { get; set; } = "";

    public string TargetLanguage     { get; set; } = "en";
    public string TargetLanguageName { get; set; } = "English";

    // Text settings from the top active language pack's CLPK header (see
    // ClpkTextOptions). Not stored in user_settings.ini: they are read from the
    // pack each time Run is clicked, so updating a pack updates them too.
    public ClpkTextOptions TextOptions { get; set; } = ClpkTextOptions.Default;

    // The custom translations repo link from the same pack's header, as stored
    // (null = none). Resolved to a download with
    // TranslationConstants.ResolveCustomTranslationsZipUrl. Not in the ini either.
    public string? CustomTranslationsUrl { get; set; }

    // Full path of that same top active pack (null = none), for the name files
    // it may bundle (TranslationConstants.PackDataFolder). Not in the ini.
    public string? LanguagePackPath { get; set; }
}

public class GameConfig
{
    public string InstallDirectory { get; set; } = "";
    public string SaveFolderPath { get; set; } = "";
}

public class SavedPlayer
{
    public int Number { get; set; }
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
    public bool IsTrialAccount { get; set; }
    public string DisplayName => IsTrialAccount ? "Easy Play Account" : Username;
}

public class AppConfig
{
    public LauncherConfig Launcher { get; set; } = new();
    public TranslationConfig Translation { get; set; } = new();
    public GameConfig Game { get; set; } = new();
    public List<SavedPlayer> Players { get; set; } = new();
}
