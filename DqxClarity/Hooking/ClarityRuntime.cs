using System.Diagnostics;
using System.Runtime.InteropServices;
using DqxClarity.Data;
using DqxClarity.Packets;
using DqxClarity.Services;
using DqxClarity.Translation;
using DqxClarity.Updates;

namespace DqxClarity.Hooking;

// Top-of-stack object that owns the entire in-process translation runtime: the
// sqlite db, the translator + backend, the packet router/dispatcher, and the
// hook service that talks to PacketWarden.dll over the named pipe.
//
// Lifetime contract: construct before launching the game, call Start() to bring
// up the pipe server, then InjectInto(hProcess) once the game process exists.
// Dispose tears down the pipe.
public sealed class ClarityRuntime : IDisposable
{
    private readonly ClarityDb _db;
    private readonly Translator _translator;
    private readonly PacketDependencies _deps;
    private readonly DataPacketRouter.Dispatcher _dispatcher;
    private readonly MismatchReporter _mismatches;
    private readonly PacketWardenService _hook;
    private readonly WebText.WebScreens _web;
    private volatile string _backendName;   // stored with each web_text machine result
    private NativeLogTail? _logTail;
    private volatile bool _debugLogging; // changed live by SetDebugLogging
    private Action<string, bool>? _log;
    private Action<string, byte[], string, byte[]?, string?>? _debugPacket;

    // Where translation data comes from, per the active language pack:
    //   _customTranslationsUrl -- server-side translations repo link stored in the
    //                             pack (null = dqx-custom-translations)
    //   _languagePackPath      -- the pack file itself, which may bundle its own
    //                             name files (null = no pack; all downloaded)
    // Updates run one at a time: each wipes and refills m00_strings.
    private string? _customTranslationsUrl;
    private string? _languagePackPath;
    // Sources of the latest update started (not necessarily finished), so a Run
    // click during the startup download doesn't queue the same download again.
    private string _requestedSourcesKey = "";
    private readonly SemaphoreSlim _translationUpdateLock = new(1, 1);

    public ClarityRuntime(
        ITranslationBackend backend,
        bool debugLogging = false,
        bool translatePlayerNameplates = true,
        bool translateNpcNameplates = true,
        bool translateMonsterNameplates = true)
    {
        _debugLogging = debugLogging;
        _db = new ClarityDb(ClarityDb.DefaultDbPath());
        _db.CreateSchema();

        // Local file + db I/O only (no network), so this runs synchronously here --
        // mirrors main.py calling import_name_overrides() before anything else uses
        // the db, so the glossary loaded right below already reflects the user's
        // current name_overrides.json instead of needing a restart to pick it up.
        _db.ImportNameOverrides();

        var glossary = GlossaryCache.Load(_db);
        _translator = new Translator(backend, glossary);

        // Surface backend errors (bad api key, rate-limit, scrape regression,
        // etc.) to the user log so they don't silently fall back to "leave the
        // japanese on screen". _log is set later by StartWatchingForGame; the
        // closure reads it at invocation time, so wiring this here is safe.
        backend.OnError = msg => _log?.Invoke("[translate] " + msg, true);

        _deps = new PacketDependencies
        {
            Db = _db,
            Translator = _translator,
            Romanizer = new WanaKanaRomanizer(),  // p/invokes wanakana.dll; falls back to passthrough if missing
            TranslatePlayerNameplates = translatePlayerNameplates,
            TranslateNpcNameplates = translateNpcNameplates,
            TranslateMonsterNameplates = translateMonsterNameplates,
        };

        // A packet class that can't make sense of its bytes (e.g. the layout
        // changed in a game update) is left untouched and reported rather than
        // rewritten at wrong offsets -- see PacketGuard / MismatchReporter.
        // Reports land in <exe dir>/logs/packet_mismatches/; _log is read when a
        // report is filed, so it's fine that it isn't set yet.
        var exePath = Environment.ProcessPath ?? AppContext.BaseDirectory;
        var exeDir = Path.GetDirectoryName(exePath) ?? AppContext.BaseDirectory;
        _mismatches = new MismatchReporter(Path.Combine(exeDir, "logs", "packet_mismatches"))
        {
            Log = (message, isError) => _log?.Invoke(message, isError),
        };
        _deps.CornerTextLog = new UntranslatedTextLog(Path.Combine(exeDir, "logs", "corner_text.log"));
        _deps.AnnouncementLog = new UntranslatedTextLog(Path.Combine(exeDir, "logs", "announcements.log"));
        _dispatcher = PacketGuard.Wrap(DataPacketRouter.BuildDefaultDispatcher(_deps), _mismatches);

        _hook = new PacketWardenService(HandlePacket);
        _hook.PipeClientConnected += OnPipeConnected;
        _hook.PipeError += msg => _log?.Invoke(msg, true);

        // Shop and photo board text (web-API JSON, not packets), on its own pipe.
        // Cached per translation language, like the other translation caches.
        _backendName = backend.Name;
        _web = new WebText.WebScreens(_translator, ClarityDb.DefaultDbPath(),
            () => _backendName, () => _db.CacheLanguage);
    }

    public void SetDebugCallback(Action<string, byte[], string, byte[]?, string?> callback) => _debugPacket = callback;

    // Turns packet debug reporting on or off while the runtime is running. The
    // runtime is built once and outlives every Run click, so the value passed to
    // the constructor would otherwise stick until the launcher was restarted.
    public void SetDebugLogging(bool enabled) => _debugLogging = enabled;

    // The runtime is constructed once (EnsureNativeRuntime's guard means it's
    // never rebuilt) and stays alive for the rest of the process, so the
    // constructor's translatePlayerNameplates/etc. args only ever reflect
    // whatever the ini said at launcher startup. Settings.Run() saves a fresh
    // config to disk but never touches this already-running instance -- so
    // without this method, toggling a nameplate checkbox and hitting Run
    // would silently do nothing until the whole launcher app was restarted,
    // which is not what "hit Run" should feel like. Called from
    // MainViewModel.OnRunRequested with the live checkbox values every time
    // Run fires, so a toggle takes effect on the very next translated packet
    // -- no restart needed. (DebugLogging and the other constructor-time
    // settings don't get this treatment; only these three were reported as
    // silently not applying and are cheap/safe to patch live since nothing
    // else reads them except EntityPacket.Build().)
    public void UpdateNameplateSettings(bool translatePlayerNameplates, bool translateNpcNameplates, bool translateMonsterNameplates)
    {
        _deps.TranslatePlayerNameplates = translatePlayerNameplates;
        _deps.TranslateNpcNameplates = translateNpcNameplates;
        _deps.TranslateMonsterNameplates = translateMonsterNameplates;
    }

    // Same problem as UpdateNameplateSettings above, for name_overrides.json: this
    // runtime -- and the ImportNameOverrides() call in its constructor -- is built
    // once, up front, before the user has necessarily even opened the Overrides tab.
    // In main, every Run spawns a brand new python process that always re-imports
    // the file fresh; here, without this, the normal "edit overrides, click Save,
    // click Run" flow would silently keep using whatever the db looked like at
    // launcher startup until a full app restart. Called from
    // MainViewModel.OnRunRequested every time Run fires, alongside
    // UpdateNameplateSettings, so freshly-saved overrides take effect on the very
    // next translated packet -- no restart needed.
    // Same problem for the translation service: the backend (service, api key,
    // model, url) is built once when the runtime is, so changing it in Settings and
    // clicking Run kept using the old one until the launcher was restarted.
    // Called from MainViewModel.OnRunRequested with a backend built from the
    // current Settings.
    public void UpdateBackend(ITranslationBackend backend)
    {
        backend.OnError = msg => _log?.Invoke("[translate] " + msg, true);
        _translator.UpdateBackend(backend);
        _backendName = backend.Name;
        WarmUpModel(backend);
    }

    // Local LLMs (Ollama, OpenAI-compatible servers) load their model on the
    // first request, which can take many seconds; load it now, in the
    // background, so the first line of dialogue doesn't wait for it. A failure
    // is reported through OnError like any other request.
    private void WarmUpModel(ITranslationBackend backend)
    {
        if (backend is Translation.Backends.VerboseLoggingBackend logged) backend = logged.Inner;
        if (backend is not Translation.Backends.IModelWarmUp warm) return;
        _ = Task.Run(() =>
        {
            var timer = Stopwatch.StartNew();
            _log?.Invoke("Loading the translation model...", false);
            if (warm.WarmUp())
                _log?.Invoke($"Translation model ready ({timer.Elapsed.TotalSeconds:0.0} s).", false);
        });
    }

    // The active language pack's text settings (ClpkTextOptions): whether
    // translated text is kept as-is instead of being reduced to plain ASCII, and
    // the NPC dialogue box size. Same reason as UpdateBackend: the runtime
    // outlives every Run click, so MainViewModel.OnRunRequested pushes the
    // current pack's values in each time.
    // Language the translation caches (dialog, quests, walkthrough,
    // story_so_far) are read and written in -- the translation target language,
    // so each language keeps its own translations (see ClarityDb). Set when the
    // runtime is built and on every Run click, before RefreshNameOverrides,
    // whose reactivation rebuilds story_so_far in this language.
    public void UpdateTranslationLanguage(string languageCode)
    {
        _db.CacheLanguage = languageCode;
    }

    public void UpdateTextOptions(Models.ClpkTextOptions options)
    {
        _translator.UpdateTextOptions(options.DisableTextNormalization);
        _deps.DialogueCharsPerLine = options.MaxCharsPerLine;
        _deps.DialogueLinesPerBox = options.MaxLinesPerBox;
    }

    public void RefreshNameOverrides()
    {
        _db.ImportNameOverrides();
        _translator.UpdateGlossary(GlossaryCache.Load(_db));

        // The player/MyTown name lookup dict is ALSO cached lazily, separately
        // from the glossary (PacketDependencies._m00Cache, populated the first
        // time PlayerContext resolves the active character) -- and unlike the
        // glossary reload above, re-importing the db does nothing to that
        // cache or to the EnPlayerName/EnSiblingName PlayerContext already
        // resolved. Without these two calls, a character that already
        // activated earlier in this session (the common case -- it happens
        // almost immediately after login, automatically) would keep showing
        // whatever name resolution happened BEFORE this refresh no matter how
        // many times overrides are edited and Run is clicked, until the game
        // process fully exits and the launcher rebuilds the whole runtime
        // from scratch. See PlayerContext.ForceReactivate's doc comment.
        _deps.InvalidateM00Cache();
        _deps.PlayerContext.ForceReactivate(_deps);
    }

    // customTranslationsUrl: the active language pack's custom translations repo
    // link, or null for dqx-custom-translations. languagePackPath: that pack's
    // file, for the name files it may bundle, or null.
    public void Start(string? customTranslationsUrl = null, string? languagePackPath = null)
    {
        PacketWardenService.EnsureExtracted();
        _hook.StartPipe();
        _web.Start();
        _customTranslationsUrl = customTranslationsUrl;
        _languagePackPath = languagePackPath;
        _requestedSourcesKey = SourcesKey(customTranslationsUrl, languagePackPath);
        _ = UpdateTranslationDataAsync();
    }

    // Called on every Run click with the current top language pack. The
    // translation data was loaded when the runtime started, so if the pack now
    // points somewhere else -- another pack, a different repo link, or the same
    // pack file updated since -- load it again. Nothing changed -> nothing to do.
    public void UpdateTranslationSources(string? customTranslationsUrl, string? languagePackPath)
    {
        _customTranslationsUrl = customTranslationsUrl;
        _languagePackPath = languagePackPath;
        var key = SourcesKey(customTranslationsUrl, languagePackPath);
        if (string.Equals(key, _requestedSourcesKey, StringComparison.Ordinal))
            return;
        _requestedSourcesKey = key;

        _log?.Invoke("Language pack changed; loading translation data again.", false);
        _ = UpdateTranslationDataAsync();
    }

    // Identifies what one update loaded: the repo zip, plus the pack file and
    // when it was last written (so an updated pack counts as a change).
    private static string SourcesKey(string? customTranslationsUrl, string? languagePackPath)
    {
        var zip = TranslationConstants.ResolveCustomTranslationsZipUrl(customTranslationsUrl);
        if (string.IsNullOrEmpty(languagePackPath)) return zip;
        long stamp = 0;
        try { stamp = File.GetLastWriteTimeUtc(languagePackPath).Ticks; } catch { }
        return $"{zip}|{languagePackPath}|{stamp}";
    }

    // Refreshes clarity_dialog.db (m00_strings, glossary, fixed_dialog_template, walkthrough,
    // quests, story_so_far_template) from the two upstream translation-data sources —
    // port of update.py's download_custom_files(). Main's python engine ran this
    // synchronously before anything else on every run; here it's fire-and-forget so
    // launcher/game startup isn't blocked on a network round-trip. Safe to race against
    // early gameplay: m00_strings/npc lookups in DataPacketRouter are cached lazily per-key
    // on first use, well after the game has finished booting, and the glossary — the one
    // piece loaded eagerly in this constructor — is explicitly reloaded into the live
    // Translator below so this session doesn't need a restart to pick up fresh data.
    private async Task UpdateTranslationDataAsync()
    {
        await _translationUpdateLock.WaitAsync().ConfigureAwait(false);

        // Read once, so the log below describes what was actually loaded.
        var link = _customTranslationsUrl;
        var packPath = _languagePackPath;
        var custom = TranslationConstants.TryGetCustomTranslationsZipUrl(link, out var customZip);
        // Custom translations bundled in the pack win over its link and the default.
        var packSuppliedCustom = TranslationUpdater.PackHasCustomTranslations(packPath);
        try
        {
            var result = await new TranslationUpdater(_db, ClarityDb.DefaultDbPath())
                .RunAsync(custom ? customZip : null, packPath).ConfigureAwait(false);
            packSuppliedCustom = result.CustomTranslationsFromPack;

            // TranslationUpdater's custom translations import (ImportCustomPartsAsync) does an
            // unconditional, unscoped "DELETE FROM m00_strings" before re-ingesting
            // its own categories -- mirroring main's download_custom_files(), which
            // does the exact same wholesale wipe+rebuild. That wipe also destroys
            // whatever ImportNameOverrides() wrote into m00_strings (the
            // 'local_player_names'/'local_mytown_names' rows) at construction time,
            // every single time this update runs -- which is basically every
            // launch. main.py never hits this because it always calls
            // download_custom_files() BEFORE import_name_overrides(), in that exact
            // order, in main() (see app/main.py) -- the wipe always happens first,
            // then overrides get layered back on top. Re-running the import here,
            // right after the wipe-capable update finishes, restores that same
            // ordering so name overrides actually survive instead of silently
            // vanishing on every launch (the constructor's own ImportNameOverrides()
            // call only protects the window before this update finishes running).
            _db.ImportNameOverrides();
            _translator.UpdateGlossary(GlossaryCache.Load(_db));
            _log?.Invoke("Translation data updated.", false);
            if (result.CustomTranslationsFromPack)
                _log?.Invoke("Using custom translations bundled in the language pack.", false);
            else if (custom)
                _log?.Invoke($"Using custom translations from the language pack's link: {link}", false);
            if (result.NameFilesFromPack > 0)
                _log?.Invoke($"Using {result.NameFilesFromPack} of {TranslationConstants.TranslationFiles.Length} name files " +
                             "(monsters, NPCs, items, ...) from the language pack.", false);
            foreach (var warning in result.Warnings)
                _log?.Invoke(warning, true);
        }
        catch (Exception ex)
        {
            _log?.Invoke(custom && !packSuppliedCustom
                ? $"Failed to update translation data from the language pack's custom translations ({link}): {ex.Message}"
                : $"Failed to update translation data: {ex.Message}", true);
        }
        finally
        {
            if (link != null && !custom && !packSuppliedCustom)
                _log?.Invoke($"The language pack's custom translations link isn't a GitHub repo link or an https .zip link ({link}); used the default translations instead.", true);
            _translationUpdateLock.Release();
            // Finished either way (a failed update just means the existing data is used).
            _translationDataDone = true;
            TryAnnounceReady();
        }
    }

    // Called by the launch path (GameLaunchService's postInject) with the handle of the
    // game it just started. On success, record the pid so the background watcher
    // treats this game as already injected instead of injecting a second time.
    public bool InjectInto(IntPtr hProcess)
    {
        var ok = PacketWardenService.InjectInto(hProcess);
        if (ok)
        {
            var pid = GetProcessId(hProcess);
            if (pid != 0)
            {
                Volatile.Write(ref _lastInjectedPid, (int)pid);
                CheckDragonHook((int)pid, _log);
            }
        }
        return ok;
    }

    // In the background: warns in the log when DragonHook (the game folder's
    // version.dll) didn't load, and why (see DragonHookCheck).
    private static void CheckDragonHook(int pid, Action<string, bool>? log)
    {
        if (log == null) return;
        _ = Task.Run(async () =>
        {
            try
            {
                if (await DragonHookCheck.CheckAsync(pid).ConfigureAwait(false) is { } lines)
                    foreach (var line in lines) log(line, true);
            }
            catch { /* a diagnostic: never in the way */ }
        });
    }

    // Final "all set" line: printed once, after BOTH the translation data update has finished
    // AND the game's hook dll has connected to the pipe, whichever happens last. A runtime
    // lives for one game session (it is rebuilt after the game exits), so "once" is enough.
    private volatile bool _translationDataDone;
    private volatile bool _pipeConnected;
    private int _readyAnnounced;

    private void OnPipeConnected()
    {
        _pipeConnected = true;
        // The dll's own "pipe connected" line reaches the log through a 250 ms file tail;
        // wait a moment so this message lands after it instead of before it.
        _ = Task.Run(async () =>
        {
            await Task.Delay(750).ConfigureAwait(false);
            TryAnnounceReady();
        });
    }

    private void TryAnnounceReady()
    {
        if (!_translationDataDone || !_pipeConnected) return;
        if (Interlocked.Exchange(ref _readyAnnounced, 1) != 0) return;
        _log?.Invoke("Done! Keep this window open (minimize it) and have fun on your adventure!", false);
    }

    // Fired by the watcher loop when the previously-injected DQXGame.exe pid
    // disappears. Owners (MainViewModel) hook this to run the same teardown
    // sequence as the user-initiated Stop button.
    public event Action? GameExited;

    public void Stop()
    {
        _watchCts?.Cancel();
        _logTail?.Stop();
        _hook.StopPipe();
        _web.Stop();
    }

    public void Dispose()
    {
        _watchCts?.Cancel();
        _logTail?.Dispose();
        _hook.Dispose();
        _web.Dispose();
    }

    // Background watcher: polls for DQXGame.exe. On finding a new pid we haven't injected
    // into yet, opens the process with full rights, calls InjectInto, and
    // updates _lastInjectedPid so a fresh game launch retriggers injection.
    private CancellationTokenSource? _watchCts;
    private int _lastInjectedPid;

    public void StartWatchingForGame(Action<string, bool> log)
    {
        _log = log;
        _watchCts?.Cancel();
        _watchCts = new CancellationTokenSource();
        var ct = _watchCts.Token;
        Task.Run(async () => await WatchLoop(log, ct), ct);

        // Start tailing the native dll's log file so its progress (signature
        // scan, hook install, pipe connect, parser errors) appears in the c#
        // log view too. Path mirrors what PacketWarden.cpp Log() writes to:
        // <exe-dir>/logs/packetwarden.log.
        var exe = Environment.ProcessPath ?? AppContext.BaseDirectory;
        var dir = Path.GetDirectoryName(exe) ?? AppContext.BaseDirectory;
        var nativeLog = Path.Combine(dir, "logs", "packetwarden.log");
        _logTail = new NativeLogTail(nativeLog, line =>
            log("[hook] " + StripTimestamp(line), false));
        _logTail.Start();
    }

    // The native dll prefixes each line with "YYYY-MM-DD HH:MM:SS ". Strip it
    // since the c# log view already shows timestamps on its own row.
    private static string StripTimestamp(string line)
    {
        if (line.Length > 20 && line[4] == '-' && line[7] == '-' && line[10] == ' '
            && line[13] == ':' && line[16] == ':' && line[19] == ' ')
            return line[20..];
        return line;
    }

    private async Task WatchLoop(Action<string, bool> log, CancellationToken ct)
    {
        log("Watching for DQXGame.exe…", false);
        while (!ct.IsCancellationRequested)
        {
            Process[] procs = Array.Empty<Process>();
            try
            {
                procs = Process.GetProcessesByName("DQXGame");

                // Game-exit detection: if we previously injected into a pid and
                // it no longer exists, fire GameExited and stop watching. The
                // owner (MainViewModel) will dispose the runtime, which in turn
                // cancels this loop via _watchCts.
                if (_lastInjectedPid != 0 && !procs.Any(p => p.Id == _lastInjectedPid))
                {
                    log($"DQXGame.exe (pid {_lastInjectedPid}) exited; stopping translation runtime.", false);
                    if (SaveRecentChanges("the game closed") is { } saved)
                        log($"The packets dqxclarity changed last are in {saved} (useful if the game crashed).", false);
                    GameExited?.Invoke();
                    return;
                }

                if (procs.Length > 0 && procs[0].Id != _lastInjectedPid)
                {
                    var pid = procs[0].Id;
                    // let the game finish its early loader steps.
                    await Task.Delay(2000, ct).ConfigureAwait(false);

                    // The launch path may have injected this game while we waited.
                    if (Volatile.Read(ref _lastInjectedPid) == pid) continue;

                    var h = OpenProcess(PROCESS_ALL_ACCESS, false, (uint)pid);
                    if (h == IntPtr.Zero)
                    {
                        log($"OpenProcess({pid}) failed (win32 err {Marshal.GetLastWin32Error()}). " +
                            "If dqx is elevated, the launcher needs to be too.", true);
                        await Task.Delay(2000, ct).ConfigureAwait(false);
                    }
                    else
                    {
                        log($"Found DQXGame.exe (pid {pid}); injecting PacketWarden.dll", false);
                        var ok = PacketWardenService.InjectInto(h, msg => log("  " + msg, true));
                        CloseHandle(h);
                        if (ok)
                        {
                            _lastInjectedPid = pid;
                            log("Injected successfully.", false);
                            CheckDragonHook(pid, log);
                        }
                        else
                        {
                            log("Injection failed; will retry.", true);
                            await Task.Delay(2000, ct).ConfigureAwait(false);
                        }
                    }
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { log($"watch loop error: {ex.Message}", true); }
            finally
            {
                foreach (var p in procs) p.Dispose();
            }

            try { await Task.Delay(500, ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }

    private const uint PROCESS_ALL_ACCESS = 0x1F0FFF;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inheritHandle, uint pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetProcessId(IntPtr hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);

    private byte[]? HandlePacket(ReadOnlyMemory<byte> packet)
    {
        try
        {
            var raw = packet.ToArray();
            var gp = new GamePacket(raw);
            gp.Parse(_dispatcher);
            var result = gp.ModifiedData;

            var wantDebug = _debugLogging && _debugPacket != null;
            if (wantDebug || result != null)
            {
                // Slice raw + modified down to just-the-packet bytes (no trailing
                // stream remainder) so the debug grid shows exactly what GamePacket
                // considers this packet. For non-data packets where OriginalSize
                // is null (ping/pong/ackn, type 4 in forward-all mode), fall back
                // to the full buffer length.
                var rawSize = gp.OriginalSize.HasValue && gp.OriginalSize.Value <= (uint)raw.Length
                    ? (int)gp.OriginalSize.Value
                    : raw.Length;
                var rawSlice = rawSize == raw.Length ? raw : raw.AsSpan(0, rawSize).ToArray();

                byte[]? modSlice = null;
                int modSize = 0;
                if (result != null)
                {
                    modSize = gp.ModifiedPacketSize.HasValue && gp.ModifiedPacketSize.Value <= result.Length
                        ? gp.ModifiedPacketSize.Value
                        : result.Length;
                    modSlice = modSize == result.Length ? result : result.AsSpan(0, modSize).ToArray();
                }

                var typeName = ExtractPacketTypeName(raw);
                if (modSlice != null) RememberChange(typeName, rawSlice, modSlice);
                if (wantDebug)
                {
                    var modifiedHex = modSlice != null ? FormatHexDump(modSlice) : null;
                    _debugPacket!(typeName, rawSlice, FormatHexDump(rawSlice), modSlice, modifiedHex);
                }
            }

            return result;
        }
        catch (Exception ex)
        {
            if (_debugLogging && _log != null)
                _log($"[debug] packet handler error: {ex.Message}", true);
            return null;
        }
    }

    // ---- last changed packets ---------------------------------------------------
    //
    // The packets dqxclarity changed most recently, kept in memory. When the
    // game closes they're written to logs/last_changed_packets.txt, so if it
    // crashed, the packet that crashed it -- if it was one dqxclarity changed --
    // is almost certainly among the last few there, with the original and the
    // changed bytes side by side. (The Debug tab can't help after a crash: the
    // log view goes back to Settings when the game exits.)

    private const int RememberedChanges = 40;
    private readonly Queue<(DateTime When, string Type, byte[] Original, byte[] Modified)> _recentChanges = new();

    private void RememberChange(string type, byte[] original, byte[] modified)
    {
        lock (_recentChanges)
        {
            if (_recentChanges.Count == RememberedChanges) _recentChanges.Dequeue();
            _recentChanges.Enqueue((DateTime.Now, type, original, modified));
        }
    }

    // Writes the remembered packets (oldest first) and returns the file's path,
    // or null when there are none or it couldn't be written.
    private string? SaveRecentChanges(string reason)
    {
        (DateTime When, string Type, byte[] Original, byte[] Modified)[] changes;
        lock (_recentChanges)
        {
            changes = _recentChanges.ToArray();
            _recentChanges.Clear();
        }
        if (changes.Length == 0) return null;
        try
        {
            var exeDir = Path.GetDirectoryName(Environment.ProcessPath ?? AppContext.BaseDirectory)
                         ?? AppContext.BaseDirectory;
            var path = Path.Combine(exeDir, "logs", "last_changed_packets.txt");
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var sb = new System.Text.StringBuilder();
            sb.Append($"The last {changes.Length} packets dqxclarity changed, oldest first ({reason}, {DateTime.Now:yyyy-MM-dd HH:mm:ss}).\n");
            sb.Append("If the game crashed because of one of them, it is most likely one of the last few.\n\n");
            for (int i = 0; i < changes.Length; i++)
            {
                var (when, type, original, modified) = changes[i];
                sb.Append($"#{i + 1}  {when:HH:mm:ss.fff}  {type}  ({original.Length} bytes -> {modified.Length} bytes)\n");
                sb.Append("original:\n").Append(FormatHexDump(original)).Append('\n');
                sb.Append("changed to:\n").Append(FormatHexDump(modified)).Append("\n\n");
            }
            File.WriteAllText(path, sb.ToString());
            return path;
        }
        catch { return null; }
    }

    private static string ExtractPacketTypeName(byte[] raw)
    {
        if (raw.Length == 0) return "Empty";

        var type = raw[0] >> 4;
        if (type != 0) return type switch
        {
            1 => "Ping",
            2 => "Pong",
            3 => "Ackn",
            _ => $"Type{type}",
        };

        var sizeId = raw[0] & 0x0F;
        int payloadStart = sizeId switch
        {
            0 => 2,
            1 => 3,
            _ => 5,
        };

        if (raw.Length < payloadStart + 3) return "Data (too short)";

        var opCode = raw[payloadStart];
        var marker = (ushort)((raw[payloadStart + 1] << 8) | raw[payloadStart + 2]);
        byte[]? payloadData = raw.Length > payloadStart + 3
            ? raw.AsSpan(payloadStart + 3).ToArray()
            : null;
        return DataPacketRouter.GetPacketName(opCode, marker, payloadData);
    }

    private static string FormatHexDump(byte[] data)
    {
        var sb = new System.Text.StringBuilder();

        for (int i = 0; i < data.Length; i += 16)
        {
            sb.Append($"  {i:X8}  ");

            int count = Math.Min(16, data.Length - i);
            for (int j = 0; j < 16; j++)
            {
                if (j == 8) sb.Append(' ');
                if (j < count)
                    sb.Append($"{data[i + j]:X2} ");
                else
                    sb.Append("   ");
            }

            sb.Append(" |");
            for (int j = 0; j < count; j++)
            {
                var b = data[i + j];
                sb.Append(b is >= 0x20 and <= 0x7E ? (char)b : '.');
            }
            sb.Append('|');

            if (i + 16 < data.Length)
                sb.AppendLine();
        }

        return sb.ToString();
    }
}
