using System.Diagnostics;
using System.Text;

namespace DqxClarity.Translation.Backends;

// Writes every machine translation to logs/translations.log next to the exe,
// when "Log machine translations" is on (BackendFactory wraps the chosen
// backend in this). One block per request: when, which service and model, how
// long it took, then each line and its translation:
//
//   [2026-12-08 09:08:12.345] [ollama | gemma4:e4b] (1.14s | 1 line)
//     JP: アストルティアへようこそ！
//     EN: Welcome to Astoltia!
//
// The translation's label is the target language's code (EN, FR, ...); a line
// that came back untranslated shows <EMPTY>. The file is capped: past
// MaxLogBytes it's renamed to translations.old.log (replacing the previous one)
// and a new one is started.
//
// Suggested by a community member, who wrote the first version.
public sealed class VerboseLoggingBackend : ITranslationBackend, IDisposable
{
    internal const long MaxLogBytes = 10 * 1024 * 1024;

    // One lock for every instance: a backend is rebuilt on each Run, and an old
    // one can still be finishing a request while the new one starts.
    private static readonly object FileLock = new();

    private readonly string _label;
    private readonly string _languageLabel;
    private readonly string _logPath;

    public VerboseLoggingBackend(ITranslationBackend inner, string? model = null,
                                 string targetLanguageCode = "en", string? logPath = null)
    {
        Inner = inner;
        _label = string.IsNullOrWhiteSpace(model) ? inner.Name : $"{inner.Name} | {model.Trim()}";
        _languageLabel = (string.IsNullOrWhiteSpace(targetLanguageCode) ? "en" : targetLanguageCode.Trim()).ToUpperInvariant();
        var exeDir = Path.GetDirectoryName(Environment.ProcessPath ?? AppContext.BaseDirectory)
                     ?? AppContext.BaseDirectory;
        _logPath = logPath ?? Path.Combine(exeDir, "logs", "translations.log");
    }

    // The backend doing the translating (ClarityRuntime looks through this
    // wrapper to warm up the model).
    public ITranslationBackend Inner { get; }

    public string Name => Inner.Name;

    public Action<string>? OnError
    {
        get => Inner.OnError;
        set => Inner.OnError = value;
    }

    public IReadOnlyList<string> Translate(IReadOnlyList<string> phrases)
    {
        var timer = Stopwatch.StartNew();
        var results = Inner.Translate(phrases);
        timer.Stop();
        if (phrases.Count > 0)
            Write(Format(DateTime.Now, _label, _languageLabel, timer.Elapsed, phrases, results));
        return results;
    }

    internal static string Format(DateTime when, string label, string languageLabel, TimeSpan took,
                                  IReadOnlyList<string> phrases, IReadOnlyList<string> results)
    {
        var sb = new StringBuilder();
        var lines = phrases.Count == 1 ? "1 line" : $"{phrases.Count} lines";
        sb.Append($"[{when:yyyy-MM-dd HH:mm:ss.fff}] [{label}] ({took.TotalSeconds:0.00}s | {lines})\n");
        for (int i = 0; i < phrases.Count; i++)
        {
            var translated = i < results.Count ? OneLine(results[i]) : "";
            sb.Append($"  JP: {OneLine(phrases[i])}\n");
            sb.Append($"  {languageLabel}: {(translated.Length == 0 ? "<EMPTY>" : translated)}\n");
        }
        return sb.Append('\n').ToString();
    }

    private static string OneLine(string? text) =>
        (text ?? "").Replace("\r\n", "\\n").Replace("\n", "\\n").Replace("\r", "\\n");

    // Never lets logging get in the way of translating.
    private void Write(string block)
    {
        try
        {
            lock (FileLock)
            {
                var dir = Path.GetDirectoryName(_logPath);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                var file = new FileInfo(_logPath);
                if (file.Exists && file.Length > MaxLogBytes)
                    File.Move(_logPath, Path.ChangeExtension(_logPath, ".old.log"), overwrite: true);
                File.AppendAllText(_logPath, block, new UTF8Encoding(false));
            }
        }
        catch { }
    }

    public void Dispose() => (Inner as IDisposable)?.Dispose();
}
