using System.Net.Http;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace DqxClarity.Translation.Backends;

// Local ollama instance, Ollama's own /api/generate endpoint. One request per
// phrase by default, prompt-template embedding the source text.
//
// Optional, from the settings (see LlmShared):
//   custom prompt -- sent as Ollama's "system" prompt, with the text alone as
//                    the prompt; "{language}" becomes the target language.
//   parameters    -- a JSON object merged into every request, in Ollama's own
//                    terms. Sampling settings may be written at the top level
//                    for convenience -- {"temperature": 0.7, "num_ctx": 4096}
//                    -- and are moved into "options", where Ollama reads them;
//                    request fields such as "keep_alive" and "think" stay where
//                    they are: {"keep_alive": "1h", "think": false}.
//   batching      -- a text's lines go in one request as a JSON array.
// Defaults, which the parameters can change: thinking off ("think": false --
// a translation doesn't need it, and it would make every line slow) and the
// model kept loaded for an hour after the last request ("keep_alive": "1h"),
// so it isn't unloaded between quiet stretches of play.
// TranslateGemma models get their own prompt, one line per request.
public sealed class OllamaBackend : ITranslationBackend, IModelWarmUp, IDisposable
{
    // {0} = target language name, {1} = the text.
    private static readonly string PromptTemplate =
        "Translate the following Dragon Quest X dialogue from Japanese to {0}. " +
        "Keep it localized and immersive. " + LlmShared.TagRule + " Return only the translated text.\n\n\"{1}\"";

    // Fields of Ollama's /api/generate request. Anything else in the user's
    // parameters is a model option and goes into "options".
    private static readonly HashSet<string> RequestFields = new(StringComparer.Ordinal)
    {
        "model", "prompt", "suffix", "images", "format", "options", "system",
        "template", "stream", "raw", "keep_alive", "context", "think",
    };

    // The text and the instructions come from dqxclarity; the reply is read in
    // one piece.
    private static readonly HashSet<string> Reserved = new(StringComparer.Ordinal)
    {
        "prompt", "system", "stream", "raw", "template", "context", "images", "suffix",
    };

    internal const string DefaultKeepAlive = "1h";

    private static readonly JsonSerializerOptions RequestJson = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private readonly HttpClient _http;
    private readonly string _url;
    private readonly string _model;
    private readonly string _lang, _langCode;
    private readonly string? _customPrompt;
    private readonly bool _batch, _translateGemma;
    private readonly string? _params, _paramsError;
    private string? _loggedOnce;

    public OllamaBackend(string baseUrl, string model, string targetLanguageName = "English",
                         string targetLanguageCode = "en",
                         string? customPrompt = null, bool batch = false, string? parameters = null)
    {
        _lang = targetLanguageName;
        _langCode = targetLanguageCode;
        _url = baseUrl.TrimEnd('/') + "/api/generate";
        _model = string.IsNullOrEmpty(model) ? "llama3" : model;
        _customPrompt = string.IsNullOrWhiteSpace(customPrompt) ? null : customPrompt;
        _translateGemma = LlmShared.IsTranslateGemma(_model);
        _batch = batch && !_translateGemma;
        LlmShared.ParseParams(parameters, out _paramsError);
        _params = _paramsError == null ? parameters : null;
        // The first request may have to load the model.
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(120) };
    }

    public string Name => "ollama";

    public Action<string>? OnError { get; set; }

    // The request: the defaults, then the user's parameters over them, their
    // model options moved into "options".
    internal static JsonObject BuildBody(string model, string? system, string prompt, string? parameters)
    {
        var body = new JsonObject
        {
            ["model"] = model,
            ["prompt"] = prompt,
            ["stream"] = false,
            ["think"] = false,
            ["keep_alive"] = DefaultKeepAlive,
            ["options"] = new JsonObject { ["temperature"] = 0.1 },
        };
        if (system != null) body["system"] = system;
        if (LlmShared.ParseParams(parameters, out _) is { } extra)
        {
            var options = new JsonObject();
            foreach (var (name, value) in extra.ToList())
                if (!RequestFields.Contains(name)) options[name] = value?.DeepClone();
            foreach (var name in options.Select(p => p.Key).ToList()) extra.Remove(name);
            if (options.Count > 0) extra["options"] = extra["options"] is JsonObject given
                ? Merged(options, given) : options;
            LlmShared.DeepMerge(body, extra, Reserved);
        }
        return body;
    }

    // Top-level options first, then the ones written inside "options" over them.
    private static JsonObject Merged(JsonObject first, JsonObject second)
    {
        var result = (JsonObject)first.DeepClone();
        LlmShared.DeepMerge(result, second);
        return result;
    }

    public IReadOnlyList<string> Translate(IReadOnlyList<string> phrases)
    {
        if (_paramsError != null)
            Report(_paramsError + " -- sending without them");

        if (_translateGemma)
            return LlmShared.Translate(phrases,
                line => SendLine(line) is { } reply ? LlmShared.CleanReply(reply) : null,
                batch: null);

        return LlmShared.Translate(phrases,
            line => SendLine(line) is { } reply ? LlmShared.CleanReply(reply) : null,
            _batch
                ? (Func<IReadOnlyList<string>, string?>)(lines =>
                      Send(LlmShared.SystemPrompt(_customPrompt, _lang) + LlmShared.BatchInstruction(lines.Count),
                           JsonSerializer.Serialize(lines, RequestJson)))
                : null);
    }

    // One line, sent the way it would be on its own: TranslateGemma's prompt,
    // or the custom prompt as the system prompt with the line as the prompt, or
    // (neither) the original template with the line inside it.
    private string? SendLine(string line, Action<JsonObject>? adjust = null)
    {
        if (_translateGemma)
            return Send(null, LlmShared.TranslateGemmaPrompt(line, _lang, _langCode, _customPrompt), adjust);
        if (_customPrompt != null)
            return Send(LlmShared.SystemPrompt(_customPrompt, _lang), line, adjust);
        return Send(null, string.Format(PromptTemplate, _lang, line), adjust);
    }

    // A real one-line request with the user's prompt and parameters, cut to a
    // single generated token. Ollama starts the model with the request's
    // options (num_ctx in particular): loading it with different ones would
    // make the first real line reload it, which takes seconds. The prompt is
    // also processed once, so later requests start from Ollama's cache.
    public bool WarmUp() => SendLine(LlmShared.WarmUpLine, LimitToOneToken) != null;

    internal static void LimitToOneToken(JsonObject body)
    {
        if (body["options"] is not JsonObject options) body["options"] = options = new JsonObject();
        options["num_predict"] = 1;
    }

    // The reply's text, or null after a failed request (reported once per
    // distinct error).
    private string? Send(string? system, string prompt, Action<JsonObject>? adjust = null)
    {
        try
        {
            var body = BuildBody(_model, system, prompt, _params);
            adjust?.Invoke(body);
            using var content = new StringContent(body.ToJsonString(RequestJson), Encoding.UTF8, "application/json");
            using var resp = _http.PostAsync(_url, content).GetAwaiter().GetResult();
            var text = resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            if (!resp.IsSuccessStatusCode)
            {
                Report($"http {(int)resp.StatusCode} {resp.ReasonPhrase}: {Truncate(text, 200)}");
                return null;
            }
            using var doc = JsonDocument.Parse(text);
            return doc.RootElement.TryGetProperty("response", out var r) ? r.GetString() ?? "" : "";
        }
        catch (Exception ex)
        {
            Report($"{ex.GetType().Name}: {ex.Message}");
            return null;
        }
    }

    private void Report(string msg)
    {
        if (_loggedOnce == msg) return;
        _loggedOnce = msg;
        OnError?.Invoke($"[{Name}] {msg}");
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s.Substring(0, max) + "…";

    public void Dispose() => _http.Dispose();
}
