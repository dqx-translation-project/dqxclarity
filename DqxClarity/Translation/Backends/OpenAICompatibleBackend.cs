using System.Net.Http;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace DqxClarity.Translation.Backends;

// Any server that speaks the OpenAI chat completions API (/v1/chat/completions):
// self-hosted ones such as llama.cpp's llama-server, Lemonade, LM Studio, vLLM,
// KoboldCpp, text-generation-webui, LocalAI, Jan and Ollama (its /v1 endpoint),
// and hosted ones such as OpenRouter or Groq. Only the server's address, the
// model name and, for servers that need one, an API key differ between them, so
// one backend covers them all.
//
// Optional, from the settings (see LlmShared):
//   custom prompt -- replaces the system prompt; "{language}" becomes the
//                    target language's name. Empty = the same prompt as ChatGPT.
//   parameters    -- a JSON object merged into every request: sampling settings
//                    that suit the model, e.g.
//                    {"temperature": 0.7, "top_p": 0.8, "top_k": 20, "min_p": 0},
//                    and server switches such as
//                    {"chat_template_kwargs": {"enable_thinking": false}}.
//                    Field names are the server's own.
//   batching      -- a text's lines go in one request as a JSON array.
// TranslateGemma models get their own prompt, one line per request.
public sealed class OpenAICompatibleBackend : ITranslationBackend, IModelWarmUp, IDisposable
{
    // Request fields the parameters can't replace: the conversation itself, and
    // streaming (the reply is read in one piece).
    private static readonly HashSet<string> Reserved = new(StringComparer.Ordinal) { "messages", "stream" };

    // Japanese kept readable in the request instead of \uXXXX escapes.
    private static readonly JsonSerializerOptions RequestJson = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private readonly HttpClient _http;
    private readonly string _url;
    private readonly string _model;
    private readonly string _language, _languageCode;
    private readonly string? _customPrompt;
    private readonly string _systemPrompt;
    private readonly bool _batch, _translateGemma;
    private readonly string? _params, _paramsError;
    private string? _loggedOnce;

    public OpenAICompatibleBackend(string baseUrl, string model, string apiKey,
                                   string targetLanguageName = "English", string targetLanguageCode = "en",
                                   string? customPrompt = null, bool batch = false, string? parameters = null)
    {
        _url = ChatCompletionsUrl(baseUrl);
        _model = (model ?? "").Trim();
        _language = targetLanguageName;
        _languageCode = targetLanguageCode;
        _customPrompt = customPrompt;
        _systemPrompt = LlmShared.SystemPrompt(customPrompt, targetLanguageName);
        _translateGemma = LlmShared.IsTranslateGemma(_model);
        _batch = batch && !_translateGemma;
        LlmShared.ParseParams(parameters, out _paramsError);
        _params = _paramsError == null ? parameters : null;
        // Local models can be slow, and the first request may have to load the model.
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(120) };
        if (!string.IsNullOrWhiteSpace(apiKey))
            _http.DefaultRequestHeaders.Add("Authorization", $"Bearer {apiKey.Trim()}");
    }

    public string Name => "openaicompat";

    public Action<string>? OnError { get; set; }

    // Accepts the server's address in any of the forms people copy from their
    // server's docs: http://host:port, http://host:port/v1, or the full
    // http://host:port/v1/chat/completions.
    internal static string ChatCompletionsUrl(string? baseUrl)
    {
        var url = (baseUrl ?? "").Trim().TrimEnd('/');
        if (url.EndsWith("/chat/completions", StringComparison.OrdinalIgnoreCase)) return url;
        if (url.EndsWith("/v1", StringComparison.OrdinalIgnoreCase)) return url + "/chat/completions";
        return url + "/v1/chat/completions";
    }

    // The request: the defaults, then the user's parameters over them.
    internal static JsonObject BuildBody(string model, string? systemPrompt, string userContent, string? parameters)
    {
        var messages = new JsonArray();
        if (systemPrompt != null) messages.Add(new JsonObject { ["role"] = "system", ["content"] = systemPrompt });
        messages.Add(new JsonObject { ["role"] = "user", ["content"] = userContent });
        var body = new JsonObject
        {
            ["messages"] = messages,
            ["temperature"] = 0.1,
            ["stream"] = false,
        };
        // Servers that serve a single model (llama-server) don't need a name;
        // the others reject a request without one.
        if (model.Length > 0) body["model"] = model;
        if (LlmShared.ParseParams(parameters, out _) is { } extra)
            LlmShared.DeepMerge(body, extra, Reserved);
        return body;
    }

    public IReadOnlyList<string> Translate(IReadOnlyList<string> phrases)
    {
        if (_paramsError != null)
            Report(_paramsError + " -- sending without them");

        if (_translateGemma)
            return LlmShared.Translate(phrases,
                line => Send(null, LlmShared.TranslateGemmaPrompt(line, _language, _languageCode, _customPrompt))
                        is { } reply ? LlmShared.CleanReply(reply) : null,
                batch: null);

        return LlmShared.Translate(phrases,
            line => Send(_systemPrompt, line) is { } reply ? LlmShared.CleanReply(reply) : null,
            _batch
                ? (Func<IReadOnlyList<string>, string?>)(lines =>
                      Send(_systemPrompt + LlmShared.BatchInstruction(lines.Count),
                           JsonSerializer.Serialize(lines, RequestJson)))
                : null);
    }

    // There's no standard "load the model" call in this API, so send one short
    // line with the same prompt and parameters as real translations, cut to a
    // single generated token: the server loads the model (Lemonade, LM Studio
    // and Ollama load on demand) with the settings real requests use, and
    // llama.cpp-based servers keep the system prompt cached for what follows.
    public bool WarmUp() =>
        (_translateGemma
            ? Send(null, LlmShared.TranslateGemmaPrompt(LlmShared.WarmUpLine, _language, _languageCode, _customPrompt),
                   LimitToOneToken)
            : Send(_systemPrompt, LlmShared.WarmUpLine, LimitToOneToken)) != null;

    internal static void LimitToOneToken(JsonObject body) => body["max_tokens"] = 1;

    // The reply's text, or null after a failed request (reported once per
    // distinct error).
    private string? Send(string? systemPrompt, string userContent, Action<JsonObject>? adjust = null)
    {
        try
        {
            var body = BuildBody(_model, systemPrompt, userContent, _params);
            adjust?.Invoke(body);
            using var content = new StringContent(body.ToJsonString(RequestJson), Encoding.UTF8, "application/json");
            using var resp = _http.PostAsync(_url, content).GetAwaiter().GetResult();
            var text = resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            if (!resp.IsSuccessStatusCode)
            {
                Report($"http {(int)resp.StatusCode} {resp.ReasonPhrase} from {_url}: {Truncate(text, 200)}");
                return null;
            }
            using var doc = JsonDocument.Parse(text);
            return doc.RootElement.GetProperty("choices")[0]
                .GetProperty("message").GetProperty("content").GetString() ?? "";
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
