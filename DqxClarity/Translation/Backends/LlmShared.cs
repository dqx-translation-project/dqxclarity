using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace DqxClarity.Translation.Backends;

// A backend whose model is worth loading ahead of the first translation: a
// local model can take many seconds to load, which would otherwise land on the
// first line of dialogue. ClarityRuntime calls WarmUp in the background on each
// Run. True when the model answered.
internal interface IModelWarmUp
{
    bool WarmUp();
}

// What the LLM backends (OpenAICompatibleBackend, OllamaBackend) share: the
// system prompt, the user's model parameters, batching several lines into one
// request, TranslateGemma's own prompt, and cleaning up a model's reply.
internal static class LlmShared
{
    internal const int MaxBatchLines = 20;

    // Reasoning models (Qwen3, DeepSeek-R1, ...) may put their thinking in the
    // reply ahead of the answer.
    private static readonly Regex ThinkBlock = new(
        @"<think>.*?</think>", RegexOptions.Singleline | RegexOptions.Compiled);

    // ---- prompt ---------------------------------------------------------------

    // Translator swaps the game's inline placeholders (the sibling word, names,
    // titles, card suits) for short codes like <&7_aa> before sending a line,
    // and back afterwards (PlaceholderTags); the model has to leave them be.
    // Added to every prompt, the built-in ones and custom ones.
    internal const string TagRule =
        "Keep codes in angle brackets, such as <&7_aa> or <&13_aaaaaae>, exactly as they are, " +
        "where they belong in the translated sentence.";

    // What the warm-up asks the model to translate.
    internal const string WarmUpLine = "こんにちは";

    // The custom prompt with "{language}" filled in, or ChatGPT's prompt when
    // there is none.
    internal static string SystemPrompt(string? customPrompt, string language) =>
        string.IsNullOrWhiteSpace(customPrompt)
            ? ChatGPTBackend.BuildSystemPrompt(language)
            : customPrompt.Trim().Replace("{language}", language, StringComparison.OrdinalIgnoreCase) + "\n" + TagRule;

    // ---- TranslateGemma ------------------------------------------------------
    //
    // Google's TranslateGemma models are translation-only: no system message,
    // one text per request, and a fixed prompt naming both languages with their
    // codes, followed by two blank lines and the text. A custom prompt replaces
    // the fixed one ({language} filled in); the text still follows it that way.

    internal static bool IsTranslateGemma(string? model) =>
        (model ?? "").Contains("translategemma", StringComparison.OrdinalIgnoreCase);

    internal static string TranslateGemmaPrompt(string text, string language, string languageCode, string? customPrompt)
    {
        var intro = string.IsNullOrWhiteSpace(customPrompt)
            ? $"You are a professional Japanese (ja) to {language} ({languageCode}) translator. " +
              $"Your goal is to accurately convey the meaning and nuances of the original Japanese text " +
              $"while adhering to {language} grammar, vocabulary, and cultural sensitivities.\n" +
              $"Produce only the {language} translation, without any additional explanations or commentary. " +
              TagRule + " " +
              $"Please translate the following Japanese text into {language}:"
            : customPrompt.Trim().Replace("{language}", language, StringComparison.OrdinalIgnoreCase);
        return intro + "\n\n\n" + text;
    }

    // ---- model parameters ------------------------------------------------------

    // The user's model parameters as a JSON object, or null (with the reason in
    // `error`) when the text isn't one. Empty text: null, no error. Parsed again
    // for each request -- it's short, and a JsonObject isn't safe to share
    // between the threads that translate at the same time.
    internal static JsonObject? ParseParams(string? json, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            if (JsonNode.Parse(json) is JsonObject obj) return obj;
            error = "the model parameters must be a JSON object, e.g. {\"temperature\": 0.7}";
        }
        catch (JsonException ex)
        {
            error = $"the model parameters aren't valid JSON ({ex.Message})";
        }
        return null;
    }

    // Copies `overrides` into `target`: objects on both sides are merged key by
    // key (so {"chat_template_kwargs": {"enable_thinking": false}} adds to what
    // is there rather than replacing it), anything else replaces. Fields named in
    // `reserved` are skipped at the top level.
    internal static void DeepMerge(JsonObject target, JsonObject overrides, ISet<string>? reserved = null)
    {
        foreach (var (name, value) in overrides.ToList())
        {
            if (reserved != null && reserved.Contains(name)) continue;
            if (value is JsonObject child && target[name] is JsonObject existing)
                DeepMerge(existing, child);
            else
                target[name] = value?.DeepClone();
        }
    }

    // ---- batching ---------------------------------------------------------------

    // Added to the system prompt for a batch request.
    internal static string BatchInstruction(int count) =>
        $"\n\nThe input is a JSON array of {count} strings, the lines of one piece of text in order. " +
        $"Translate each line separately, keeping them in the same order. Reply with only a JSON array " +
        $"of exactly {count} strings, with no explanation and no code fence.";

    // The translations from a batch reply, or null when it isn't a JSON array of
    // exactly `count` strings (models sometimes merge or split lines, or wrap
    // the array in a code fence or a sentence -- the last two are tolerated).
    internal static IReadOnlyList<string>? ParseBatchReply(string content, int count)
    {
        var text = StripThinking(content);
        int start = text.IndexOf('['), end = text.LastIndexOf(']');
        if (start < 0 || end <= start) return null;
        try
        {
            using var doc = JsonDocument.Parse(text[start..(end + 1)]);
            if (doc.RootElement.ValueKind != JsonValueKind.Array || doc.RootElement.GetArrayLength() != count)
                return null;
            var list = new List<string>(count);
            foreach (var item in doc.RootElement.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String) return null;
                list.Add((item.GetString() ?? "").Trim());
            }
            return list;
        }
        catch (JsonException) { return null; }
    }

    // Translates `phrases` with `single` (one line -> its translation, or null
    // on failure) and, when `batch` is given, up to MaxBatchLines lines at a time
    // with it (lines -> the model's raw reply, or null). A batch whose reply
    // doesn't parse is sent again one line at a time. Failures give "".
    internal static IReadOnlyList<string> Translate(IReadOnlyList<string> phrases,
                                                    Func<string, string?> single,
                                                    Func<IReadOnlyList<string>, string?>? batch)
    {
        var results = new string[phrases.Count];
        for (int start = 0; start < phrases.Count; )
        {
            var count = batch != null ? Math.Min(MaxBatchLines, phrases.Count - start) : 1;
            IReadOnlyList<string>? lines = null;
            if (count > 1)
            {
                var reply = batch!(phrases.Skip(start).Take(count).ToList());
                if (reply != null) lines = ParseBatchReply(reply, count);
            }
            for (int k = 0; k < count; k++)
                results[start + k] = lines != null ? lines[k] : single(phrases[start + k]) ?? "";
            start += count;
        }
        return results;
    }

    // ---- replies ------------------------------------------------------------------

    internal static string StripThinking(string content)
    {
        var text = ThinkBlock.Replace(content, "");
        var open = text.IndexOf("<think>", StringComparison.Ordinal);
        return open >= 0 ? text[..open] : text;
    }

    // The reply without any reasoning block or surrounding quotes. A reply that
    // is only (unfinished) reasoning gives "": no translation.
    internal static string CleanReply(string content) =>
        StripThinking(content).Trim().Trim('"').Trim();
}
