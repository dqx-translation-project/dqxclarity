using System.Text.Json.Nodes;
using DqxClarity.Translation.Backends;
using Xunit;

namespace DqxClarity.Tests;

// The LLM backends: the server address forms OpenAICompatibleBackend accepts,
// the request bodies with the user's model parameters, TranslateGemma's prompt,
// batching, and the clean-up of a model's reply (LlmShared).
public class LlmBackendTests
{
    // ---- OpenAI-compatible ----------------------------------------------------

    [Theory]
    [InlineData("http://localhost:8080",                      "http://localhost:8080/v1/chat/completions")]
    [InlineData("http://localhost:8080/",                     "http://localhost:8080/v1/chat/completions")]
    [InlineData("http://localhost:8080/v1",                   "http://localhost:8080/v1/chat/completions")]
    [InlineData("http://localhost:11434/v1/",                 "http://localhost:11434/v1/chat/completions")]
    [InlineData("http://localhost:1234/v1/chat/completions",  "http://localhost:1234/v1/chat/completions")]
    [InlineData(" https://openrouter.ai/api/v1 ",             "https://openrouter.ai/api/v1/chat/completions")]
    public void AcceptsTheUsualAddressForms(string input, string expected)
    {
        Assert.Equal(expected, OpenAICompatibleBackend.ChatCompletionsUrl(input));
    }

    [Fact]
    public void ModelParametersOverrideTheDefaultsAndMergeNestedObjects()
    {
        var body = OpenAICompatibleBackend.BuildBody("qwen3", "prompt", "こんにちは",
            "{\"temperature\": 0.7, \"top_k\": 20, \"chat_template_kwargs\": {\"enable_thinking\": false}, " +
            "\"stream\": true, \"messages\": []}");

        Assert.Equal(0.7, body["temperature"]!.GetValue<double>());
        Assert.Equal(20, body["top_k"]!.GetValue<int>());
        Assert.False(body["chat_template_kwargs"]!["enable_thinking"]!.GetValue<bool>());
        Assert.Equal("qwen3", body["model"]!.GetValue<string>());
        // The conversation and streaming can't be replaced.
        Assert.False(body["stream"]!.GetValue<bool>());
        Assert.Equal(2, body["messages"]!.AsArray().Count);
    }

    [Fact]
    public void NoSystemMessageWhenThereIsNoSystemPrompt()
    {
        var body = OpenAICompatibleBackend.BuildBody("translategemma", null, "text", null);
        var message = Assert.Single(body["messages"]!.AsArray());
        Assert.Equal("user", message!["role"]!.GetValue<string>());
    }

    // ---- Ollama ------------------------------------------------------------------

    [Fact]
    public void OllamaDefaultsKeepTemperatureInOptions()
    {
        var body = OllamaBackend.BuildBody("llama3", null, "prompt", null);
        Assert.Equal(0.1, body["options"]!["temperature"]!.GetValue<double>());
        Assert.False(body["stream"]!.GetValue<bool>());
        Assert.False(body["think"]!.GetValue<bool>());
        Assert.Equal("1h", body["keep_alive"]!.GetValue<string>());
        Assert.Null(body["system"]);
    }

    [Fact]
    public void OllamaThinkingAndKeepAliveCanBeChanged()
    {
        var body = OllamaBackend.BuildBody("qwen3", null, "prompt", "{\"think\": true, \"keep_alive\": \"30m\"}");
        Assert.True(body["think"]!.GetValue<bool>());
        Assert.Equal("30m", body["keep_alive"]!.GetValue<string>());
    }

    [Fact]
    public void OllamaModelOptionsWrittenAtTheTopGoIntoOptions()
    {
        var body = OllamaBackend.BuildBody("gemma3", "system", "prompt",
            "{\"temperature\": 0.2, \"top_k\": 64, \"num_ctx\": 4096, \"keep_alive\": \"1h\", \"think\": false, " +
            "\"options\": {\"top_k\": 40}, \"prompt\": \"ignored\"}");

        var options = body["options"]!;
        Assert.Equal(0.2, options["temperature"]!.GetValue<double>());
        Assert.Equal(4096, options["num_ctx"]!.GetValue<int>());
        Assert.Equal(40, options["top_k"]!.GetValue<int>());   // written inside "options": wins
        Assert.Equal("1h", body["keep_alive"]!.GetValue<string>());
        Assert.False(body["think"]!.GetValue<bool>());
        Assert.Null(body["temperature"]);
        Assert.Equal("prompt", body["prompt"]!.GetValue<string>());
        Assert.Equal("system", body["system"]!.GetValue<string>());
    }

    [Fact]
    public void WarmUpIsCutToOneToken()
    {
        // Ollama: the user's options stay (num_ctx decides how the model is
        // loaded); only the length of the answer changes.
        var ollama = OllamaBackend.BuildBody("translategemma", null, "prompt", "{\"num_ctx\": 4096}");
        OllamaBackend.LimitToOneToken(ollama);
        Assert.Equal(4096, ollama["options"]!["num_ctx"]!.GetValue<int>());
        Assert.Equal(1, ollama["options"]!["num_predict"]!.GetValue<int>());
        Assert.Equal("1h", ollama["keep_alive"]!.GetValue<string>());

        var openAi = OpenAICompatibleBackend.BuildBody("model", "system", "line", "{\"max_tokens\": 256}");
        OpenAICompatibleBackend.LimitToOneToken(openAi);
        Assert.Equal(1, openAi["max_tokens"]!.GetValue<int>());
    }

    // ---- inline placeholders ---------------------------------------------------------

    // Records what it was asked to translate and answers with a fixed reply.
    private sealed class RecordingBackend(Func<string, string> reply) : DqxClarity.Translation.ITranslationBackend
    {
        public List<string> Asked { get; } = new();
        public string Name => "recording";
        public Action<string>? OnError { get; set; }
        public IReadOnlyList<string> Translate(IReadOnlyList<string> phrases)
        {
            Asked.AddRange(phrases);
            return phrases.Select(reply).ToList();
        }
    }

    [Fact]
    public void InlinePlaceholderStaysInsideItsSentence()
    {
        var backend = new RecordingBackend(_ => "Welcome home, <&7_aa>. Please listen to my new song!");
        var translator = TestDependencies.CreateTranslator(backend);

        var result = translator.Translate("おかえり<kyodai_rel1>。新しい歌を聴いてね！", wrapWidth: 46);

        // One sentence sent, with the placeholder's code inside it...
        var asked = Assert.Single(backend.Asked);
        Assert.Contains("<&7_aa>", asked);
        // ...and the game's tag back in the result, between the words.
        Assert.Contains("Welcome home, <kyodai_rel1>. Please", result.Replace("\n", " "));
        Assert.DoesNotContain("<&7_aa>", result);
    }

    [Theory]
    [InlineData("Got it, <&13_aaaaaaf>!")]
    [InlineData("Got it, &13_aaaaaaf!")]          // brackets lost (seen in game)
    [InlineData("Got it, < &13_aaaaaaf >!")]      // spaces added
    [InlineData("Got it, &lt;&amp;13_aaaaaaf&gt;!")] // HTML-escaped
    [InlineData("Got it, <&13_aaaaaaaf>!")]       // one letter too many
    [InlineData("Got it, ＜＆13_aaaaaaf＞!")]       // full-width
    public void PlaceholderComesBackInWhateverShape(string reply)
    {
        var restored = DqxClarity.Translation.PlaceholderTags.SwapBack(reply);
        Assert.Equal("Got it, <client_pcname>!", restored);
        Assert.False(DqxClarity.Translation.PlaceholderTags.HasLeftover(restored));
    }

    [Fact]
    public void MangledPlaceholderMeansNoTranslation()
    {
        // A code the service changed beyond recognition: the Japanese stays.
        var backend = new RecordingBackend(_ => "Got &13_zzz (Key Item)!");
        var translator = TestDependencies.CreateTranslator(backend);
        Assert.Equal("", translator.Translate("<client_pcname>は 鍵を 手に入れた！", wrapWidth: 46));
    }

    [Fact]
    public void SigilsWithoutUnderscoreComeBackToo()
    {
        Assert.Equal("I <heart> you", DqxClarity.Translation.PlaceholderTags.SwapBack("I &2a you"));
    }

    [Fact]
    public void ColorTagsAreNotMistakenForPlaceholders()
    {
        Assert.False(DqxClarity.Translation.PlaceholderTags.HasLeftover("<color_yellow>Sword<color_white> & Shield, 3 items"));
    }

    // ---- translation log ------------------------------------------------------------

    [Fact]
    public void TranslationLogBlock()
    {
        var block = VerboseLoggingBackend.Format(new DateTime(2026, 12, 8, 9, 8, 12, 345), "ollama | gemma4:e4b", "EN",
            TimeSpan.FromSeconds(1.14), new[] { "アストルティアへようこそ！", "一行目\n二行目" }, new[] { "Welcome to Astoltia!", "" });

        Assert.Equal(
            "[2026-12-08 09:08:12.345] [ollama | gemma4:e4b] (1.14s | 2 lines)\n" +
            "  JP: アストルティアへようこそ！\n" +
            "  EN: Welcome to Astoltia!\n" +
            "  JP: 一行目\\n二行目\n" +
            "  EN: <EMPTY>\n\n", block);
    }

    [Fact]
    public void TranslationLogPassesThroughAndWrites()
    {
        var path = Path.Combine(Path.GetTempPath(), "dqxclarity-tests", Guid.NewGuid().ToString("N"), "translations.log");
        var backend = new VerboseLoggingBackend(new FixedReplyBackend("Hello!"), "model-x", "fr", path);

        Assert.Equal(new[] { "Hello!" }, backend.Translate(new[] { "こんにちは" }));
        Assert.Equal("fixed", backend.Name);
        var text = File.ReadAllText(path);
        Assert.Contains("[fixed | model-x]", text);
        Assert.Contains("  FR: Hello!", text);
    }

    // ---- shared ------------------------------------------------------------------------

    [Fact]
    public void CustomPromptGetsTheTargetLanguage()
    {
        // The rule about the placeholder codes is added to custom prompts too.
        Assert.Equal("Translate into French, keep it short.\n" + LlmShared.TagRule,
            LlmShared.SystemPrompt("  Translate into {language}, keep it short. ", "French"));
        // Empty: the built-in prompt, which names the language too.
        Assert.Contains("French", LlmShared.SystemPrompt("", "French"));
    }

    [Fact]
    public void TranslateGemmaGetsItsOwnPrompt()
    {
        Assert.True(LlmShared.IsTranslateGemma("translategemma:4b"));
        Assert.False(LlmShared.IsTranslateGemma("gemma3:12b"));

        var prompt = LlmShared.TranslateGemmaPrompt("こんにちは", "French", "fr", null);
        Assert.Contains("Japanese (ja) to French (fr)", prompt);
        Assert.EndsWith("French:\n\n\nこんにちは", prompt);

        Assert.Equal("Into French please\n\n\nこんにちは",
            LlmShared.TranslateGemmaPrompt("こんにちは", "French", "fr", "Into {language} please"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void NoModelParametersIsFine(string text)
    {
        Assert.Null(LlmShared.ParseParams(text, out var error));
        Assert.Null(error);
    }

    [Theory]
    [InlineData("{\"temperature\": 0.7")]   // cut off
    [InlineData("temperature = 0.7")]       // not JSON
    [InlineData("[0.7]")]                   // not an object
    public void BadModelParametersAreReported(string text)
    {
        Assert.Null(LlmShared.ParseParams(text, out var error));
        Assert.NotNull(error);
    }

    [Theory]
    [InlineData("Hello there!",                                   "Hello there!")]
    [InlineData("  \"Hello there!\"  ",                           "Hello there!")]
    [InlineData("<think>The user wants...</think>\n\nHello there!", "Hello there!")]
    [InlineData("<think>Still thinking when the reply was cut off", "")]
    public void CleansTheReply(string content, string expected)
    {
        Assert.Equal(expected, LlmShared.CleanReply(content));
    }

    [Fact]
    public void BatchReplyIsReadInOrder()
    {
        Assert.Equal(new[] { "Hello.", "Welcome!" },
            LlmShared.ParseBatchReply("[\"Hello.\", \" Welcome! \"]", 2));
    }

    [Fact]
    public void BatchReplyToleratesThinkingFencesAndChatter()
    {
        var reply = "<think>Two lines.</think>Here you go:\n```json\n[\"Hello.\", \"Welcome!\"]\n```";
        Assert.Equal(new[] { "Hello.", "Welcome!" }, LlmShared.ParseBatchReply(reply, 2));
    }

    [Theory]
    [InlineData("[\"Hello. Welcome!\"]")]          // lines merged
    [InlineData("[\"Hello.\", \"Wel\", \"come!\"]")] // lines split
    [InlineData("[\"Hello.\", 2]")]                 // not all strings
    [InlineData("Hello. Welcome!")]                 // no array at all
    [InlineData("[\"Hello.\", \"Welcome!\"")]       // cut off
    public void BatchReplyOfTheWrongShapeIsRejected(string reply)
    {
        Assert.Null(LlmShared.ParseBatchReply(reply, 2));
    }

    [Fact]
    public void BadBatchFallsBackToOneLineAtATime()
    {
        var batches = 0;
        var result = LlmShared.Translate(new[] { "一", "二", "三" },
            single: line => "line " + line,
            batch: lines => { batches++; return "[\"merged\"]"; });

        Assert.Equal(1, batches);
        Assert.Equal(new[] { "line 一", "line 二", "line 三" }, result);
    }

    [Fact]
    public void GoodBatchIsUsedAndFailedLinesGiveEmpty()
    {
        Assert.Equal(new[] { "One", "Two" },
            LlmShared.Translate(new[] { "一", "二" }, single: _ => null, batch: _ => "[\"One\", \"Two\"]"));
        Assert.Equal(new[] { "" },
            LlmShared.Translate(new[] { "一" }, single: _ => null, batch: _ => "[\"never asked\"]"));
    }
}
