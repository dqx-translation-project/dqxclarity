using DqxClarity.Models;

namespace DqxClarity.Translation.Backends;

// Picks the right translation backend based on TranslationConfig.TranslateService.
// Unknown / unimplemented / unset services fall back to the None backend (no machine translation).
public static class BackendFactory
{
    // Target language comes from the primary language pack (TranslationConfig.TargetLanguage
    // / TargetLanguageName); English when none is set.
    public static ITranslationBackend Create(TranslationConfig config)
    {
        var lang = string.IsNullOrWhiteSpace(config.TargetLanguage) ? "en" : config.TargetLanguage.Trim();
        var langName = string.IsNullOrWhiteSpace(config.TargetLanguageName) ? "English" : config.TargetLanguageName.Trim();

        var service = (config.TranslateService ?? "none").ToLowerInvariant();
        ITranslationBackend backend = service switch
        {
            "deepl"             => new DeepLBackend(config.TranslateKey, lang,
                                                    asciiOnly: !config.TextOptions.DisableTextNormalization),
            "google"            => new GoogleBackend(config.TranslateKey, lang),
            "chatgpt"           => new ChatGPTBackend(config.TranslateKey, config.ChatGptModel, langName),
            "ollama"            => new OllamaBackend(config.OllamaUrl, config.OllamaModel, langName, lang,
                                                     config.OllamaPrompt, config.OllamaBatch, config.OllamaParams),
            "openaicompat"      => new OpenAICompatibleBackend(config.OpenAiCompatUrl, config.OpenAiCompatModel,
                                                               config.OpenAiCompatKey, langName, lang,
                                                               config.OpenAiCompatPrompt, config.OpenAiCompatBatch,
                                                               config.OpenAiCompatParams),
            "yandex"            => new YandexBackend(lang),
            "libretranslate"    => new LibreTranslateBackend(config.LibreTranslateUrl, config.TranslateKey, lang),
            "googletranslatepa" => new GoogleTranslatePaBackend(lang),
            "googlefree"        => new GoogleFreeBackend(lang),
            "echo"              => new EchoBackend(),
            "none"              => new NoneBackend(),
            _                   => new NoneBackend(),
        };

        // "Log machine translations": every request and its result go to
        // logs/translations.log. Not for None: Translator recognises that one by
        // its type and never calls it.
        if (config.LogTranslations && backend is not NoneBackend)
        {
            var model = service switch
            {
                "chatgpt"      => config.ChatGptModel,
                "ollama"       => config.OllamaModel,
                "openaicompat" => config.OpenAiCompatModel,
                _              => null,
            };
            backend = new VerboseLoggingBackend(backend, model, lang);
        }
        return backend;
    }
}
