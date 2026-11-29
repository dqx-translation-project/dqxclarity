using DqxClarity.Data;
using DqxClarity.Translation;
using DqxClarity.WebText;
using Microsoft.Data.Sqlite;
using Xunit;

namespace DqxClarity.Tests;

// WebScreens' lenient JSON scan and the text clean-up for the game's JSON
// reader (shop = family 0, photo board = family 1).
public class WebScreensTests
{
    [Fact]
    public void ShopFindsNameAndDescriptionOnly()
    {
        var json = "{\"items\":[{\"id\":3,\"name\":\"やくそう\",\"price\":\"10\",\"description\":\"HPを\\n回復する\"}]}";
        var fields = WebScreens.FindTextFields(json, 0);

        Assert.Equal(new[] { "name", "description" }, fields.Select(f => f.Key));
        Assert.Equal("やくそう", fields[0].Value);
        Assert.Equal("HPを\n回復する", fields[1].Value);
        // Start/Length cover the encoded text between the quotes.
        Assert.Equal("HPを\\n回復する", json.Substring(fields[1].Start, fields[1].Length));
    }

    [Fact]
    public void PhotoBoardLeavesPlayerNamesAlone()
    {
        var json = "{\"ranking\":[{\"title\":\"夕焼け\",\"pcName\":\"ゆうしゃ\"}]}";
        var fields = WebScreens.FindTextFields(json, 1);

        var field = Assert.Single(fields);
        Assert.Equal("title", field.Key);
        Assert.Equal("夕焼け", field.Value);
    }

    [Fact]
    public void StringsInsideATextKeysArrayAreFound()
    {
        var json = "{\"title\":[\"一\",\"二\"],\"other\":[\"三\"]}";
        Assert.Equal(new[] { "一", "二" }, WebScreens.FindTextFields(json, 1).Select(f => f.Value));
    }

    [Fact]
    public void DecodeHandlesEscapes()
    {
        Assert.Equal("a\nb\"c\u3042", WebScreens.Decode("a\\nb\\\"c\\u3042"));
    }

    // A database from the app's schema, with custom_web_text.json entries loaded
    // the way the translation data update loads custom json files.
    private static string NewDbWithCustom(params (string Ja, string En)[] rows)
    {
        var dir = Path.Combine(Path.GetTempPath(), "dqxclarity-tests");
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, Guid.NewGuid().ToString("N") + ".db");
        new ClarityDb(path).CreateSchema();
        using var conn = new SqliteConnection($"Data Source={path}");
        conn.Open();
        foreach (var (ja, en) in rows)
        {
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "INSERT INTO m00_strings (ja, en, file) VALUES (@ja, @en, @file)";
            cmd.Parameters.AddWithValue("@ja", ja);
            cmd.Parameters.AddWithValue("@en", en);
            cmd.Parameters.AddWithValue("@file", WebScreens.CustomFile);
            cmd.ExecuteNonQuery();
        }
        return path;
    }

    private static WebScreens NewScreens(string dbPath, ITranslationBackend backend) =>
        new(new Translator(backend, GlossaryCache.Load(new ClarityDb(dbPath))), dbPath, () => backend.Name, () => "en");

    [Fact]
    public void CustomFileWinsOverTheTranslationService()
    {
        var db = NewDbWithCustom(("やくそう", "Medicinal Herb"));
        using var screens = NewScreens(db, new FixedReplyBackend("Machine"));

        var json = "{\"items\":[{\"name\":\"やくそう\"},{\"name\":\"どくけしそう\"}]}";
        var result = screens.TranslateJson(json, 0);

        Assert.NotNull(result);
        Assert.Contains("\"name\":\"Medicinal Herb\"", result);
        Assert.DoesNotContain("やくそう", result);
        Assert.DoesNotContain("どくけしそう", result);   // not in the file: machine translated
    }

    [Fact]
    public void CustomFileWorksWithoutATranslationService()
    {
        var db = NewDbWithCustom(("夕焼け", "Sunset, by the sea"));
        using var screens = NewScreens(db, new Translation.Backends.NoneBackend());

        var result = screens.TranslateJson("{\"list\":[{\"title\":\"夕焼け\"},{\"title\":\"朝日\"}]}", 1);

        // Commas become full-width; text the file doesn't have stays Japanese.
        Assert.Equal("{\"list\":[{\"title\":\"Sunset， by the sea\"},{\"title\":\"朝日\"}]}", result);
    }

    [Fact]
    public void CustomKeysMatchWithoutTheServersLineBreaks()
    {
        // The file gives the shop description on one line; the server sends it wrapped.
        var db = NewDbWithCustom(("HPを回復する。", "Restores HP."));
        using var screens = NewScreens(db, new Translation.Backends.NoneBackend());

        var result = screens.TranslateJson("{\"description\":\"HPを\r\n回復する。\"}", 0);

        Assert.Equal("{\"description\":\"Restores HP.\"}", result);
    }

    [Fact]
    public void LongCuratedTextIsWrappedOnlyWhenItHasNoLineBreaks()
    {
        var longText = string.Join(" ", Enumerable.Repeat("word", 20));
        Assert.Contains("\n", WebScreens.CuratedText(longText, isLong: true));
        Assert.Equal(longText, WebScreens.CuratedText(longText, isLong: false));
        Assert.Equal("one\ntwo", WebScreens.CuratedText("one\ntwo", isLong: true));
    }

    [Fact]
    public void SanitizeReplacesCharactersTheGameSplitsOn()
    {
        Assert.Equal("a， b： ［c］ ｛d｝ 'e' /f g",
            WebScreens.Sanitize("a, b: [c] {d} \"e\" \\f\tg"));
    }
}
