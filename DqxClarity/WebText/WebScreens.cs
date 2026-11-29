using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using DqxClarity.Hooking;
using DqxClarity.Translation;
using Microsoft.Data.Sqlite;

namespace DqxClarity.WebText;

// Translates the game's web-API screens: the in-game DQX shop and the town photo
// board top 10. Their text arrives as JSON (not game packets); PacketWarden.dll
// (native/WebJsonHook.inl) sends each response here over \\.\pipe\dqxclarity_web
// as [u32 kind][json] and uses the json we return. Translations live in
// this order:
//   1. custom_web_text.json from the custom translations (repo, its .zip link or
//      the language pack's dqxclarity/custom-translations/json/), loaded into
//      m00_strings with the other custom json files on every translation data
//      update -- so it is always the active pack's language;
//   2. clarity_dialog.db, table web_text (schema.sql): per text and target
//      language, curated rows (source 'seed') first, then earlier machine results;
//   3. the configured backend, whose results are stored in web_text.
public sealed class WebScreens : IDisposable
{
    private sealed record Profile(HashSet<string> TextKeys, HashSet<string> LongKeys, bool EscapedNewlines);

    // family 0: shop. family 1: photo board top 10, photo titles only (pcName = player
    // names; itemStringData = text drawn on the photo, laid out by hand).
    private static readonly Profile[] Profiles =
    {
        new(new(StringComparer.Ordinal) { "name", "description", "caution1", "caution2" },
            new(StringComparer.Ordinal) { "description", "caution1", "caution2" }, EscapedNewlines: false),
        new(new(StringComparer.Ordinal) { "title" }, new(StringComparer.Ordinal), EscapedNewlines: true),
    };

    // m00_strings.file of custom_web_text.json ({ id: { ja: en } }, like the
    // other custom json files).
    internal const string CustomFile = "custom_web_text";

    private const int LongTextWidth = 44;   // shop detail window, ~22 full-width characters

    private readonly Translator _translator;
    private readonly string _dbPath;
    private readonly Func<string> _backendName, _targetLanguage;
    private readonly PacketPipe _pipe;

    public WebScreens(Translator translator, string dbPath, Func<string> backendName, Func<string> targetLanguage)
    {
        _translator = translator;
        _dbPath = dbPath;
        _backendName = backendName;
        _targetLanguage = targetLanguage;
        _pipe = new PacketPipe(Handle, "dqxclarity_web");
    }

    public void Start() => _pipe.Start();
    public void Stop() => _pipe.Stop();
    public void Dispose() => _pipe.Dispose();

    private byte[]? Handle(ReadOnlyMemory<byte> message)
    {
        if (message.Length < 6) return null;
        var family = BinaryPrimitives.ReadUInt32LittleEndian(message.Span[..4]) >> 16;
        if (family >= Profiles.Length) return null;
        var result = TranslateJson(Encoding.UTF8.GetString(message.Span[4..]), Profiles[family]);
        return result == null ? null : Encoding.UTF8.GetBytes(result);
    }

    internal string? TranslateJson(string json, int family) => TranslateJson(json, Profiles[family]);

    private string? TranslateJson(string json, Profile profile)
    {
        var fields = FindTextFields(json, profile);
        if (fields.Count == 0) return null;

        // Curated strings first: they need no lookup in web_text or the backend.
        var custom = LoadCustom();
        var curated = new Dictionary<string, string>(StringComparer.Ordinal);
        if (custom.Count > 0)
            foreach (var f in fields)
                if (!curated.ContainsKey(f.Value) && custom.TryGetValue(CustomKey(f.Value), out var ce))
                    curated[f.Value] = ce;

        var japanese = fields.Select(f => f.Value)
            .Where(t => !curated.ContainsKey(t) && Translator.IsTextJapanese(t))
            .Distinct(StringComparer.Ordinal).ToList();
        if (japanese.Count == 0 && curated.Count == 0) return null;

        var lang = Data.ClarityDb.NormalizeLanguage(_targetLanguage());
        var known = japanese.Count > 0 ? Lookup(japanese, lang) : new Dictionary<string, string>(StringComparer.Ordinal);
        var missing = japanese.Where(t => !known.ContainsKey(t)).ToList();
        if (missing.Count > 0)
        {
            var isLong = fields.Where(f => profile.LongKeys.Contains(f.Key)).Select(f => f.Value).ToHashSet(StringComparer.Ordinal);
            var fresh = new (string Ja, string En)[missing.Count];
            Parallel.For(0, missing.Count, new ParallelOptions { MaxDegreeOfParallelism = 6 }, k =>
                fresh[k] = (missing[k], isLong.Contains(missing[k]) ? TranslateLong(missing[k]) : TranslateShort(missing[k])));
            var good = fresh.Where(r => r.En.Length > 0).ToList();
            try { Store(good, lang); } catch { }
            foreach (var (ja, en) in good) known[ja] = en;
        }
        if (!fields.Any(f => known.ContainsKey(f.Value) || curated.ContainsKey(f.Value))) return null;

        var sb = new StringBuilder(json.Length + 256);
        int pos = 0;
        foreach (var f in fields)
        {
            string? en;
            if (curated.TryGetValue(f.Value, out var c))
                en = CuratedText(c, profile.LongKeys.Contains(f.Key));
            else if (!known.TryGetValue(f.Value, out en))
                continue;
            sb.Append(json, pos, f.Start - pos);
            var safe = Sanitize(en);
            sb.Append(profile.EscapedNewlines ? safe.Replace("\n", "\\n") : safe);
            pos = f.Start + f.Length;
        }
        return sb.Append(json, pos, json.Length - pos).ToString();
    }

    // ---- custom_web_text.json ------------------------------------------------

    // The custom file's entries, keyed by CustomKey. Read on each response: the
    // file is small, and a translation data update may have reloaded it.
    private Dictionary<string, string> LoadCustom()
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        try
        {
            using var conn = new SqliteConnection($"Data Source={_dbPath};Mode=ReadOnly");
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT ja, en FROM m00_strings WHERE file = @file";
            cmd.Parameters.AddWithValue("@file", CustomFile);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                if (reader.IsDBNull(1)) continue;
                var en = reader.GetString(1);
                if (en.Length > 0) result.TryAdd(CustomKey(reader.GetString(0)), en);
            }
        }
        catch { /* no db / table yet: nothing curated */ }
        return result;
    }

    // The servers send long text already wrapped, so a key is matched with its
    // line breaks removed: the file can give it on one line (or with the breaks).
    internal static string CustomKey(string ja) =>
        ja.Replace("\r", "").Replace("\n", "").Trim();

    // Used as written when it has its own line breaks; a long field without any
    // is wrapped to the shop's width like a machine translation.
    internal static string CuratedText(string en, bool isLong) =>
        isLong && !en.Contains('\n') ? TextWrapping.Fill(en, LongTextWidth) : en;

    // ---- web_text table -------------------------------------------------------

    private Dictionary<string, string> Lookup(IEnumerable<string> jas, string lang)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        using var conn = new SqliteConnection($"Data Source={_dbPath}");
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT en FROM web_text WHERE ja = @ja AND lang = @lang";
        var p = cmd.Parameters.Add("@ja", SqliteType.Text);
        cmd.Parameters.AddWithValue("@lang", lang);
        foreach (var ja in jas)
        {
            p.Value = ja;
            if (cmd.ExecuteScalar() is string en && en.Length > 0) result[ja] = en;
        }
        return result;
    }

    // Machine results never overwrite curated ('seed') rows.
    private void Store(IReadOnlyList<(string Ja, string En)> rows, string lang)
    {
        if (rows.Count == 0) return;
        using var conn = new SqliteConnection($"Data Source={_dbPath}");
        conn.Open();
        using var tx = conn.BeginTransaction();
        using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "INSERT INTO web_text (ja, lang, en, source) VALUES (@ja, @lang, @en, @src) " +
                          "ON CONFLICT(ja, lang) DO UPDATE SET en = excluded.en, source = excluded.source " +
                          "WHERE web_text.source IS NOT 'seed'";
        var pja = cmd.Parameters.Add("@ja", SqliteType.Text);
        var pen = cmd.Parameters.Add("@en", SqliteType.Text);
        cmd.Parameters.AddWithValue("@lang", lang);
        cmd.Parameters.AddWithValue("@src", _backendName());
        foreach (var (ja, en) in rows) { pja.Value = ja; pen.Value = en; cmd.ExecuteNonQuery(); }
        tx.Commit();
    }

    // ---- translation ----------------------------------------------------------

    private string TranslateShort(string ja)
    {
        try { return _translator.Translate(ja.Trim(), wrapWidth: 1000, maxLines: null, addBrs: false).Replace("\n", " ").Trim(); }
        catch { return ""; }
    }

    // The Japanese is pre-wrapped: re-join lines into paragraphs (new paragraph at a
    // blank line or a ※・■● marker), translate each, re-wrap. All or nothing.
    private string TranslateLong(string ja)
    {
        var paragraphs = new List<string>();
        var current = new StringBuilder();
        foreach (var line in ja.Replace("\r", "").Split('\n'))
        {
            if ((line.Length == 0 || "※・■●".Contains(line[0])) && current.Length > 0) { paragraphs.Add(current.ToString()); current.Clear(); }
            if (line.Length == 0) paragraphs.Add(""); else current.Append(line);
        }
        if (current.Length > 0) paragraphs.Add(current.ToString());
        var output = new string[paragraphs.Count];
        for (int k = 0; k < paragraphs.Count; k++)
        {
            var p = paragraphs[k];
            if (!Translator.IsTextJapanese(p)) { output[k] = Ascii(p); continue; }
            string en;
            try { en = _translator.Translate(p, LongTextWidth, maxLines: null, addBrs: false); } catch { en = ""; }
            if (en.Length == 0) return "";
            output[k] = en.Trim();
        }
        return string.Join("\n", output);
    }

    private static string Ascii(string text) =>
        new(text.Normalize(NormalizationForm.FormKD).Where(c => c <= 0x7F).ToArray());

    // The game's JSON reader splits on {}:,"[] even inside strings and ignores
    // backslashes; the servers use full-width punctuation, so we do too.
    internal static string Sanitize(string text)
    {
        var sb = new StringBuilder(text.Length);
        foreach (var c in text)
            sb.Append(c switch
            {
                ',' => '，', ':' => '：', '[' => '［', ']' => '］', '{' => '｛', '}' => '｝',
                '"' => '\'', '\\' => '/', '\r' or '\t' => ' ', _ => c,
            });
        return sb.ToString();
    }

    // ---- lenient JSON scan ----------------------------------------------------

    internal readonly record struct Field(string Key, string Value, int Start, int Length);

    // String values of the profile's text keys (also strings directly inside an
    // array of such a key). Start/Length = encoded characters between the quotes.
    internal static List<Field> FindTextFields(string json, int family) => FindTextFields(json, Profiles[family]);

    private static List<Field> FindTextFields(string json, Profile profile)
    {
        var fields = new List<Field>();
        var stack = new Stack<string?>();   // key that opened each container ('{' or '[')
        var arrays = new Stack<bool>();
        string? pendingKey = null;
        for (int i = 0; i < json.Length; i++)
        {
            var c = json[i];
            if (c == '"')
            {
                int end = i + 1;
                while (end < json.Length && json[end] != '"') end += json[end] == '\\' ? 2 : 1;
                if (end >= json.Length) break;
                var raw = json.Substring(i + 1, end - i - 1);
                int j = end + 1;
                while (j < json.Length && char.IsWhiteSpace(json[j])) j++;
                if (j < json.Length && json[j] == ':') { pendingKey = raw; i = j; continue; }
                var key = pendingKey ?? (arrays.Count > 0 && arrays.Peek() ? stack.Peek() : null);
                if (key != null && profile.TextKeys.Contains(key)) fields.Add(new Field(key, Decode(raw), i + 1, end - i - 1));
                pendingKey = null;
                i = end;
            }
            else if (c is '{' or '[') { stack.Push(pendingKey); arrays.Push(c == '['); pendingKey = null; }
            else if (c is '}' or ']') { if (stack.Count > 0) { stack.Pop(); arrays.Pop(); } pendingKey = null; }
            else if (c == ',') pendingKey = null;
        }
        return fields;
    }

    internal static string Decode(string raw)
    {
        if (raw.IndexOf('\\') < 0) return raw;
        var sb = new StringBuilder(raw.Length);
        for (int i = 0; i < raw.Length; i++)
        {
            if (raw[i] != '\\' || i + 1 >= raw.Length) { sb.Append(raw[i]); continue; }
            var e = raw[++i];
            if (e == 'u' && i + 4 < raw.Length && int.TryParse(raw.AsSpan(i + 1, 4), NumberStyles.HexNumber, null, out var code))
            { sb.Append((char)code); i += 4; }
            else sb.Append(e switch { 'n' => '\n', 't' => '\t', 'r' => '\r', 'b' => '\b', 'f' => '\f', _ => e });
        }
        return sb.ToString();
    }
}
