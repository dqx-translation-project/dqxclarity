using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace DqxClarity.Services;

public enum MaintenanceState { Up, Down, Unknown }

public class MaintenanceService
{
    private static readonly HttpClient Client = new();

    public async Task<(MaintenanceState State, string? Message)> CheckAsync()
    {
        try
        {
            var request = new HttpRequestMessage(HttpMethod.Get,
                "https://game.dqx.jp/smgame/gameRequest/mainte/check");
            request.Headers.TryAddWithoutValidation("User-Agent", "Server State Check");
            request.Headers.TryAddWithoutValidation("Cache-Control", "no-cache");

            var response = await Client.SendAsync(request);
            if (response.StatusCode != HttpStatusCode.OK)
                return (MaintenanceState.Unknown, null);

            // Read as plain text and parse by hand rather than ReadFromJsonAsync:
            // the endpoint's maintenance notice puts raw line breaks inside the
            // "text" string (which strict JSON rejects), and it may not send a
            // JSON content type either. Either of those used to throw and land
            // in the catch below as "Status unknown" -- only while the game was
            // in maintenance, since the online response carries no such text.
            var raw = await response.Content.ReadAsStringAsync();
            var (status, message) = ParseBody(raw);

            if (status == null)
                return (MaintenanceState.Unknown, null);
            if (status == "0")
                return (MaintenanceState.Up, null);

            var translated = TranslateKnownNotice(message) ?? await TranslateAsync(message);
            return (MaintenanceState.Down, translated);
        }
        catch
        {
            return (MaintenanceState.Unknown, null);
        }
    }

    // The usual "maintenance in progress" notice, e.g.
    //   現在　メンテナンスをおこなっております。
    //   2026年12月24日(木)　13:30より16:00頃まで
    //   申し訳ありませんが　しばらくお待ちください。
    // translated from a fixed template instead of machine translation, which
    // could fail (no network to the translator, rate limiting, ...) and leave
    // the Japanese on screen. Null when the text isn't in this form; the
    // caller falls back to machine translation then.
    private static readonly Regex InProgressNotice = new(
        @"メンテナンスをおこなっております.*?" +
        @"(?<y>\d{4})年\s*(?<mo>\d{1,2})月\s*(?<d>\d{1,2})日\s*(?:[（(](?<w>[月火水木金土日])[)）])?\s*" +
        @"(?<sh>\d{1,2})[:：](?<sm>\d{2})\s*より\s*(?<eh>\d{1,2})[:：](?<em>\d{2})\s*(?<about>頃)?\s*まで",
        RegexOptions.Singleline);

    internal static string? TranslateKnownNotice(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var m = InProgressNotice.Match(text);
        if (!m.Success) return null;

        var weekday = m.Groups["w"].Success
            ? m.Groups["w"].Value switch
            {
                "月" => "Mon, ", "火" => "Tue, ", "水" => "Wed, ", "木" => "Thu, ",
                "金" => "Fri, ", "土" => "Sat, ", _ => "Sun, ",
            }
            : "";
        var until = m.Groups["about"].Success ? "until around" : "until";

        return "Maintenance is currently in progress.\n\n" +
               $"{weekday}{m.Groups["mo"].Value}/{m.Groups["d"].Value}/{m.Groups["y"].Value}, " +
               $"from {m.Groups["sh"].Value}:{m.Groups["sm"].Value} {until} " +
               $"{m.Groups["eh"].Value}:{m.Groups["em"].Value} (JST)\n\n" +
               "Sorry for the inconvenience. Please wait a little while.";
    }

    private static async Task<string?> TranslateAsync(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return text;
        try
        {
            var url = "https://translate.googleapis.com/translate_a/single" +
                      $"?client=gtx&sl=ja&tl=en&dt=t&q={Uri.EscapeDataString(text)}";
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            // Requests without a browser-like User-Agent can be refused.
            request.Headers.TryAddWithoutValidation("User-Agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36");
            var response = await Client.SendAsync(request);
            if (!response.IsSuccessStatusCode) return text;
            var json = await response.Content.ReadAsStringAsync();

            // Response shape: [[["translated","original",...], ...], ...]
            // Not every segment starts with a string (some carry only a
            // romanization), so skip those instead of throwing.
            using var doc = JsonDocument.Parse(json);
            var sb  = new StringBuilder();
            foreach (var segment in doc.RootElement[0].EnumerateArray())
                if (segment.ValueKind == JsonValueKind.Array && segment.GetArrayLength() > 0 &&
                    segment[0].ValueKind == JsonValueKind.String)
                    sb.Append(segment[0].GetString());
            var translated = sb.ToString().Trim();
            return translated.Length > 0 ? translated : text;
        }
        catch { return text; }
    }

    // Pulls "status" and "text" out of the response. "status" may be a string
    // ("0" / "1") or a number; "text" is optional. Returns a null status when
    // it can't be found at all.
    private static (string? Status, string? Message) ParseBody(string raw)
    {
        foreach (var candidate in new[] { raw, EscapeControlCharsInStrings(raw) })
        {
            try
            {
                using var doc = JsonDocument.Parse(candidate);
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object) continue;

                string? status = null;
                if (root.TryGetProperty("status", out var s))
                    status = s.ValueKind switch
                    {
                        JsonValueKind.String => s.GetString(),
                        JsonValueKind.Number => s.GetRawText(),
                        _                    => null,
                    };

                string? message = null;
                if (root.TryGetProperty("text", out var t) && t.ValueKind == JsonValueKind.String)
                    message = t.GetString();

                if (status != null) return (status.Trim(), message);
            }
            catch (JsonException) { /* try the next candidate */ }
        }

        // Last resort: not parseable as JSON at all, but the status is still
        // there to read.
        var m = Regex.Match(raw, "\"status\"\\s*:\\s*\"?(?<s>[0-9]+)\"?");
        return m.Success ? (m.Groups["s"].Value, null) : (null, null);
    }

    // JSON strings may not contain raw control characters; the maintenance
    // notice does (it is a multi-line message). Escape them inside string
    // literals so the document parses and the line breaks survive.
    private static string EscapeControlCharsInStrings(string json)
    {
        var sb       = new StringBuilder(json.Length + 16);
        var inString = false;
        var escaped  = false;

        foreach (var c in json)
        {
            if (!inString)
            {
                if (c == '"') inString = true;
                sb.Append(c);
                continue;
            }

            if (escaped)       { escaped = false; sb.Append(c); continue; }
            if (c == '\\')     { escaped = true;  sb.Append(c); continue; }
            if (c == '"')      { inString = false; sb.Append(c); continue; }

            switch (c)
            {
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                case < ' ': sb.Append("\\u").Append(((int)c).ToString("x4")); break;
                default:   sb.Append(c); break;
            }
        }
        return sb.ToString();
    }
}
