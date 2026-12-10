using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using DqxClarity.Data;
using DqxClarity.Translation.Backends;

namespace DqxClarity.Translation;

// Translation pipeline (must run in this order):
//
//   1. <br> -> full-width space (we manage line endings ourselves)
//   2. strip alignment tags (<center>, <left>, <right>)
//   3. collapse ellipsis runs (16, 15, 14 ... 2 dots) to a single ellipsis
//   4. drop ornamentals (「 ～ ♪)
//   5. fold "。" -> "."  (and "…。" -> ".")
//   6. drop leading full-width space on new lines
//   7. protect color tags: <color_X> -> <&color_X>
//   8. glossary substitution (GlossaryCache.Apply)
//   8b. inline placeholders -> sigils (PlaceholderTags.Swap): <kyodai_rel1> -> <&7_aa>, ...
//   9. split on `<[^%&]*?>` tags; track per-fragment is_list / prepend_nl / append_nl
//  10. send fragment text list to backend
//  11. for each translated fragment, sanitize spaces, normalize NFKD, wrap,
//      restore color tags, optionally inject <br>, optionally re-prepend/append \n,
//      and handle <voice> end-of-string rule
//
// Two things in step 11 can be changed by the active language pack (see
// ClpkTextOptions): the NFKD-to-ASCII normalisation can be switched off, for
// packs used with a game mod that can draw accented characters, and the
// number of lines per dialogue box (where <br> page breaks go) can differ from
// the default 3. The wrap width was always a parameter.
//
// Inline placeholders -- tags the game fills with a word in the middle of a
// sentence, such as the sibling word (<kyodai_rel1>: "sister"), names and
// titles -- are swapped for short sigils (<&7_aa>, ...; see PlaceholderTags)
// before the split, and back at the very end. A sigil contains '&', so the
// split in step 9 leaves it inside its sentence: the sentence goes to the
// service whole, and is wrapped whole, with the sigil (about as long as the
// word the game puts there) counted where it stands. Without this, the split
// cut the sentence in two at the tag; each half was translated and wrapped on
// its own and glued back around the tag with no space or line break, giving
// "...your return home.sisterPlease listen..." and lines too long for the box.
// (Most name tags, like <pc> and <kyodai>, are filled in by the server before
// the text reaches us, so for them the swap usually has nothing to do.)
//
// Services don't always hand a sigil back intact: one lost its angle brackets,
// and "&13_aaaaaaf" showed on screen where the player's name belonged (why the
// swap was taken out in #568). Swapping back now accepts the shapes they come
// back in -- brackets missing, spaces inside, full-width, HTML-escaped -- and
// if anything sigil-like is still left after that, the whole translation is
// dropped (""): the Japanese stays on screen and nothing is cached, rather
// than showing the code. No stripping of honorifics after
// <pc>/<cs_pchero>/<kyodai>.
public sealed class Translator
{
    private static readonly Regex JpRegex = new(@"\p{IsHiragana}|\p{IsKatakana}|\p{IsCJKUnifiedIdeographs}", RegexOptions.Compiled);
    private static readonly Regex ColorOpen = new(@"<color_(\w+)>", RegexOptions.Compiled);
    private static readonly Regex ColorOpenProtected = new(@"<&color_(\w+)>", RegexOptions.Compiled);
    private static readonly Regex ColorBareProtected = new(@"(?<!<)&color_(\w+)>", RegexOptions.Compiled);
    private static readonly Regex TagRe = new(@"(<[^%&]*?>)", RegexOptions.Compiled);
    private static readonly Regex SelectRe = new(@"<select.*?>", RegexOptions.Compiled);
    private static readonly Regex VoiceRe = new(@"<voice.*?>", RegexOptions.Compiled);

    private static readonly string[] Alignments = { "<center>", "<right>", "<left>" };
    private static readonly string[] Ellipses =
    {
        "…………………………………………", "………………………………………", "……………………………………",
        "…………………………………", "………………………………",   "……………………………",
        "…………………………",   "………………………",     "……………………",
        "…………………",     "………………",         "……………",
        "…………",         "………",              "……",
    };
    private static readonly string[] Oddities = { "「", "～", "♪" };

    private volatile ITranslationBackend _backend; // swapped live by UpdateBackend
    private GlossaryCache _glossary;
    private volatile bool _disableNormalization;   // set live by UpdateTextOptions

    public Translator(ITranslationBackend backend, GlossaryCache glossary)
    {
        _backend = backend;
        _glossary = glossary;
    }

    // Lets ClarityRuntime switch translation service/key/model between runs
    // without rebuilding the whole runtime (see ClarityRuntime.UpdateBackend).
    public void UpdateBackend(ITranslationBackend backend) => _backend = backend;

    // Lets ClarityRuntime swap in a freshly-reloaded glossary after the background
    // translation-data update finishes, so a running session picks up new custom
    // translations without needing a launcher restart.
    public void UpdateGlossary(GlossaryCache glossary) => _glossary = glossary;

    // Set from the active language pack on every Run (ClarityRuntime.UpdateTextOptions).
    // True keeps translated text as the service returned it -- ñ, é, ü and so on --
    // instead of reducing it to plain ASCII.
    public void UpdateTextOptions(bool disableNormalization) => _disableNormalization = disableNormalization;

    public static bool IsTextJapanese(string text)
    {
        var sanitized = Regex.Replace(text, "<.+?>", "");
        return JpRegex.IsMatch(sanitized);
    }

    private static bool HasLatinLetterOrDigit(string text) =>
        text.Any(c => c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9'));

    private static string NormalizeText(string text)
    {
        var normalized = text.Normalize(NormalizationForm.FormKD);
        var sb = new StringBuilder(normalized.Length);
        foreach (var c in normalized)
            if (c <= 0x7F) sb.Append(c);
        return sb.ToString();
    }

    // What step 11 does to a translated fragment's characters. Normally that is
    // NormalizeText (plain ASCII only). With normalisation switched off the text
    // is kept, only composed (NFC) so an accented letter is one character and
    // counts as one when wrapping.
    private string CleanText(string text) =>
        _disableNormalization ? text.Normalize(NormalizationForm.FormC) : NormalizeText(text);

    // A letter or digit that isn't kana or kanji -- i.e. evidence of a real
    // translation in ANY alphabet. Used in place of HasLatinLetterOrDigit when
    // normalisation is off, where the output needn't be Latin at all.
    private static bool HasNonJapaneseLetterOrDigit(string text) =>
        text.Any(c => char.IsLetterOrDigit(c) && !JpRegex.IsMatch(c.ToString()));

    // Returns "" when there is no translation to give: the "None" service is
    // selected, the backend failed, or it handed back nothing but Japanese.
    // Every caller treats "" as "leave the original text alone and don't cache
    // anything".
    //
    // `linesPerBox` is how many lines fit in one dialogue box: with addBrs, a
    // <br> page break goes in after every that-many wrapped lines.
    public string Translate(string text, int wrapWidth, int? maxLines = null, bool addBrs = true,
                            int linesPerBox = TextWrapping.DefaultLinesPerBox)
    {
        // "None": curated sources only. Stop before the glossary/normalise steps,
        // which would otherwise turn the untouched Japanese into a few stray
        // glossary words and punctuation.
        if (_backend is NoneBackend) return "";

        // Stage 1-8: prepare the source text.
        var output = text.Replace("<br>", "　");

        foreach (var a in Alignments) output = output.Replace(a, "");
        foreach (var e in Ellipses) output = output.Replace(e, "…");
        foreach (var o in Oddities) output = output.Replace(o, "");

        output = output.Replace("…。", ".");
        output = output.Replace("。", ".");
        output = output.Replace("\n　", "\n");

        output = ColorOpen.Replace(output, "<&color_$1>");
        output = _glossary.Apply(output);
        output = PlaceholderTags.Swap(output);

        var pristine = output;

        // Stage 9: split on tags; preserve captured tag separators.
        var splits = TagRe.Split(output).Where(s => s.Length > 0).ToList();

        var strAttrs = new List<FragmentAttr>();
        var fragIndices = new List<int>();  // position in splits[] for is_list lookback

        for (var i = 0; i < splits.Count; i++)
        {
            var s = splits[i];
            if (TagRe.IsMatch(s)) continue;

            if (s == "\n") continue;

            var idx = strAttrs.Count;
            pristine = pristine.Replace(s, $"<replace_me_index_{idx}>");

            if (s.StartsWith('\n'))
            {
                var lookback = i - 1;
                if (lookback >= 0 && SelectRe.IsMatch(splits[lookback]))
                {
                    strAttrs.Add(new FragmentAttr
                    {
                        Text = s,
                        IsList = true,
                        PrependNewline = false,
                        AppendNewline = false,
                    });
                    fragIndices.Add(i);
                    continue;
                }
            }

            var appendNl = s.EndsWith('\n');
            var prependNl = s.StartsWith('\n');
            var sansNl = s.Replace("\n", "").Trim();

            strAttrs.Add(new FragmentAttr
            {
                Text = sansNl,
                IsList = false,
                PrependNewline = prependNl,
                AppendNewline = appendNl,
            });
            fragIndices.Add(i);
        }

        // Stage 10: build the to-translate list, expanding list fragments line-by-line.
        var toTranslate = new List<string>();
        foreach (var a in strAttrs)
        {
            if (!a.IsList)
                toTranslate.Add(a.Text);
            else
                foreach (var line in a.Text.Split('\n'))
                    if (!string.IsNullOrEmpty(line))
                        toTranslate.Add(line);
        }

        // Only real text goes to the backend. A fragment that is empty or just
        // whitespace (a line that was only a full-width space, say) has nothing to
        // translate, and an empty list is worse: Google answers 400 "Required Text"
        // and other services reject it too. If there is nothing at all to send
        // (text made only of tags and whitespace) there is no translation to give,
        // so return "" without calling the backend; otherwise the blanks are put
        // back in their places afterwards.
        var sendIndexes = new List<int>();
        for (var i = 0; i < toTranslate.Count; i++)
            if (!string.IsNullOrWhiteSpace(toTranslate[i])) sendIndexes.Add(i);
        if (sendIndexes.Count == 0)
            return "";

        var sent = _backend.Translate(sendIndexes.Select(i => toTranslate[i]).ToList());
        if (sent == null || sent.Count != sendIndexes.Count)
            return "";

        var translatedFull = new string[toTranslate.Count];
        Array.Fill(translatedFull, "");
        for (var k = 0; k < sendIndexes.Count; k++)
            translatedFull[sendIndexes[k]] = sent[k];
        IReadOnlyList<string> translated = translatedFull;

        // Stage 10b: redistribute translated entries back to attrs.
        for (var c = 0; c < translated.Count; c++)
        {
            if (c >= strAttrs.Count) break;
            if (!strAttrs[c].IsList)
            {
                strAttrs[c].Text = translated[c];
            }
            else
            {
                // list fragments collect the remainder of translated[].
                var joined = string.Join('\n', translated.Skip(c)) + "\n";
                strAttrs[c].Text = joined;
                break;
            }
        }

        // Nothing English in the backend's output for text that was Japanese
        // means it came back untranslated (an echo, or a failed request that
        // returned its input). Normalising that below would delete every
        // Japanese character and leave punctuation, so give up here instead.
        var looksTranslated = _disableNormalization
            ? translated.Any(t => !IsTextJapanese(t) && HasNonJapaneseLetterOrDigit(t))
            : translated.Any(t => HasLatinLetterOrDigit(NormalizeText(t)));
        if (toTranslate.Any(IsTextJapanese) && !looksTranslated)
            return "";

        // Stage 11: post-process each fragment back into pristine.
        for (var c = 0; c < strAttrs.Count; c++)
        {
            var attr = strAttrs[c];
            var t = attr.Text;

            t = t.Replace("　 ", " ")
                 .Replace(" 　", " ")
                 .Replace("　", " ")
                 .Replace("  ", " ")
                 .Replace("..................", "...")
                 .Replace("...............", "...")
                 .Replace("............", "...")
                 .Replace(".........", "...")
                 .Replace("......", "...")
                 .Replace("....", "...");

            t = t.Replace("’", "'");

            var updated = t.Replace("—", "--");
            updated = CleanText(updated);

            if (attr.IsList)
            {
                updated = ColorOpenProtected.Replace(updated, "<color_$1>");
                updated = ColorBareProtected.Replace(updated, "<color_$1>");
                updated = updated.Replace("\n ", "\n");
                updated = updated.Replace("\n　", "\n");
                pristine = pristine.Replace($"<replace_me_index_{c}>", updated);
            }
            else
            {
                updated = TextWrapping.Fill(updated, wrapWidth, maxLines);
                updated = ColorOpenProtected.Replace(updated, "<color_$1>");
                updated = ColorBareProtected.Replace(updated, "<color_$1>");

                if (addBrs)
                    updated = TextWrapping.InjectBrEveryNLines(updated, linesPerBox);

                if (attr.PrependNewline) updated = "\n" + updated;
                if (attr.AppendNewline) updated = updated + "\n";

                // Voice tag rule: if pristine_str matches <voice...> (but not the Asfeld
                // IEV_GS variant), and the previous tag in pristine_str was a <voice...>,
                // ensure this fragment ends with <br>\n.
                if (VoiceRe.IsMatch(pristine) && !pristine.Contains("IEV_GS"))
                {
                    var tagList = TagRe.Matches(pristine).Select(m => m.Value).ToList();
                    var curIdx = tagList.IndexOf($"<replace_me_index_{c}>");
                    if (curIdx >= 0 && curIdx != tagList.Count - 1)
                    {
                        var lookback = curIdx - 1;
                        if (lookback >= 0 && VoiceRe.IsMatch(tagList[lookback]))
                            if (!updated.EndsWith("<br>"))
                                updated += "<br>\n";
                    }
                }

                pristine = pristine.Replace($"<replace_me_index_{c}>", updated);
            }
        }

        // Mangled placeholder that couldn't be put back: no translation (above).
        var restored = PlaceholderTags.SwapBack(pristine);
        return PlaceholderTags.HasLeftover(restored) ? "" : restored;
    }

    private sealed class FragmentAttr
    {
        public string Text { get; set; } = "";
        public bool IsList { get; set; }
        public bool PrependNewline { get; set; }
        public bool AppendNewline { get; set; }
    }
}
