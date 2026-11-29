using System.Text.RegularExpressions;

namespace DqxClarity.Updates;

internal static class TranslationConstants
{
    public const string CustomTranslationsZipUrl =
        "https://github.com/dqx-translation-project/dqx-custom-translations/archive/refs/heads/main.zip";

    // ── Custom translations source (language pack option) ───────────────
    // A language pack can name its own source to download in place of
    // dqx-custom-translations (CLPK header field "custom_translations_url"):
    // a GitHub repo, or a direct link to a zip. Either must be laid out like
    // dqx-custom-translations (json/, csv/, ...); the folders can sit at the
    // top of the zip or inside one top-level folder, as in GitHub's zips.
    //
    // Accepted forms:
    //   https://<any host>/<path>.zip              -> that zip, downloaded as-is
    //                                                 (https only; a query string is fine)
    //   https://github.com/<owner>/<repo>          -> zip of the repo's main branch
    //   https://github.com/<repo>                  -> owner dqx-translation-project
    //   https://github.com/<owner>/<repo>/tree/<branch>  -> that branch instead of main
    //   (trailing "/" and ".git" are fine on repo links)
    // Anything else is rejected, and dqxclarity uses the default repo.

    public const string DefaultCustomTranslationsOwner = "dqx-translation-project";
    public const string DefaultCustomTranslationsBranch = "main";

    // GitHub's own rules for owner and repo names are narrower than this; it
    // just keeps anything that isn't a plain name out of the download URL.
    private static readonly Regex RepoNamePart = new("^[A-Za-z0-9._-]+$", RegexOptions.CultureInvariant);

    /// <summary>
    /// The zip to download for a custom translations link: a direct https .zip link as-is, or a
    /// GitHub repo link turned into its zip download. False (and null) for a blank or unrecognised
    /// link.
    /// </summary>
    public static bool TryGetCustomTranslationsZipUrl(string? repoUrl, out string? zipUrl)
    {
        zipUrl = null;
        if (string.IsNullOrWhiteSpace(repoUrl)) return false;
        if (!Uri.TryCreate(repoUrl.Trim(), UriKind.Absolute, out var uri)) return false;

        // Direct zip link, any host. Checked first, so a zip on github.com (a
        // release asset, say) isn't mistaken for a repo link.
        if (IsDirectZipUrl(uri))
        {
            zipUrl = uri.GetComponents(UriComponents.HttpRequestUrl, UriFormat.UriEscaped);
            return true;
        }

        if (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp) return false;
        if (!uri.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase)
            && !uri.Host.Equals("www.github.com", StringComparison.OrdinalIgnoreCase)) return false;
        if (!string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment)) return false;

        var parts = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries)
            .Select(p => Uri.UnescapeDataString(p)).ToArray();

        string owner, repo, branch = DefaultCustomTranslationsBranch;
        switch (parts.Length)
        {
            case 1:
                owner = DefaultCustomTranslationsOwner;
                repo = parts[0];
                break;
            case 2:
                (owner, repo) = (parts[0], parts[1]);
                break;
            case >= 4 when parts[2] == "tree":
                (owner, repo) = (parts[0], parts[1]);
                branch = string.Join('/', parts[3..]);
                break;
            default:
                return false;
        }

        if (repo.EndsWith(".git", StringComparison.OrdinalIgnoreCase)) repo = repo[..^4];
        if (!RepoNamePart.IsMatch(owner) || !RepoNamePart.IsMatch(repo)) return false;
        if (branch.Split('/').Any(seg => !RepoNamePart.IsMatch(seg))) return false;

        zipUrl = $"https://github.com/{owner}/{repo}/archive/refs/heads/{branch}.zip";
        return true;
    }

    /// <summary>An https link whose path ends in .zip (a query string is allowed).</summary>
    public static bool IsDirectZipUrl(Uri uri) =>
        uri.Scheme == Uri.UriSchemeHttps
        && !string.IsNullOrEmpty(uri.Host)
        && uri.AbsolutePath.EndsWith(".zip", StringComparison.OrdinalIgnoreCase);

    /// <summary>The zip to download for a pack's custom translations link: the link's zip or repo
    /// when it is valid, otherwise the default dqx-custom-translations.</summary>
    public static string ResolveCustomTranslationsZipUrl(string? repoUrl) =>
        TryGetCustomTranslationsZipUrl(repoUrl, out var zip) ? zip! : CustomTranslationsZipUrl;

    public const string MonstersJsonUrl =
        "https://raw.githubusercontent.com/dqx-translation-project/dqx_translations/main/json/_lang/en/subPackage02Client.json";
    public const string NpcJsonUrl =
        "https://raw.githubusercontent.com/dqx-translation-project/dqx_translations/main/json/_lang/en/smldt_msg_pkg_NPC_DB.json";
    public const string ItemsJsonUrl =
        "https://raw.githubusercontent.com/dqx-translation-project/dqx_translations/main/json/_lang/en/subPackage05Client.json";
    public const string KeyItemsJsonUrl =
        "https://raw.githubusercontent.com/dqx-translation-project/dqx_translations/main/json/_lang/en/subPackage41Client.json";
    public const string QuestsJsonUrl =
        "https://raw.githubusercontent.com/dqx-translation-project/dqx_translations/main/json/_lang/en/eventTextSysQuestaClient.json";
    public const string CutsceneJsonUrl =
        "https://raw.githubusercontent.com/dqx-translation-project/dqx_translations/main/json/_lang/en/eventTextSysEventaClient.json";

    public const string CommunityStringApiUrl = "https://community-string-api.ethene.wiki";

    // ── Name files bundled in a language pack ───────────────────────────
    // A pack can carry its own copies of the six TranslationFiles below (the
    // same json the pack's ETPs were built from), so packet translations use
    // the pack's language instead of the English dqx_translations repo. They go
    // in this folder of the pack's zip, under their usual file names
    // (subPackage02Client.json, ...). dqxclarity reads them straight from the
    // pack and never extracts this folder into Game\mods. Any file the pack
    // doesn't have is downloaded as before.
    public const string PackDataFolder = "dqxclarity/json";

    // A pack can also bundle its own custom translations in this folder, laid
    // out like the dqx-custom-translations repo (json/, csv/merge.xlsx,
    // csv/glossary.csv, optional generate_glossary/ignore.py). When the folder
    // is there, it is used instead of downloading -- the pack's custom
    // translations URL and the default repo are not used. See TranslationUpdater.
    public const string PackCustomTranslationsFolder = "dqxclarity/custom-translations";

    /// <summary>True for a zip entry (normalised to '/' separators, no leading '/') inside
    /// <see cref="PackDataFolder"/>'s top folder -- data for dqxclarity, not a game file.</summary>
    public static bool IsPackDataEntry(string normalizedEntry) =>
        normalizedEntry.Equals("dqxclarity", StringComparison.OrdinalIgnoreCase)
        || normalizedEntry.StartsWith("dqxclarity/", StringComparison.OrdinalIgnoreCase);

    /// <summary>The file name a TranslationFiles entry has in the repo, and in a pack.</summary>
    public static string SourceFileName(string url) => Path.GetFileName(new Uri(url).AbsolutePath);

    public static readonly (string Url, string Name)[] TranslationFiles =
    {
        (MonstersJsonUrl, "monsters"),
        (NpcJsonUrl,      "npcs"),
        (ItemsJsonUrl,    "items"),
        (KeyItemsJsonUrl, "key_items"),
        (QuestsJsonUrl,   "quests"),
        (CutsceneJsonUrl, "story_names"),
    };
}
