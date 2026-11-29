using System.IO.Compression;
using System.Text;
using DqxClarity.Models;
using DqxClarity.Updates;
using Xunit;

namespace DqxClarity.Tests;

// The language pack option that points server-side translations at another
// repo laid out like dqx-custom-translations.
public class CustomTranslationsUrlTests
{
    [Theory]
    [InlineData("https://github.com/my-org/my-repo",
                "https://github.com/my-org/my-repo/archive/refs/heads/main.zip")]
    [InlineData("  https://github.com/my-org/my-repo/  ",
                "https://github.com/my-org/my-repo/archive/refs/heads/main.zip")]
    [InlineData("https://github.com/my-org/my-repo.git",
                "https://github.com/my-org/my-repo/archive/refs/heads/main.zip")]
    [InlineData("https://www.github.com/My.Org/my_repo",
                "https://github.com/My.Org/my_repo/archive/refs/heads/main.zip")]
    [InlineData("https://github.com/my-repo",
                "https://github.com/dqx-translation-project/my-repo/archive/refs/heads/main.zip")]
    [InlineData("https://github.com/my-org/my-repo/tree/dev",
                "https://github.com/my-org/my-repo/archive/refs/heads/dev.zip")]
    [InlineData("https://github.com/dqx-translation-project/dqx-custom-translations",
                TranslationConstants.CustomTranslationsZipUrl)]
    public void GithubRepoLinksBecomeZipDownloads(string link, string expected)
    {
        Assert.True(TranslationConstants.TryGetCustomTranslationsZipUrl(link, out var zip));
        Assert.Equal(expected, zip);
        Assert.Equal(expected, TranslationConstants.ResolveCustomTranslationsZipUrl(link));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("github.com/my-org/my-repo")]                 // no scheme
    [InlineData("https://gitlab.com/my-org/my-repo")]          // not GitHub, not a .zip
    [InlineData("http://example.com/translations.zip")]        // .zip, but not https
    [InlineData("https://example.com/translations.zip.txt")]
    [InlineData("https://example.com/download?file=translations.zip")]   // .zip only in the query
    [InlineData("https://github.com/")]                        // no repo
    [InlineData("https://github.com/my-org/my-repo/blob/main/x.json")]
    [InlineData("https://github.com/my-org/my-repo?tab=readme")]
    [InlineData("https://github.com/my%20org/my-repo")]
    [InlineData("ftp://github.com/my-org/my-repo")]
    public void AnythingElseFallsBackToTheDefault(string? link)
    {
        Assert.False(TranslationConstants.TryGetCustomTranslationsZipUrl(link, out var zip));
        Assert.Null(zip);
        Assert.Equal(TranslationConstants.CustomTranslationsZipUrl,
            TranslationConstants.ResolveCustomTranslationsZipUrl(link));
    }

    [Fact]
    public void FieldIsLeftOutOfTheHeaderWhenUnset()
    {
        var json = System.Text.Json.JsonSerializer.Serialize(new ClpkMetadata { Language = "en" });
        Assert.DoesNotContain("custom_translations_url", json);
    }

    [Fact]
    public void FieldRoundTrips()
    {
        using var ms = new MemoryStream();
        ClpkFormat.Write(ms, new byte[] { (byte)'P', (byte)'K', 3, 4 },
            new ClpkMetadata { Language = "es", CustomTranslationsUrl = "https://github.com/my-org/my-repo" });

        Assert.True(ClpkFormat.TryReadHeader(ms, out var meta, out _, out _));
        Assert.Equal("https://github.com/my-org/my-repo", meta!.CustomTranslationsUrl);
    }

    // ── Direct .zip links ──

    [Theory]
    [InlineData("https://example.com/files/translations.zip")]
    [InlineData("https://example.com/files/Translations.ZIP")]
    [InlineData("https://cdn.example.org/a/b/c.zip?token=abc")]
    [InlineData("https://github.com/my-org/my-repo/releases/download/v1/custom.zip")]   // not taken for a repo link
    [InlineData("https://github.com/my-org/my-repo/archive/refs/heads/dev.zip")]
    public void HttpsZipLinksAreUsedAsIs(string link)
    {
        Assert.True(TranslationConstants.TryGetCustomTranslationsZipUrl(link, out var zip));
        Assert.Equal(link, zip);
        Assert.Equal(link, TranslationConstants.ResolveCustomTranslationsZipUrl(link));
    }

    [Fact]
    public void SurroundingSpacesAreIgnored() =>
        Assert.Equal("https://example.com/t.zip",
            TranslationConstants.ResolveCustomTranslationsZipUrl("  https://example.com/t.zip  "));

    // ── Reading a downloaded zip ──

    private static byte[] Zip(params (string Path, string Text)[] entries)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var (path, text) in entries)
            {
                using var s = zip.CreateEntry(path).Open();
                s.Write(Encoding.UTF8.GetBytes(text));
            }
        return ms.ToArray();
    }

    [Fact]
    public void FoldersAtTheTopOfTheZipAreFound()
    {
        var parts = TranslationUpdater.ReadDownloadedCustomTranslations(
            Zip(("json/custom_lottery_prizes.json", "{}"), ("csv/glossary.csv", "ja,en")),
            "test.zip", CancellationToken.None);
        Assert.Single(parts.Json);
        Assert.Equal("ja,en", parts.GlossaryCsv);
    }

    [Fact]
    public void FoldersInsideOneTopFolderAreFound()   // GitHub's layout
    {
        var parts = TranslationUpdater.ReadDownloadedCustomTranslations(
            Zip(("dqx-custom-translations-main/json/a.json", "{}"),
                ("dqx-custom-translations-main/csv/merge.xlsx", "x")),
            "test.zip", CancellationToken.None);
        Assert.Single(parts.Json);
        Assert.NotNull(parts.MergeXlsx);
    }

    [Fact]
    public void ADownloadThatIsNotAZipIsRejected() =>
        Assert.Throws<InvalidDataException>(() => TranslationUpdater.ReadDownloadedCustomTranslations(
            Encoding.UTF8.GetBytes("<html>Not Found</html>"), "test.zip", CancellationToken.None));

    [Fact]
    public void AZipWithoutTheExpectedFoldersIsRejected() =>
        Assert.Throws<InvalidDataException>(() => TranslationUpdater.ReadDownloadedCustomTranslations(
            Zip(("readme.txt", "hello"), ("data/other.json", "{}")), "test.zip", CancellationToken.None));
}
