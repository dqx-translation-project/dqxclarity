using DqxClarity.Data;
using Microsoft.Data.Sqlite;
using Xunit;

namespace DqxClarity.Tests;

// The translation caches (dialog, quests, walkthrough, story_so_far) keep one
// row per Japanese line per translation language.
public class PerLanguageCacheTests
{
    private static string NewDbPath()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dqxclarity-tests");
        Directory.CreateDirectory(dir);
        return Path.Combine(dir, Guid.NewGuid().ToString("N") + ".db");
    }

    private static ClarityDb NewDb()
    {
        var db = new ClarityDb(NewDbPath());
        db.CreateSchema();
        return db;
    }

    [Fact]
    public void EachLanguageKeepsItsOwnTranslation()
    {
        var db = NewDb();

        db.CacheLanguage = "en";
        db.Write("こんにちは", "Hello", "quests");
        db.WriteDialog("ありがとう", "Thank you", "NPC");

        db.CacheLanguage = "fr";
        Assert.Null(db.Read("こんにちは", "quests"));
        Assert.Null(db.Read("ありがとう", "dialog"));
        db.Write("こんにちは", "Bonjour", "quests");
        db.WriteDialog("ありがとう", "Merci", "NPC");
        Assert.Equal("Bonjour", db.Read("こんにちは", "quests"));
        Assert.Equal("Merci", db.Read("ありがとう", "dialog"));

        db.CacheLanguage = "EN ";   // normalised
        Assert.Equal("Hello", db.Read("こんにちは", "quests"));
        Assert.Equal("Thank you", db.Read("ありがとう", "dialog"));
    }

    [Fact]
    public void WriteUpdatesOnlyTheCurrentLanguage()
    {
        var db = NewDb();
        db.CacheLanguage = "en";
        db.Write("道", "Road", "walkthrough");
        db.CacheLanguage = "es";
        db.Write("道", "Camino", "walkthrough");
        db.Write("道", "Sendero", "walkthrough");

        Assert.Equal("Sendero", db.Read("道", "walkthrough"));
        db.CacheLanguage = "en";
        Assert.Equal("Road", db.Read("道", "walkthrough"));
    }

    [Fact]
    public void StorySoFarIsReplacedPerLanguage()
    {
        var db = NewDb();
        db.CacheLanguage = "en";
        db.ReplaceStorySoFar(new[] { ("物語", "Story") });
        db.CacheLanguage = "fr";
        db.ReplaceStorySoFar(new[] { ("物語", "Histoire") });
        db.ReplaceStorySoFar(new[] { ("物語", "Récit") });   // replaces fr only

        Assert.Equal("Récit", db.Read("物語", "story_so_far"));
        db.CacheLanguage = "en";
        Assert.Equal("Story", db.Read("物語", "story_so_far"));
    }

    [Fact]
    public void NonCacheTablesAreNotLanguageTagged()
    {
        var db = NewDb();
        db.CacheLanguage = "en";
        db.Write("勇者", "Hero", "glossary");
        db.CacheLanguage = "fr";
        Assert.Equal("Hero", db.Read("勇者", "glossary"));
    }

    [Fact]
    public void OldDatabaseIsMigratedWithRowsTaggedEnglish()
    {
        var path = NewDbPath();
        using (var conn = new SqliteConnection($"Data Source={path}"))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE "dialog" ("ja" TEXT NOT NULL UNIQUE, "npc_name" TEXT, "en" TEXT, PRIMARY KEY("ja"));
                CREATE UNIQUE INDEX "dialog_index" ON "dialog" ("ja");
                CREATE TABLE "quests" ("ja" TEXT NOT NULL UNIQUE, "en" TEXT, PRIMARY KEY("ja"));
                CREATE TABLE "walkthrough" ("ja" TEXT NOT NULL UNIQUE, "en" TEXT, PRIMARY KEY("ja"));
                CREATE TABLE "story_so_far" ("ja" TEXT NOT NULL UNIQUE, "en" TEXT);
                INSERT INTO dialog (ja, npc_name, en) VALUES ('ありがとう', 'NPC', 'Thank you');
                INSERT INTO quests (ja, en) VALUES ('こんにちは', 'Hello');
                INSERT INTO story_so_far (ja, en) VALUES ('物語', 'Story');
                """;
            cmd.ExecuteNonQuery();
        }
        SqliteConnection.ClearAllPools();

        var db = new ClarityDb(path);
        db.CreateSchema();
        db.CreateSchema();   // running again is a no-op

        db.CacheLanguage = "en";
        Assert.Equal("Thank you", db.Read("ありがとう", "dialog"));
        Assert.Equal("Hello", db.Read("こんにちは", "quests"));
        Assert.Equal("Story", db.Read("物語", "story_so_far"));

        // A second language can now be stored alongside.
        db.CacheLanguage = "fr";
        db.WriteDialog("ありがとう", "Merci", "NPC");
        Assert.Equal("Merci", db.Read("ありがとう", "dialog"));
        db.CacheLanguage = "en";
        Assert.Equal("Thank you", db.Read("ありがとう", "dialog"));
    }
}
