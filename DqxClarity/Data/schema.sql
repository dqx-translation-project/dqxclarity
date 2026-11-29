-- Translation caches (dialog, quests, story_so_far, walkthrough) hold one row
-- per Japanese line PER LANGUAGE: "lang" is the translation target language
-- code (en, fr, ...) and "en" holds the translation in that language (the
-- column keeps its old name for tools that read this db). Databases from
-- before "lang" existed are migrated by ClarityDb.CreateSchema, with their
-- rows tagged 'en'.
CREATE TABLE IF NOT EXISTS "dialog" (
	"ja"	TEXT NOT NULL,
	"npc_name"	TEXT,
	"en"	TEXT,
	"lang"	TEXT NOT NULL DEFAULT 'en',
	PRIMARY KEY("ja", "lang")
);

CREATE TABLE IF NOT EXISTS "fixed_dialog_template" (
	"ja"	TEXT NOT NULL UNIQUE,
	"en"	TEXT,
	"bad_string"	INTEGER,
	PRIMARY KEY("ja")
);

CREATE TABLE IF NOT EXISTS "bad_strings" (
	"ja"	TEXT NOT NULL UNIQUE,
	"en"	TEXT,
	PRIMARY KEY("ja")
);

CREATE TABLE IF NOT EXISTS "player" (
	"type"	TEXT NOT NULL,
	"name"	TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS "quests" (
	"ja"	TEXT NOT NULL,
	"en"	TEXT,
	"lang"	TEXT NOT NULL DEFAULT 'en',
	PRIMARY KEY("ja", "lang")
);

CREATE TABLE IF NOT EXISTS "story_so_far" (
	"ja"	TEXT NOT NULL,
	"en"	TEXT,
	"lang"	TEXT NOT NULL DEFAULT 'en',
	PRIMARY KEY("ja", "lang")
);

CREATE TABLE IF NOT EXISTS "story_so_far_template" (
	"ja"	TEXT NOT NULL UNIQUE,
	"en"	TEXT
);

CREATE TABLE IF NOT EXISTS "walkthrough" (
	"ja"	TEXT NOT NULL,
	"en"	TEXT,
	"lang"	TEXT NOT NULL DEFAULT 'en',
	PRIMARY KEY("ja", "lang")
);

CREATE TABLE IF NOT EXISTS "m00_strings" (
	"ja"	TEXT NOT NULL,
	"en"	TEXT,
	"file"	TEXT
);

CREATE TABLE IF NOT EXISTS "glossary" (
	"ja"	TEXT,
	"en"	TEXT,
	PRIMARY KEY("ja")
);

CREATE UNIQUE INDEX IF NOT EXISTS "dialog_lang_index" ON "dialog" (
	"ja", "lang"
);

CREATE UNIQUE INDEX IF NOT EXISTS "quests_lang_index" ON "quests" (
	"ja", "lang"
);

CREATE UNIQUE INDEX IF NOT EXISTS "story_so_far_lang_index" ON "story_so_far" (
	"ja", "lang"
);

CREATE UNIQUE INDEX IF NOT EXISTS "walkthrough_lang_index" ON "walkthrough" (
	"ja", "lang"
);

CREATE INDEX IF NOT EXISTS "m00_strings_index" ON "m00_strings" (
	"ja"
);

CREATE UNIQUE INDEX IF NOT EXISTS "glossary_index" ON "glossary" (
	"ja"
);

CREATE UNIQUE INDEX IF NOT EXISTS "bad_strings_index" ON "bad_strings" (
	"ja"
);

-- web-API screens (shop, photo board): one row per text and target language;
-- source 'seed' = curated, never overwritten by machine results.
CREATE TABLE IF NOT EXISTS "web_text" (
	"ja"	TEXT NOT NULL,
	"lang"	TEXT NOT NULL,
	"en"	TEXT,
	"source"	TEXT,
	PRIMARY KEY("ja","lang")
);
