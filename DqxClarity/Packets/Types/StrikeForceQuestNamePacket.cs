using System.Text;
using DqxClarity.Translation;

namespace DqxClarity.Packets.Types;

// The names of Strike Force quests, sent on their own (one or more per
// packet) -- opcode 0x5D, marker 0x374A. Strike Force quest names come from the server rather than the
// client's local files, so there are no dictionary entries for them; they
// always follow <japanese monster name>討伐！, translated as
// "Hunt <english monster name>!" by looking the monster up in the m00
// 'monsters' dictionary. See StrikeForceQuestName for the pattern, which
// QuestPacket also uses for the same quests' names in the Quest Log and Quest
// Accept packets.
//
// Layout (after opcode + marker): a list of quests.
//   header   12 bytes -- 8 zero bytes, then u32 count: how many quests follow
//            (1 in the first two captures, 2 in the third). Passthrough.
//   quest[count], 60 bytes each:
//     id     2 bytes -- the quest's number: the same value the Quest Accept
//            packet carries as its quest_number for that quest (C5 43 in the
//            こうていタップ capture). Binary, so any byte value. Passthrough.
//     name   56-byte fixed cstring (utf-8, null-terminated, zero-padded) --
//            the same slot size as QuestPacket's chapter/name fields
//     tail   2 bytes -- 01 00 in every capture. Passthrough.
//
// So a packet is exactly 12 + count x 60 bytes. Until the third capture the
// count was always 1 and the layout was read as a fixed 72-byte packet (the
// count as part of a 14-byte header), which made the two-quest packet a
// mismatch.
//
// Each name is written back into its own 56-byte slot (zero-padded, cut on a
// utf-8 character boundary if it ever exceeded 55 bytes), so the packet's
// length never changes. A name that doesn't match the pattern, or whose
// monster isn't in the dictionary, is left as it is.
//
// Samples: docs/packets/references/strike_force_quest_name_1
//          (暴君バサグランデ強討伐！), strike_force_quest_name_2
//          (こうていタップ討伐！) and strike_force_quest_name_3 (two quests:
//          グレイブディガー強討伐！ and 魔女グレイツェル強討伐！)
// Hardening (2026-11): the size must match the count and every slot must hold
// text, so if a game update moves things, PacketGuard passes the packet
// through untouched and files a mismatch report instead of looking up
// whatever bytes happen to be there.
public sealed class StrikeForceQuestNamePacket : IPacket
{
    private const int HeaderBytes = 12;
    private const int CountOffset = 8;
    private const int IdBytes     = 2;
    private const int NameBytes   = 56;
    private const int TailBytes   = 2;
    private const int EntryBytes  = IdBytes + NameBytes + TailBytes; // 60
    private const int MaxCount    = 64;  // sanity cap on the count field

    private readonly byte[] _raw;
    private readonly PacketDependencies _deps;

    // Offset and text of each quest's name slot.
    private readonly List<(int Offset, string Name)> _names = new();

    public byte[]? ModifiedData { get; private set; }

    public StrikeForceQuestNamePacket(byte[] payloadData, PacketDependencies deps)
    {
        _raw = payloadData;
        _deps = deps;
        Parse();
    }

    private void Parse()
    {
        if (_raw.Length < HeaderBytes)
            throw new PacketLayoutException(
                $"strike force quest name: {_raw.Length} bytes is shorter than the {HeaderBytes}-byte header", 0);

        var count = BitConverter.ToUInt32(_raw, CountOffset);
        if (count == 0 || count > MaxCount)
            throw new PacketLayoutException($"strike force quest name: implausible quest count {count}", CountOffset);
        PacketText.RequireSize(_raw, HeaderBytes + (int)count * EntryBytes, $"strike force quest name ({count} quests)");

        for (var i = 0; i < count; i++)
        {
            var offset = HeaderBytes + i * EntryBytes + IdBytes;
            // Cstring inside the fixed slot: stop at the first null. Anything
            // that isn't text means the slots have moved.
            if (!PacketText.TryReadSlot(_raw.AsSpan(offset, NameBytes), out var name))
                throw new PacketLayoutException($"strike force quest {i + 1}: name slot does not hold text", offset);
            _names.Add((offset, name));
        }
    }

    public void Build()
    {
        var monsters = _deps.M00Dict("monsters");
        byte[]? result = null;
        foreach (var (offset, name) in _names)
        {
            if (name.Length == 0) continue;
            var translated = StrikeForceQuestName.Translate(name, monsters);
            if (translated == null || translated == name) continue;

            var bytes = TruncateUtf8(Encoding.UTF8.GetBytes(translated), NameBytes - 1);
            // Copy the original once and rewrite only the name slots.
            result ??= (byte[])_raw.Clone();
            Array.Clear(result, offset, NameBytes);
            Buffer.BlockCopy(bytes, 0, result, offset, bytes.Length);
        }
        if (result != null) ModifiedData = result;
    }

    private static byte[] TruncateUtf8(byte[] bytes, int max)
    {
        if (bytes.Length <= max) return bytes;
        var cut = max;
        // Back up off any UTF-8 continuation byte so a character isn't split.
        while (cut > 0 && (bytes[cut] & 0xC0) == 0x80) cut--;
        return bytes[..cut];
    }
}
