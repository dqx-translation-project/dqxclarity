using System.Buffers.Binary;

namespace DqxClarity.Packets.Types;

// Sent when the player renames their sibling in-game -- opcode 0x46, marker
// 0x12E2. Two jobs:
//   - keep PlayerContext's sibling name in step with the game. Without it,
//     everything built from <snplacehold> (story_so_far, dialog, bad_strings
//     and the m00 dicts) kept the old name until the next relog, so dialogue
//     using the new name missed the cache and fell back to machine
//     translation.
//   - translate the name in the packet itself. The game uses this name for
//     the sibling's dialogue box title, which otherwise reverts to Japanese
//     after a rename. The English name is the one PlayerContext resolved for
//     the new name (local_player_names, else romaji), or resolved the same
//     way here when no character has been identified yet. No \x04 prefix:
//     the name is shown as a dialogue box title, not a nameplate.
//
// Layout (after opcode + marker), from one capture:
//   0-15   unknown (all zero apart from offset 8: 0x0D, then 0x07) -- ignored
//   16     u32 id. In the first capture it matched the player's own entity id
//          (0x01DA5B43, from a Player entity capture); in the second it was a
//          different value (0x01DA755E) on the same account, so it isn't a
//          reliable character id -- possibly an id for the sibling itself.
//          Not used: only your own sibling can be renamed, so the rename is
//          applied to whichever character PlayerContext has identified
//   20-23  zero -- ignored
//   24     u8, 1 in the capture. Assumed to mean "sibling name"; any other
//          value is left alone in case it's a different kind of rename
//   25     new sibling name, cstring (utf-8, null-terminated), ends the packet
//
// The parse is strict: the name must be non-empty text whose null ends the
// packet, otherwise PacketLayoutException makes PacketGuard pass the original
// through and file a mismatch report. Nothing in the packet holds the name's
// length, so the rebuilt packet is just the first 25 bytes followed by the
// English name and its null.
//
// Samples: docs/packets/references/sibling_name_change (renamed to サトシ) and
//          sibling_name_change_2 (ラリー), both captured 2026-12-22.
public sealed class SiblingNameChangePacket : IPacket
{
    private const int IdOffset = 16;
    private const int KindOffset = 24;
    private const int NameOffset = 25;
    private const byte SiblingKind = 1;

    private readonly byte[] _raw;
    private readonly PacketDependencies _deps;

    public uint Id { get; } // see offset 16 above: not reliably the character id
    public byte Kind { get; }
    public string Name { get; } = "";

    public byte[]? ModifiedData { get; private set; }

    public SiblingNameChangePacket(byte[] payloadData, PacketDependencies deps)
    {
        _raw = payloadData;
        _deps = deps;
        var raw = payloadData;

        if (raw.Length < NameOffset + 2)
            throw new PacketLayoutException(
                $"sibling name change: {raw.Length} bytes is too short for a name at offset {NameOffset}", NameOffset);

        Id = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(IdOffset, 4));
        Kind = raw[KindOffset];

        var nameBytes = raw.AsSpan(NameOffset);
        var nul = nameBytes.IndexOf((byte)0);
        if (nul <= 0 || nul != nameBytes.Length - 1 || !PacketText.TryDecode(nameBytes[..nul], out var name))
            throw new PacketLayoutException(
                "sibling name change: the name isn't non-empty, null-terminated text ending the packet", NameOffset);
        Name = name;
    }

    public void Build()
    {
        if (Kind != SiblingKind) return;
        var context = _deps.PlayerContext;
        context.ApplySiblingRename(Name, _deps);

        var en = context.JaSiblingName == Name && !string.IsNullOrEmpty(context.EnSiblingName)
            ? context.EnSiblingName
            : PlayerContext.ResolveName(Name, _deps);
        if (string.IsNullOrEmpty(en) || en == Name) return;

        var writer = new PacketWriter();
        writer.WriteBytes(_raw.AsSpan(0, NameOffset));
        writer.WriteCString(en);
        ModifiedData = writer.Build();
    }
}
