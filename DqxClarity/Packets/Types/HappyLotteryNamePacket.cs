using System.Buffers.Binary;
using System.Text;

namespace DqxClarity.Packets.Types;

// The name of the current Happy Lottery (ハッピーくじ), e.g. 年末大勝負くじ☆２０２６.
// Two packets carry it, both sent when the lottery is shown, with the name as
// their last field -- opcode 0x33:
//   marker 0xDC32 (Info) -- 401 bytes of Data in the capture: the name
//            follows a large block of numbers that look like the lottery's
//            details (among them 50,000,000, 100,000,000 and 10,000,000:
//            prize amounts?). Name length field at Data offset 360.
//   marker 0xB543 (Name) -- 245 bytes of Data, mostly zeros apart from a few
//            ids shared with the Info packet (1A F7 B7 01, F0 63 B5 32).
//            Name length field at Data offset 204.
// Neither packet's other fields are understood; they're passed through as they
// are.
//
// Layout (after opcode + marker):
//   fields       360 (Info) / 204 (Name) bytes -- passthrough
//   name_length  u32 -- utf-8 byte length of the name INCLUDING the null
//   name         cstring (utf-8, null-terminated)
//   nothing follows the name.
//
// The name is looked up in m00 'custom_concierge_mail_names' (exact match);
// a miss leaves the packet untouched -- no machine translation, no romaji.
// On a match the packet is rebuilt with the translated name at its natural
// length and name_length recomputed.
//
// The parse is strict: the length field must account for the rest of the
// packet exactly and the name must be text, otherwise PacketLayoutException
// makes PacketGuard pass the original through and file a mismatch report.
//
// Samples: docs/packets/references/happy_lottery_1 (Info) and happy_lottery_2
//          (Name), both 年末大勝負くじ☆２０２６, captured together 2026-12-17.
public sealed class HappyLotteryNamePacket : IPacket
{
    public enum Variant
    {
        Info, // 0x33 / 0xDC32
        Name, // 0x33 / 0xB543
    }

    private const int MaxNameBytes = 256; // name_length sanity cap (incl. null)

    private readonly byte[] _raw;
    private readonly PacketDependencies _deps;
    private readonly int _lengthOffset;
    private string _name = "";

    public byte[]? ModifiedData { get; private set; }

    public HappyLotteryNamePacket(byte[] payloadData, PacketDependencies deps, Variant variant)
    {
        _raw = payloadData;
        _deps = deps;
        _lengthOffset = variant == Variant.Info ? 360 : 204;
        Parse(variant);
    }

    private void Parse(Variant variant)
    {
        var what = $"happy lottery name ({variant})";
        if (_raw.Length < _lengthOffset + 4 + 1)
            throw new PacketLayoutException(
                $"{what}: {_raw.Length} bytes is too short for the name at offset {_lengthOffset}", _lengthOffset);

        var length = BinaryPrimitives.ReadUInt32LittleEndian(_raw.AsSpan(_lengthOffset, 4));
        if (length < 1 || length > MaxNameBytes || _lengthOffset + 4 + length != _raw.Length)
            throw new PacketLayoutException(
                $"{what}: name length {length} at offset {_lengthOffset} doesn't end the packet ({_raw.Length} bytes)",
                _lengthOffset);

        var nameBytes = _raw.AsSpan(_lengthOffset + 4, (int)length);
        if (nameBytes[^1] != 0 || !PacketText.TryDecode(nameBytes[..^1], out var name))
            throw new PacketLayoutException($"{what}: the name isn't null-terminated text", _lengthOffset + 4);
        _name = name;
    }

    public void Build()
    {
        if (_name.Length == 0) return;
        var dict = _deps.M00Dict("custom_concierge_mail_names");
        if (!dict.TryGetValue(_name, out var en) || string.IsNullOrEmpty(en) || en == _name) return;

        var writer = new PacketWriter();
        writer.WriteBytes(_raw.AsSpan(0, _lengthOffset));
        writer.WriteU32((uint)(Encoding.UTF8.GetByteCount(en) + 1)); // includes the null
        writer.WriteCString(en);
        ModifiedData = writer.Build();
    }
}
