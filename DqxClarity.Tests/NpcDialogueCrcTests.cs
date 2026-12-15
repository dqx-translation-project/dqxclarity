using DqxClarity.Packets.Types;
using Xunit;

namespace DqxClarity.Tests;

// NpcDialoguePacket's crc_value is the standard (zlib) CRC-32 of the text,
// computed in the class itself.
public class NpcDialogueCrcTests
{
    [Fact]
    public void StandardCheckValue()
    {
        // The CRC-32 check value every implementation agrees on.
        Assert.Equal(0xCBF43926u, NpcDialoguePacket.CalculateCrc("123456789"));
        Assert.Equal(0u, NpcDialoguePacket.CalculateCrc(""));
    }

    [Fact]
    public void MatchesTheCrcTheServerSent()
    {
        // docs/packets/references/npc_dialogue_sister_iori: the packet from the
        // mismatch report; its stored crc_value is F5 99 20 56.
        var capture = ReferenceCaptures.Load("npc_dialogue_sister_iori");
        var data = capture.Data;
        var textLength = BitConverter.ToInt32(data, 12);
        var text = System.Text.Encoding.UTF8.GetString(data, 16, textLength - 1);
        Assert.Equal(0x562099F5u, NpcDialoguePacket.CalculateCrc(text));
        Assert.Equal(0x562099F5u, BitConverter.ToUInt32(data, data.Length - 4));
    }
}
