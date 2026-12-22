using System.Buffers.Binary;
using System.Text;
using DqxClarity.Packets.Types;
using Xunit;

namespace DqxClarity.Tests;

// HappyLotteryNamePacket: the lottery's name at the end of both packets,
// translated from custom_concierge_mail_names on an exact match.
public class HappyLotteryNameTests
{
    private const string Japanese = "年末大勝負くじ☆２０２６";
    private const string English = "Year-End Showdown Lottery 2026";

    [Theory]
    [InlineData("happy_lottery_1", HappyLotteryNamePacket.Variant.Info, 360)]
    [InlineData("happy_lottery_2", HappyLotteryNamePacket.Variant.Name, 204)]
    public void NameIsTranslatedOnAMatch(string capture, HappyLotteryNamePacket.Variant variant, int lengthOffset)
    {
        var data = ReferenceCaptures.Load(capture).Data;
        var deps = TestDependencies.Create(new IdentityRomanizer());
        deps.M00Dict("custom_concierge_mail_names")[Japanese] = English;

        var packet = new HappyLotteryNamePacket(data, deps, variant);
        packet.Build();

        var modified = Assert.IsType<byte[]>(packet.ModifiedData);
        // Everything before the name is untouched...
        Assert.True(modified.AsSpan(0, lengthOffset).SequenceEqual(data.AsSpan(0, lengthOffset)));
        // ...then the new length (with the null) and the English name end the packet.
        var length = BinaryPrimitives.ReadUInt32LittleEndian(modified.AsSpan(lengthOffset, 4));
        Assert.Equal((uint)(Encoding.UTF8.GetByteCount(English) + 1), length);
        Assert.Equal(English + "\0", Encoding.UTF8.GetString(modified, lengthOffset + 4, (int)length));
        Assert.Equal(lengthOffset + 4 + (int)length, modified.Length);

        // And the rebuilt packet parses again.
        new HappyLotteryNamePacket(modified, deps, variant).Build();
    }

    [Theory]
    [InlineData("happy_lottery_1", HappyLotteryNamePacket.Variant.Info)]
    [InlineData("happy_lottery_2", HappyLotteryNamePacket.Variant.Name)]
    public void UnknownNameLeavesThePacketAlone(string capture, HappyLotteryNamePacket.Variant variant)
    {
        var data = ReferenceCaptures.Load(capture).Data;
        var packet = new HappyLotteryNamePacket(data, TestDependencies.Create(new IdentityRomanizer()), variant);
        packet.Build();
        Assert.Null(packet.ModifiedData);
    }
}
