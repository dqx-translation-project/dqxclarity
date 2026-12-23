using DqxClarity.Packets;
using DqxClarity.Packets.Types;
using Xunit;

namespace DqxClarity.Tests;

// SiblingNameChangePacket: keeps the sibling name in PlayerContext (and so
// everything built from <snplacehold>) in step with an in-game rename.
public class SiblingNameChangeTests
{
    private const uint CharacterId = 0x01DA5B43; // from the capture

    [Theory]
    [InlineData("sibling_name_change", 0x01DA5B43u, "サトシ")]
    [InlineData("sibling_name_change_2", 0x01DA755Eu, "ラリー")]
    public void CaptureParses(string name, uint id, string sibling)
    {
        var capture = ReferenceCaptures.Load(name);
        Assert.Equal("SiblingNameChange", capture.PacketName);

        var packet = new SiblingNameChangePacket(capture.Data, TestDependencies.Create(new IdentityRomanizer()));
        Assert.Equal(id, packet.Id);
        Assert.Equal(1, packet.Kind);
        Assert.Equal(sibling, packet.Name);
    }

    [Fact]
    public void RenameUpdatesTheActiveCharacter()
    {
        var deps = TestDependencies.Create(new IdentityRomanizer());
        deps.PlayerRoster.Update([new CharacterRosterEntry(CharacterId, "シュウブ", "メポ", 3)]);
        deps.PlayerContext.NotifyEntityId(CharacterId, deps);
        Assert.Equal("メポ", deps.PlayerContext.JaSiblingName);

        var packet = new SiblingNameChangePacket(ReferenceCaptures.Load("sibling_name_change").Data, deps);
        packet.Build();

        Assert.Equal("サトシ", deps.PlayerContext.JaSiblingName);
        Assert.Equal("サトシ", deps.PlayerContext.EnSiblingName); // IdentityRomanizer
        Assert.True(deps.PlayerRoster.TryGet(CharacterId, out var entry));
        Assert.Equal("サトシ", entry.JaSiblingName);
    }

    // The name in the packet is replaced with the English one (it's the
    // sibling's dialogue box title); everything before it is untouched.
    [Fact]
    public void NameInThePacketIsTranslated()
    {
        var data = ReferenceCaptures.Load("sibling_name_change").Data;
        var deps = TestDependencies.Create(new IdentityRomanizer());
        deps.PlayerRoster.Update([new CharacterRosterEntry(CharacterId, "シュウブ", "メポ", 3)]);
        deps.PlayerContext.NotifyEntityId(CharacterId, deps);
        // Only after activation: activating drops the m00 dict cache, which
        // would take an entry added to the cached dict before it along with it.
        deps.M00Dict("local_player_names")["サトシ"] = "Satoshi";

        var packet = new SiblingNameChangePacket(data, deps);
        packet.Build();

        Assert.Equal("Satoshi", deps.PlayerContext.EnSiblingName);
        var modified = Assert.IsType<byte[]>(packet.ModifiedData);
        Assert.True(modified.AsSpan(0, 25).SequenceEqual(data.AsSpan(0, 25)));
        Assert.Equal("Satoshi\0", System.Text.Encoding.UTF8.GetString(modified, 25, modified.Length - 25));

        // The rebuilt packet parses again.
        Assert.Equal("Satoshi", new SiblingNameChangePacket(modified, deps).Name);
    }

    // Before a character is identified, the name is still translated, the
    // same way PlayerContext would resolve it.
    [Fact]
    public void NameIsTranslatedEvenBeforeACharacterIsIdentified()
    {
        var deps = TestDependencies.Create(new MarkingRomanizer());
        var packet = new SiblingNameChangePacket(ReferenceCaptures.Load("sibling_name_change_2").Data, deps);
        packet.Build();

        var modified = Assert.IsType<byte[]>(packet.ModifiedData);
        Assert.Equal("Romaji\0", System.Text.Encoding.UTF8.GetString(modified, 25, modified.Length - 25));
    }

    // The packet's u32 isn't reliably the character id, so the rename goes to
    // the active character whatever it says.
    [Fact]
    public void RenameAppliesToTheActiveCharacterWhateverTheId()
    {
        var deps = TestDependencies.Create(new IdentityRomanizer());
        deps.PlayerRoster.Update([new CharacterRosterEntry(1234, "ほか", "あね", 3)]);
        deps.PlayerContext.NotifyEntityId(1234, deps);

        new SiblingNameChangePacket(ReferenceCaptures.Load("sibling_name_change_2").Data, deps).Build();

        Assert.Equal("ラリー", deps.PlayerContext.JaSiblingName);
        Assert.True(deps.PlayerRoster.TryGet(1234, out var entry));
        Assert.Equal("ラリー", entry.JaSiblingName);
    }

    [Fact]
    public void NothingHappensBeforeACharacterIsIdentified()
    {
        var deps = TestDependencies.Create(new IdentityRomanizer());
        deps.PlayerRoster.Update([new CharacterRosterEntry(CharacterId, "シュウブ", "メポ", 3)]);

        new SiblingNameChangePacket(ReferenceCaptures.Load("sibling_name_change").Data, deps).Build();

        Assert.Null(deps.PlayerContext.JaSiblingName);
        Assert.True(deps.PlayerRoster.TryGet(CharacterId, out var entry));
        Assert.Equal("メポ", entry.JaSiblingName);
    }
}
