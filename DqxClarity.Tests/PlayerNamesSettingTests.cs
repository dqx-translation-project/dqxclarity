using System.Text;
using DqxClarity.Packets;
using Xunit;

namespace DqxClarity.Tests;

// The "Player Names" setting (PacketDependencies.TranslatePlayerNames): off
// leaves people's names exactly as the game sent them in lists and menus,
// while your own and your sibling's names in dialogue stay English.
public class PlayerNamesSettingTests
{
    [Theory]
    [InlineData("alliance_member_detail_1")]
    [InlineData("alliance_member_list_3")]
    [InlineData("comm_window_list")]
    [InlineData("friend_invitation")]
    [InlineData("party_invitation")]
    [InlineData("party_list")]
    [InlineData("support_party_list")]
    [InlineData("team_join_message")]
    [InlineData("team_join_notification")]
    public void PlayerNamesOffLeavesNamesAlone(string name)
    {
        var capture = ReferenceCaptures.Load(name);

        // Control: with the setting on, MarkingRomanizer turns names into "Romaji".
        var on = Build(capture, translatePlayerNames: true);
        Assert.NotNull(on);
        Assert.Contains("Romaji", Encoding.UTF8.GetString(on!));

        // Off: the packet isn't modified at all.
        Assert.Null(Build(capture, translatePlayerNames: false));
    }

    // Those two names fill <pnplacehold>/<snplacehold> in dialogue, which
    // stays English with the setting off.
    [Fact]
    public void PlayerNamesOffStillTranslatesOwnAndSiblingNamesForDialogue()
    {
        var deps = TestDependencies.Create(new MarkingRomanizer());
        deps.TranslatePlayerNames = false;
        deps.PlayerRoster.Update([new CharacterRosterEntry(1234, "シュウブ", "メポ", 3)]);
        deps.PlayerContext.NotifyEntityId(1234, deps);

        Assert.Equal("Romaji", deps.PlayerContext.EnPlayerName);
        Assert.Equal("Romaji", deps.PlayerContext.EnSiblingName);
    }

    private static byte[]? Build(ReferenceCaptures.Capture capture, bool translatePlayerNames)
    {
        var deps = TestDependencies.Create(new MarkingRomanizer());
        deps.TranslatePlayerNames = translatePlayerNames;
        var packet = DataPacketRouter.BuildDefaultDispatcher(deps)(capture.OpCode, capture.Marker, capture.Data);
        Assert.NotNull(packet);
        packet!.Build();
        return packet.ModifiedData;
    }
}
