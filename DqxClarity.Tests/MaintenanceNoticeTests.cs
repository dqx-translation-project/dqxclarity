using DqxClarity.Services;
using Xunit;

namespace DqxClarity.Tests;

// The launcher's "maintenance in progress" notice is translated from a fixed
// template rather than machine translation.
public class MaintenanceNoticeTests
{
    // As game.dqx.jp/smgame/gameRequest/mainte/check returned it, 2026-12-24.
    private const string Notice =
        "現在　メンテナンスをおこなっております。\n\n" +
        "2026年12月24日(木)　13:30より16:00頃まで\n\n" +
        "申し訳ありませんが　しばらくお待ちください。\n";

    [Fact]
    public void InProgressNoticeIsTranslated()
    {
        Assert.Equal(
            "Maintenance is currently in progress.\n\n" +
            "Thu, 12/24/2026, from 13:30 until around 16:00 (JST)\n\n" +
            "Sorry for the inconvenience. Please wait a little while.",
            MaintenanceService.TranslateKnownNotice(Notice));
    }

    [Fact]
    public void OtherTextFallsThrough()
    {
        Assert.Null(MaintenanceService.TranslateKnownNotice("ただいま緊急メンテナンス中です。"));
    }
}
