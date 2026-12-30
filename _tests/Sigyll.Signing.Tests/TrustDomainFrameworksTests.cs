#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Frameworks;
using Sigyll.Common.ViewModels;

namespace Sigyll.Signing.Tests;

/// <summary>
/// The frameworks a trust domain follows are set in one call: all of what is wanted or, when any of it is refused,
/// none of it, with one audit entry for each framework adopted, changed or dropped.
/// </summary>
public class TrustDomainFrameworksTests
{
    private const string Purpose = """{"exchangePurposeQueryParameter":"purpose"}""";

    private readonly IDbContextFactory<SigyllDbContext> _dbFactory = new TestDbContextFactory();

    private TrustDomainService Service(params TrustFramework[] registry) =>
        new(_dbFactory, TestOperators.Full, NullLogger<TrustDomainService>.Instance) { Registry = registry.Length == 0 ? TrustFrameworks.All : registry };

    private async Task<int> LabsAsync() => (await Service().CreateAsync("Labs", null, [])).Id;

    private async Task<List<(string Id, string Settings)>> HeldAsync(int id) =>
        [.. (await Service().GetAsync(id))!.Frameworks.OrderBy(f => f.FrameworkId, StringComparer.Ordinal).Select(f => (f.FrameworkId, f.Settings))];

    private async Task<List<AuditEvent>> EntriesAsync()
    {
        await using var db = await _dbFactory.CreateDbContextAsync();
        return await db.AuditEvents.Where(e => e.Action.StartsWith("trust-domain.framework-")).OrderBy(e => e.Id).ToListAsync();
    }

    private async Task StoreAsync(int id, string frameworkId, string settings = "{}")
    {
        await using var db = await _dbFactory.CreateDbContextAsync();
        db.TrustDomainFrameworks.Add(new TrustDomainFramework { TrustDomainId = id, FrameworkId = frameworkId, Settings = settings, AdoptedBy = "someone" });
        await db.SaveChangesAsync();
    }

    private static async Task<string> RefusalAsync(Func<Task> work) => (await Should.ThrowAsync<InvalidOperationException>(work)).Message;

    [Fact]
    public async Task ANewTrustDomainFollowsNone_AndAdoptingChangingAndStoppingAreEachAudited()
    {
        var id = await LabsAsync();
        (await HeldAsync(id)).ShouldBeEmpty();
        (await Service().SetFrameworksAsync(id, [])).ShouldBeEmpty();
        (await EntriesAsync()).ShouldBeEmpty();   // nothing changed

        var adopted = (await Service().SetFrameworksAsync(id, [new WantedFramework("tefca")])).ShouldHaveSingleItem();
        (adopted.FrameworkId, adopted.Settings, adopted.AdoptedBy).ShouldBe(("tefca", "{}", "test"));
        (await HeldAsync(id)).ShouldBe([("tefca", "{}")]);
        var first = (await EntriesAsync()).ShouldHaveSingleItem();
        (first.Action, first.Actor, first.Succeeded, first.EntityType, first.EntityId, first.EntityName, first.TrustDomainId)
            .ShouldBe((AuditActions.TrustDomainFrameworkAdopted, "test", true, "TrustDomain", id, "Labs", id));
        first.Detail.ShouldBe("Adopted the TEFCA framework (tefca), with settings {}. Its rules now hold for what is issued here.");

        // Settings are kept as the framework tidies them; the same settings again record nothing.
        await Service().SetFrameworksAsync(id, [new WantedFramework("tefca", """{ "exchangePurposeQueryParameter": "  purpose " }""")]);
        await Service().SetFrameworksAsync(id, [new WantedFramework("tefca", Purpose)]);
        (await HeldAsync(id)).ShouldBe([("tefca", Purpose)]);
        var entries = await EntriesAsync();
        entries.Count.ShouldBe(2);
        entries[1].Action.ShouldBe(AuditActions.TrustDomainFrameworkSettingsChanged);
        entries[1].Detail.ShouldBe("""Settings of the TEFCA framework (tefca) changed from {} to {"exchangePurposeQueryParameter":"purpose"}.""");

        (await Service().SetFrameworksAsync(id, [])).ShouldBeEmpty();
        (await HeldAsync(id)).ShouldBeEmpty();
        entries = await EntriesAsync();
        entries.Count.ShouldBe(3);
        entries[2].Action.ShouldBe(AuditActions.TrustDomainFrameworkDropped);
        entries[2].Detail!.ShouldStartWith($"Stopped using the TEFCA framework (tefca); its settings were {Purpose}.");

        AuditActions.All.ShouldContain(AuditActions.TrustDomainFrameworkAdopted);
        AuditActions.All.ShouldContain(AuditActions.TrustDomainFrameworkSettingsChanged);
        AuditActions.All.ShouldContain(AuditActions.TrustDomainFrameworkDropped);
        await Should.ThrowAsync<ArgumentException>(() => Service().SetFrameworksAsync(99999, []));
    }

    [Fact]
    public async Task SeveralChangesAtOnce_AreOneCall_WithAnEntryForEach()
    {
        var id = await LabsAsync();
        await StoreAsync(id, "tefca");
        await StoreAsync(id, "from-a-newer-sigyll");
        var service = Service(new TefcaFramework(), new TrustFrameworkTests.Stub("green"));

        await service.SetFrameworksAsync(id, [new WantedFramework("green"), new WantedFramework("tefca", Purpose)]);

        (await HeldAsync(id)).ShouldBe([("green", "{}"), ("tefca", Purpose)]);
        (await EntriesAsync()).Select(e => e.Action).ShouldBe(
        [
            AuditActions.TrustDomainFrameworkDropped, AuditActions.TrustDomainFrameworkAdopted, AuditActions.TrustDomainFrameworkSettingsChanged,
        ], ignoreOrder: true);
    }

    [Fact]
    public async Task WhenAnyOfItIsRefused_NoneOfItIsApplied()
    {
        var id = await LabsAsync();
        await StoreAsync(id, "tefca");
        await StoreAsync(id, "from-a-newer-sigyll");
        var service = Service(new TefcaFramework(), new TrustFrameworkTests.Stub("green"), new TrustFrameworkTests.Stub("red", "blue"), new TrustFrameworkTests.Stub("blue"));
        List<(string, string)> before = [("from-a-newer-sigyll", "{}"), ("tefca", "{}")];

        // Each would drop the unknown one, adopt green and change TEFCA's settings, were it not for its last line.
        WantedFramework[] fine = [new("green"), new("tefca", Purpose)];
        foreach (var (wanted, why) in new (WantedFramework[], string)[]
        {
            ([.. fine, new("no-such-framework")], "This Sigyll knows no framework 'no-such-framework'."),
            ([.. fine, new("TEFCA")], "This Sigyll knows no framework 'TEFCA'."),
            ([.. fine, new("green")], "The framework 'green' is listed twice."),
            ([.. fine, new("red"), new("blue")], "A trust domain cannot follow the BLUE framework and the RED framework together. Stop using RED first."),
            ([new("green"), new("tefca", """{"exchangePurposeQueryParameter":"a=b"}""")],
                "The query parameter name may hold only letters, digits, '-', '.', '_' and '~' (for example: purpose)."),
            ([new("green"), new("tefca", """{"unknown":1}""")],
                "The settings of the TEFCA framework cannot be read. They may have been written by a newer Sigyll."),
        })
        {
            (await RefusalAsync(() => service.SetFrameworksAsync(id, wanted))).ShouldBe(why);
            (await HeldAsync(id)).ShouldBe(before, why);
            (await EntriesAsync()).ShouldBeEmpty(why);
        }
    }

    [Fact]
    public async Task AConflictingFramework_IsAdopted_WhenTheOtherIsDroppedInTheSameCall()
    {
        var id = await LabsAsync();
        var service = Service(new TrustFrameworkTests.Stub("red", "blue"), new TrustFrameworkTests.Stub("blue"));
        await service.SetFrameworksAsync(id, [new WantedFramework("red")]);

        (await RefusalAsync(() => service.SetFrameworksAsync(id, [new WantedFramework("red"), new WantedFramework("blue")]))).ShouldContain("together");
        await service.SetFrameworksAsync(id, [new WantedFramework("blue")]);

        (await HeldAsync(id)).ShouldBe([("blue", "{}")]);
    }

    [Fact]
    public async Task AFrameworkThisSigyllDoesNotKnow_StaysAsItIs_OrIsTakenOff()
    {
        var id = await LabsAsync();
        await StoreAsync(id, "from-a-newer-sigyll", """{"anything":1}""");

        // Kept beside a change to another, with its own settings, whatever is sent for it.
        await Service().SetFrameworksAsync(id, [new WantedFramework("from-a-newer-sigyll"), new WantedFramework("tefca")]);
        (await HeldAsync(id)).ShouldBe([("from-a-newer-sigyll", """{"anything":1}"""), ("tefca", "{}")]);

        await Service().SetFrameworksAsync(id, [new WantedFramework("tefca")]);
        (await HeldAsync(id)).ShouldBe([("tefca", "{}")]);
        (await EntriesAsync())[^1].Detail!.ShouldStartWith("""Stopped using the unknown framework (from-a-newer-sigyll); its settings were {"anything":1}.""");
    }

    [Fact]
    public async Task SettingsThatCannotBeRead_AreReplacedOrTakenOff()
    {
        var id = await LabsAsync();
        await StoreAsync(id, "tefca", """{"aSettingFromANewerSigyll":true}""");

        await Service().SetFrameworksAsync(id, [new WantedFramework("tefca")]);

        (await HeldAsync(id)).ShouldBe([("tefca", "{}")]);
        (await EntriesAsync()).ShouldHaveSingleItem().Detail
            .ShouldBe("""Settings of the TEFCA framework (tefca) changed from {"aSettingFromANewerSigyll":true} to {}.""");
    }

    [Fact]
    public async Task AListMadeBeforeSomeoneElsesChange_DoesNotUndoIt()
    {
        var id = await LabsAsync();
        var none = (await Service().GetAsync(id))!.Frameworks;
        var adopted = await Service().SetFrameworksAsync(id, [new WantedFramework("tefca")], seen: none);
        const string why = "The frameworks of trust domain 'Labs' were changed by someone else in the meantime.";

        // Opened before TEFCA was adopted, saved after: without the check it would be dropped again without a word.
        (await RefusalAsync(() => Service().SetFrameworksAsync(id, [], seen: none))).ShouldStartWith(why);

        await Service().SetFrameworksAsync(id, [new WantedFramework("tefca", Purpose)], seen: adopted);
        (await RefusalAsync(() => Service().SetFrameworksAsync(id, [], seen: adopted))).ShouldStartWith(why);
        (await HeldAsync(id)).ShouldBe([("tefca", Purpose)]);
    }

    [Fact]
    public async Task OnlyAnAdmin_SetsThem()
    {
        var id = await LabsAsync();
        await Service().SetFrameworksAsync(id, [new WantedFramework("tefca")]);
        var allButAdmin = new TrustDomainService(_dbFactory,
            TestOperators.With([.. Enum.GetValues<Permission>().Where(p => p != Permission.Administer)]), NullLogger<TrustDomainService>.Instance);

        foreach (var wanted in new WantedFramework[][] { [], [new("tefca")], [new("tefca", Purpose)] })
            await Should.ThrowAsync<OperatorAccessDeniedException>(() => allButAdmin.SetFrameworksAsync(id, wanted));

        (await HeldAsync(id)).ShouldBe([("tefca", "{}")]);
        (await EntriesAsync()).Count.ShouldBe(1);
    }
}
