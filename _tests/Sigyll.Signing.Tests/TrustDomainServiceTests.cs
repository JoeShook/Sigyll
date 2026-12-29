#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;

namespace Sigyll.Signing.Tests;

public class TrustDomainServiceTests
{
    private readonly IDbContextFactory<SigyllDbContext> _dbFactory = new TestDbContextFactory();

    private TrustDomainService CreateService() =>
        new(_dbFactory, TestOperators.Full, NullLogger<TrustDomainService>.Instance);

    [Fact]
    public async Task GetAll_EmptyDb_ReturnsEmpty()
    {
        var service = CreateService();

        var result = await service.GetAllAsync();

        result.ShouldBeEmpty();
    }

    [Fact]
    public async Task CreateAsync_BasicTrustDomain_Persists()
    {
        var service = CreateService();

        var trustDomain = await service.CreateAsync("My TrustDomain", "A test trustDomain", []);

        trustDomain.Id.ShouldBeGreaterThan(0);
        trustDomain.Name.ShouldBe("My TrustDomain");

        var all = await service.GetAllAsync();
        all.ShouldHaveSingleItem();
        all[0].Name.ShouldBe("My TrustDomain");
        all[0].Description.ShouldBe("A test trustDomain");
    }

    [Fact]
    public async Task CreateAsync_WithBaseUrls_PersistsUrls()
    {
        var service = CreateService();

        var urls = new List<(string Url, string? PublishingBasePath)>
        {
            ("https://example.com/fhir", "/publish/path"),
            ("https://other.com/fhir", null)
        };

        await service.CreateAsync("URL TrustDomain", null, urls);

        var all = await service.GetAllAsync();
        all.ShouldHaveSingleItem();
        all[0].BaseUrls.Count.ShouldBe(2);
        all[0].BaseUrls[0].Url.ShouldBe("https://example.com/fhir");
        all[0].BaseUrls[0].PublishingBasePath.ShouldBe("/publish/path");
        all[0].BaseUrls[1].Url.ShouldBe("https://other.com/fhir");
    }

    [Fact]
    public async Task CreateAsync_TrimsNameAndUrl()
    {
        var service = CreateService();

        await service.CreateAsync("  Spaced  ", null, [("  https://example.com/  ", null)]);

        var all = await service.GetAllAsync();
        all[0].Name.ShouldBe("Spaced");
        all[0].BaseUrls[0].Url.ShouldBe("https://example.com");
    }

    [Fact]
    public async Task UpdateAsync_ChangesNameAndUrls()
    {
        var service = CreateService();
        var trustDomain = await service.CreateAsync("Original", null, [("https://old.com", null)]);

        await service.UpdateAsync(trustDomain.Id, "Renamed", "New desc",
            [("https://new.com", "/new/path")]);

        var all = await service.GetAllAsync();
        all.ShouldHaveSingleItem();
        all[0].Name.ShouldBe("Renamed");
        all[0].Description.ShouldBe("New desc");
        all[0].BaseUrls.ShouldHaveSingleItem();
        all[0].BaseUrls[0].Url.ShouldBe("https://new.com");
    }

    [Fact]
    public async Task ARenamedTrustDomain_IsFoundByItsId_AndAnotherMayTakeTheNameItHad()
    {
        var service = CreateService();
        var trustDomain = await service.CreateAsync("Test labs", null, []);
        var other = await service.CreateAsync("Other", null, []);

        await service.UpdateAsync(trustDomain.Id, "Test labs (staging)", null, []);

        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            var found = (await TrustDomainNames.FindEnabledAsync(db, trustDomain.PublicId)).ShouldNotBeNull();
            (found.Id, found.Name).ShouldBe((trustDomain.Id, "Test labs (staging)"));
            // A name is not a reference: neither the one it has nor the one it had finds it.
            foreach (var notAnId in new[] { "Test labs", "Test labs (staging)", "td_nobody", " ", null })
                (await TrustDomainNames.FindEnabledAsync(db, notAnId)).ShouldBeNull(notAnId);
            var said = await db.AuditEvents.SingleAsync(e => e.Action == "trust-domain.renamed");
            said.Detail.ShouldBe($"Trust domain 'Test labs' renamed 'Test labs (staging)'. Its id {trustDomain.PublicId} stays, so what refers to it still does.");
        }

        // A name in use is taken; the one it had is free, for one that is renamed and, free again, for a new one.
        (await Should.ThrowAsync<InvalidOperationException>(() => service.UpdateAsync(other.Id, "Test labs (staging)", null, [])))
            .Message.ShouldBe("There is already a trust domain named 'Test labs (staging)'.");
        (await Should.ThrowAsync<InvalidOperationException>(() => service.CreateAsync("Test labs (staging)", null, [])))
            .Message.ShouldBe("There is already a trust domain named 'Test labs (staging)'.");
        await service.UpdateAsync(other.Id, "Test labs", null, []);
        await service.UpdateAsync(other.Id, "Other", null, []);
        var successor = await service.CreateAsync("Test labs", null, []);

        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            foreach (var (id, name) in new[] { (trustDomain.PublicId, "Test labs (staging)"), (other.PublicId, "Other"), (successor.PublicId, "Test labs") })
                (await TrustDomainNames.FindEnabledAsync(db, id)).ShouldNotBeNull(id).Name.ShouldBe(name);
        }

        // A change that is not a rename records none.
        await service.UpdateAsync(other.Id, "Other", "Described", []);
        await using (var db = await _dbFactory.CreateDbContextAsync())
            (await db.AuditEvents.CountAsync(e => e.Action == "trust-domain.renamed")).ShouldBe(3);
    }

    [Fact]
    public async Task ADisabledTrustDomain_IsNotFoundByItsId()
    {
        var service = CreateService();
        var trustDomain = await service.CreateAsync("Switched off", null, []);

        await using var db = await _dbFactory.CreateDbContextAsync();
        (await TrustDomainNames.FindEnabledAsync(db, trustDomain.PublicId)).ShouldNotBeNull();
        (await db.TrustDomains.SingleAsync()).Enabled = false;
        await db.SaveChangesAsync();

        (await TrustDomainNames.FindEnabledAsync(db, trustDomain.PublicId)).ShouldBeNull();
    }

    [Fact]
    public async Task DeleteAsync_RemovesTrustDomain()
    {
        var service = CreateService();
        var trustDomain = await service.CreateAsync("To Delete", null, []);

        await service.DeleteAsync(trustDomain.Id);

        var all = await service.GetAllAsync();
        all.ShouldBeEmpty();
    }

    [Fact]
    public async Task DeleteAsync_NonexistentId_DoesNotThrow()
    {
        var service = CreateService();

        var act = () => service.DeleteAsync(99999);

        await Should.NotThrowAsync(act);
    }

    [Fact]
    public async Task GetAll_OrdersByName()
    {
        var service = CreateService();
        await service.CreateAsync("Zebra", null, []);
        await service.CreateAsync("Alpha", null, []);
        await service.CreateAsync("Middle", null, []);

        var all = await service.GetAllAsync();

        all.Count.ShouldBe(3);
        all[0].Name.ShouldBe("Alpha");
        all[1].Name.ShouldBe("Middle");
        all[2].Name.ShouldBe("Zebra");
    }

    [Fact]
    public async Task WhetherNamesMayCarryAnExchangePurpose_StartsOff_AndEveryChangeIsAudited()
    {
        var service = CreateService();
        var id = (await service.CreateAsync("Labs", null, [])).Id;
        async Task<bool> UsedAsync() => (await service.GetAllAsync()).Single().UsesExchangePurposes;
        async Task<List<AuditEvent>> EntriesAsync()
        {
            await using var db = await _dbFactory.CreateDbContextAsync();
            return await db.AuditEvents.Where(e => e.Action == AuditActions.TrustDomainExchangePurposesChanged).OrderBy(e => e.Id).ToListAsync();
        }

        (await UsedAsync()).ShouldBeFalse();
        await service.SetUsesExchangePurposesAsync(id, false);
        (await EntriesAsync()).ShouldBeEmpty();   // nothing changed

        await service.SetUsesExchangePurposesAsync(id, true);
        (await UsedAsync()).ShouldBeTrue();
        await service.SetUsesExchangePurposesAsync(id, true);
        var on = (await EntriesAsync()).ShouldHaveSingleItem();
        (on.Actor, on.Succeeded, on.EntityType, on.EntityId, on.EntityName).ShouldBe(("test", true, "TrustDomain", id, "Labs"));
        on.Detail.ShouldBe("Names in its certificates may now carry an exchange purpose the requester is authorized for.");

        await service.SetUsesExchangePurposesAsync(id, false);
        (await UsedAsync()).ShouldBeFalse();
        (await EntriesAsync())[1].Detail.ShouldBe("Names in its certificates may no longer carry an exchange purpose.");
        AuditActions.All.ShouldContain(AuditActions.TrustDomainExchangePurposesChanged);

        await Should.ThrowAsync<ArgumentException>(() => service.SetUsesExchangePurposesAsync(99999, true));
    }

    [Fact]
    public async Task OnlyAnAdmin_SaysWhetherNamesMayCarryAnExchangePurpose()
    {
        var id = (await CreateService().CreateAsync("Labs", null, [])).Id;
        var allButAdmin = TestOperators.With([.. Enum.GetValues<Permission>().Where(p => p != Permission.Administer)]);

        await Should.ThrowAsync<OperatorAccessDeniedException>(() =>
            new TrustDomainService(_dbFactory, allButAdmin, NullLogger<TrustDomainService>.Instance).SetUsesExchangePurposesAsync(id, true));

        (await CreateService().GetAllAsync()).Single().UsesExchangePurposes.ShouldBeFalse();
    }
}
