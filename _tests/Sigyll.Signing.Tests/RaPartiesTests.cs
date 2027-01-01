#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Shouldly;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services.Issuance;
using Sigyll.Contracts;
using Xunit;

namespace Sigyll.Signing.Tests;

/// <summary>What the portal calls its organizations, apps and people, as the CA keeps it: once, under each id.</summary>
public class RaPartiesTests
{
    private readonly TestDbContextFactory _dbFactory = new();

    private async Task NoteAsync(OrderOrigin? origin, string? organizationId = null, string? clientId = null)
    {
        await using var db = _dbFactory.CreateDbContext();
        await RaParties.NoteAsync(db, origin, organizationId, clientId);
    }

    private async Task<int> TakeAsync(RaPartiesApiRequest request)
    {
        await using var db = _dbFactory.CreateDbContext();
        return await RaParties.TakeAllAsync(db, request);
    }

    private async Task<List<(RaPartyKind Kind, string Id, string Name, string? Owner)>> KeptAsync()
    {
        await using var db = _dbFactory.CreateDbContext();
        return [.. (await db.RaParties.OrderBy(p => p.Kind).ThenBy(p => p.PartyId).ToListAsync()).Select(p => (p.Kind, p.PartyId, p.Name, p.OwnerPartyId))];
    }

    private static OrderOrigin Origin(string? person = "user-1", string? personName = "ada@example.test", string? organization = "Clinic", string? app = "App") =>
        new() { RequesterId = person, RequesterName = personName, OrganizationName = organization, ClientName = app };

    [Fact]
    public void AnId_IsTrimmed_AndBlankOrTooLong_IsNone()
    {
        RaParties.IdOf(null).ShouldBeNull();
        RaParties.IdOf(" \t").ShouldBeNull();
        RaParties.IdOf(" user-1 ").ShouldBe("user-1");
        RaParties.IdOf(new string('a', 64)).ShouldBe(new string('a', 64));
        RaParties.IdOf(new string('a', 65)).ShouldBeNull();
    }

    [Fact]
    public void ANote_IsTrimmed_AndCutToWhatIsKept()
    {
        RaParties.NoteOf(null).ShouldBeNull();
        RaParties.NoteOf("  ").ShouldBeNull();
        RaParties.NoteOf(" someone ").ShouldBe("someone");
        RaParties.NoteOf(new string('a', 257)).ShouldBe(new string('a', 256));
    }

    [Fact]
    public async Task AnOrder_BringsTheNamesOfItsOrganizationItsAppAndItsPerson()
    {
        await NoteAsync(Origin(), " org_1 ", "api-1");

        (await KeptAsync()).ShouldBe(
        [
            (RaPartyKind.Organization, "org_1", "Clinic", null),
            (RaPartyKind.ApiClient, "api-1", "App", "user-1"),
            (RaPartyKind.Person, "user-1", "ada@example.test", null),
        ]);
    }

    [Fact]
    public async Task AnOrderThatSaysNothing_OrNamesWithoutIds_OrIdsWithoutNames_BringsNone()
    {
        await NoteAsync(null, "org_1", "api-1");
        await NoteAsync(Origin(person: null), organizationId: null, clientId: null);
        await NoteAsync(Origin(person: " ", organization: " ", app: ""), "org_1", "api-1");
        await NoteAsync(Origin(person: new string('p', 65)), new string('o', 65), new string('c', 65));

        (await KeptAsync()).ShouldBeEmpty();
    }

    [Fact]
    public async Task ALaterName_ReplacesTheOneKept_AndEachIdHasOneRow()
    {
        await NoteAsync(Origin(), "org_1", "api-1");
        await NoteAsync(Origin(person: "user-2", personName: "ben@example.test", organization: "Clinic, renamed", app: "App, renamed"), "org_1", "api-1");

        (await KeptAsync()).ShouldBe(
        [
            (RaPartyKind.Organization, "org_1", "Clinic, renamed", null),
            (RaPartyKind.ApiClient, "api-1", "App, renamed", "user-2"),
            (RaPartyKind.Person, "user-1", "ada@example.test", null),
            (RaPartyKind.Person, "user-2", "ben@example.test", null),
        ]);
    }

    [Fact]
    public async Task TheWholeList_SaysHowManyNamesWereNewOrChanged_AndNoneTheSecondTime()
    {
        RaPartiesApiRequest List(string clinic = "Clinic", string? owner = "user-1") => new()
        {
            Organizations = [new() { Id = "org_1", Name = clinic }],
            Clients = [new() { Id = "api-1", Name = "App", OwnerId = owner }],
            People = [new() { Id = "user-1", Name = "ada@example.test" }],
        };

        (await TakeAsync(List())).ShouldBe(3);
        var at = await UpdatedAsync();
        (await TakeAsync(List())).ShouldBe(0);
        (await UpdatedAsync()).ShouldBe(at);
        (await TakeAsync(List(clinic: "Clinic, renamed"))).ShouldBe(1);
        (await TakeAsync(List(clinic: "Clinic, renamed", owner: "user-2"))).ShouldBe(1);

        // A list that names no owner leaves the one on record.
        (await TakeAsync(List(clinic: "Clinic, renamed", owner: null))).ShouldBe(0);
        (await KeptAsync()).ShouldBe(
        [
            (RaPartyKind.Organization, "org_1", "Clinic, renamed", null),
            (RaPartyKind.ApiClient, "api-1", "App", "user-2"),
            (RaPartyKind.Person, "user-1", "ada@example.test", null),
        ]);

        async Task<DateTime[]> UpdatedAsync()
        {
            await using var db = _dbFactory.CreateDbContext();
            return [.. db.RaParties.OrderBy(p => p.Id).Select(p => p.UpdatedAt)];
        }
    }

    [Fact]
    public async Task ARenamedAppWithNoOwnerNamed_KeepsItsOwner()
    {
        await TakeAsync(new RaPartiesApiRequest { Clients = [new() { Id = "api-1", Name = "App", OwnerId = "user-1" }] });
        (await TakeAsync(new RaPartiesApiRequest { Clients = [new() { Id = "api-1", Name = "App, renamed" }] })).ShouldBe(1);

        (await KeptAsync()).ShouldBe([(RaPartyKind.ApiClient, "api-1", "App, renamed", "user-1")]);
    }

    [Fact]
    public async Task OddEntriesInTheList_AreLeftOut_AndTheRestIsTaken()
    {
        (await TakeAsync(new RaPartiesApiRequest())).ShouldBe(0);
        (await TakeAsync(new RaPartiesApiRequest { Organizations = null!, Clients = null!, People = null! })).ShouldBe(0);

        (await TakeAsync(new RaPartiesApiRequest
        {
            Organizations = [null!, new() { Id = "", Name = "No id" }, new() { Id = "org_1", Name = " " }, new() { Id = new string('o', 65), Name = "Too long an id" }],
            // The last of two for one id stands, and only an app has an owner.
            People = [new() { Id = "user-1", Name = "first@example.test" }, new() { Id = " user-1", Name = "last@example.test", OwnerId = "user-2" }],
            Clients = [new() { Id = "user-1", Name = new string('n', 300) }],
        })).ShouldBe(2);

        (await KeptAsync()).ShouldBe(
        [
            (RaPartyKind.ApiClient, "user-1", new string('n', 256), null),
            (RaPartyKind.Person, "user-1", "last@example.test", null),
        ]);
    }
}
