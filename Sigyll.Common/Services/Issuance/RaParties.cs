#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Contracts;

namespace Sigyll.Common.Services.Issuance;

/// <summary>
/// Keeps what the portal calls its organizations, apps and people (<see cref="RaParty"/>). A certificate refers to
/// each by id; the name is held here once and replaced whenever the portal sends another.
/// </summary>
public static class RaParties
{
    private const int MaxId = 64;
    private const int MaxName = 256;

    /// <summary>An id as it is kept: trimmed, null when empty or too long to be one.</summary>
    public static string? IdOf(string? id) =>
        string.IsNullOrWhiteSpace(id) || id.Trim().Length > MaxId ? null : id.Trim();

    /// <summary>A note as it is kept: trimmed, cut to what the column holds, null when empty.</summary>
    public static string? NoteOf(string? note)
    {
        if (string.IsNullOrWhiteSpace(note)) return null;
        var text = note.Trim();
        return text.Length > MaxName ? text[..MaxName] : text;
    }

    /// <summary>
    /// Takes the names an order carries: the organization's, the app's (with its owner) and the person's. Saves
    /// them at once, apart from the order, which may still be refused; a name is true either way.
    /// </summary>
    public static async Task NoteAsync(SigyllDbContext db, OrderOrigin? origin, string? organizationId, string? clientId,
        CancellationToken ct = default)
    {
        if (origin is null) return;
        var names = new List<(RaPartyKind, RaPartyName)>();
        if (IdOf(organizationId) is { } organization)
            names.Add((RaPartyKind.Organization, new RaPartyName { Id = organization, Name = origin.OrganizationName ?? "" }));
        if (IdOf(clientId) is { } client)
            names.Add((RaPartyKind.ApiClient, new RaPartyName { Id = client, Name = origin.ClientName ?? "", OwnerId = origin.RequesterId }));
        if (IdOf(origin.RequesterId) is { } person)
            names.Add((RaPartyKind.Person, new RaPartyName { Id = person, Name = origin.RequesterName ?? "" }));
        await TakeAsync(db, names, ct);
    }

    /// <summary>Takes the portal's whole list. Returns how many names were new or had changed.</summary>
    public static Task<int> TakeAllAsync(SigyllDbContext db, RaPartiesApiRequest request, CancellationToken ct = default) =>
        TakeAsync(db,
        [
            .. (request.Organizations ?? []).Select(n => (RaPartyKind.Organization, n)),
            .. (request.Clients ?? []).Select(n => (RaPartyKind.ApiClient, n)),
            .. (request.People ?? []).Select(n => (RaPartyKind.Person, n)),
        ], ct);

    private static async Task<int> TakeAsync(SigyllDbContext db, IReadOnlyCollection<(RaPartyKind Kind, RaPartyName Name)> names,
        CancellationToken ct)
    {
        // An entry with no id or no name says nothing; the last of two for one id stands.
        var wanted = names
            .Where(n => n.Name is not null && IdOf(n.Name.Id) is not null && NoteOf(n.Name.Name) is not null)
            .GroupBy(n => (n.Kind, Id: IdOf(n.Name.Id)!))
            .ToDictionary(g => g.Key, g => g.Last().Name);
        if (wanted.Count == 0) return 0;

        var ids = wanted.Keys.Select(k => k.Id).Distinct().ToList();
        var known = (await db.RaParties.Where(p => ids.Contains(p.PartyId)).ToListAsync(ct))
            .ToDictionary(p => (p.Kind, Id: p.PartyId));

        var changed = 0;
        var now = DateTime.UtcNow;
        foreach (var (key, name) in wanted)
        {
            var text = NoteOf(name.Name)!;
            // Only an app has an owner, and a list that names none leaves the one on record.
            var owner = key.Kind == RaPartyKind.ApiClient ? IdOf(name.OwnerId) : null;
            if (!known.TryGetValue(key, out var party))
            {
                db.RaParties.Add(new RaParty { Kind = key.Kind, PartyId = key.Id, Name = text, OwnerPartyId = owner, UpdatedAt = now });
                changed++;
            }
            else if (party.Name != text || (owner is not null && party.OwnerPartyId != owner))
            {
                party.Name = text;
                party.OwnerPartyId = owner ?? party.OwnerPartyId;
                party.UpdatedAt = now;
                changed++;
            }
        }

        if (changed == 0) return 0;
        try
        {
            await db.SaveChangesAsync(ct);
            return changed;
        }
        catch (DbUpdateException)
        {
            // Another order named the same one first. Its name is as good; nothing an order does waits on this.
            foreach (var entry in db.ChangeTracker.Entries<RaParty>().ToList())
                entry.State = EntityState.Detached;
            return 0;
        }
    }
}
