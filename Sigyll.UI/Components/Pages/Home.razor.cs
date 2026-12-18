#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Components;
using Microsoft.FluentUI.AspNetCore.Components;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.ViewModels;
using Sigyll.UI.Security;
using Sigyll.UI.Services;

namespace Sigyll.UI.Components.Pages;

public partial class Home : IDisposable
{
    [Inject] private DashboardService DashboardService { get; set; } = null!;
    [Inject] private NavigationManager Navigation { get; set; } = null!;
    [Inject] private CrlGenerationService CrlGeneration { get; set; } = null!;
    [Inject] private OperatorAccess Access { get; set; } = null!;
    [Inject] private IToastService ToastService { get; set; } = null!;
    [Inject] private Services.TimeDisplayService TimeDisplay { get; set; } = null!;

    private bool isLoading = true;

    // Summary stats
    private int trustDomainCount;
    private int caCertCount;
    private int issuedCertCount;
    private int profileCount;

    // TrustDomain summaries
    private List<TrustDomainSummary> trustDomainSummaries = new();

    // Expiring / expired certs
    private List<CertRow> expiringCerts = new();
    private List<CertRow> expiredCerts = new();
    private List<CertRow> notRenewingCerts = new();

    // Overdue CRLs
    private List<CrlRow> overdueCrls = new();

    // Revoked certs
    private int revokedCertCount;

    protected override async Task OnInitializedAsync()
    {
        TimeDisplay.OnChanged += StateHasChanged;
        await Access.LoadAsync();
        await LoadDashboardAsync();
    }

    public void Dispose()
    {
        TimeDisplay.OnChanged -= StateHasChanged;
    }

    private async Task LoadDashboardAsync()
    {
        isLoading = true;
        StateHasChanged();

        var data = await DashboardService.GetDashboardAsync();

        trustDomainCount = data.TrustDomainCount;
        caCertCount = data.CaCertCount;
        issuedCertCount = data.IssuedCertCount;
        profileCount = data.ProfileCount;
        revokedCertCount = data.RevokedCertCount;
        trustDomainSummaries = data.TrustDomainSummaries;
        expiringCerts = data.ExpiringCerts;
        expiredCerts = data.ExpiredCerts;
        notRenewingCerts = data.NotRenewingCerts;
        overdueCrls = data.OverdueCrls;

        BuildHero(DateTime.UtcNow);

        isLoading = false;
        StateHasChanged();
    }

    // -- The hero: what needs the operator, and the CRL runway ----------------------

    private static readonly TimeSpan RunwaySpan = TimeSpan.FromDays(7);

    /// <summary>One thing that needs the operator, linking to its list further down the page.</summary>
    private sealed record Need(string Tone, string Text, string Href);

    /// <summary>One trust domain on the runway: its CRL that runs out first.</summary>
    /// <param name="BarEnd">Where the current CRL stops being valid, as a fraction of the seven days.</param>
    /// <param name="Diamond">Where Sigyll renews it, as a fraction of the seven days; null when it will not.</param>
    private sealed record Lane(
        int TrustDomainId, string Name, double BarEnd, double? Diamond, string BarClass, string Note, string NoteClass,
        string Title, IReadOnlyList<int> SignableCaIds);

    // The trust domain whose CRLs are being renewed, so its button shows progress and the others wait.
    private int? renewingTrustDomainId;

    /// <summary>
    /// Signs and publishes a new CRL for every CA of the trust domain that Sigyll holds the key for, the same
    /// work the renewal job does when a CRL is within a day of running out.
    /// </summary>
    private async Task RenewNowAsync(Lane lane)
    {
        if (renewingTrustDomainId is not null || !Access.CanOperate)
            return;
        renewingTrustDomainId = lane.TrustDomainId;
        StateHasChanged();

        var renewed = 0;
        var failures = new List<string>();
        try
        {
            foreach (var caId in lane.SignableCaIds)
            {
                var result = await CrlGeneration.GenerateCrlAsync(caId);
                if (result.IsSuccess)
                    renewed++;
                else
                    failures.Add(result.Error ?? "no reason given");
            }
        }
        catch (Exception ex)
        {
            failures.Add(ex.Message);
        }

        if (renewed > 0)
            ToastService.ShowSuccess($"{lane.Name}: {Count(renewed, "CRL", "CRLs")} renewed and published.");
        if (failures.Count > 0)
            ToastService.ShowCopyableError($"{lane.Name}: {Count(failures.Count, "CRL was", "CRLs were")} not renewed. "
                + string.Join(" ", failures));

        renewingTrustDomainId = null;
        await LoadDashboardAsync();
    }

    private List<Need> needs = new();
    private List<Lane> lanes = new();
    private List<string> ticks = new();

    private string Headline => needs.Count switch
    {
        0 => "Nothing needs you today",
        1 => "One thing needs you",
        _ => $"{needs.Count} things need you",
    };

    private string Inventory => trustDomainCount == 0
        ? "Sigyll has no trust domains yet."
        : $"{Count(trustDomainCount, "trust domain", "trust domains")}, {Count(caCertCount, "CA", "CAs")}, "
          + $"{Count(issuedCertCount, "issued certificate", "issued certificates")} "
          + (revokedCertCount > 0 ? $"({revokedCertCount} revoked) " : "")
          + $"and {Count(profileCount, "certificate profile", "certificate profiles")}.";

    private void BuildHero(DateTime now)
    {
        needs = new();
        if (overdueCrls.Count > 0)
            needs.Add(new("bad", $"{Count(overdueCrls.Count, "CRL is", "CRLs are")} past the next update time", "#overdue-crls"));
        if (expiredCerts.Count > 0)
            needs.Add(new("bad", $"{Count(expiredCerts.Count, "certificate has", "certificates have")} expired", "#expired"));
        if (expiringCerts.Count > 0)
            needs.Add(new("warn", $"{Count(expiringCerts.Count, "certificate expires", "certificates expire")} within 60 days", "#expiring"));

        lanes = new();
        foreach (var domain in trustDomainSummaries.Where(d => d.NextCrlExpiry is not null).OrderBy(d => d.NextCrlExpiry))
        {
            var expiry = domain.NextCrlExpiry!.Value;
            var ca = domain.NextCrlCaName;
            var when = TimeDisplay.FormatMedium(expiry);

            if (expiry <= now)
            {
                lanes.Add(new(domain.Id, domain.Name, 1, null, "overdue", $"ran out {when}", "bad",
                    $"{domain.Name}: the CRL of {ca} ran out {when}", domain.SignableCaIds));
                continue;
            }

            var end = Fraction(expiry, now);
            var beyond = expiry > now + RunwaySpan;
            if (domain.NextCrlRenewal is { } renewal)
            {
                var renews = renewal <= now ? "at the next run" : TimeDisplay.FormatMedium(renewal);
                lanes.Add(new(domain.Id, domain.Name, end, Fraction(renewal, now), beyond ? "beyond" : "",
                    $"renews {renews}", "", $"{domain.Name}: the CRL of {ca} is valid until {when}; Sigyll renews it {renews}",
                    domain.SignableCaIds));
            }
            else
            {
                // Sigyll has no key for this CA: someone has to bring a new CRL before the bar ends.
                var urgent = !beyond;
                lanes.Add(new(domain.Id, domain.Name, end, null, urgent ? "manual" : "beyond",
                    $"by hand before {when}", urgent ? "warn" : "",
                    $"{domain.Name}: the CRL of {ca} is valid until {when}; Sigyll does not hold this CA's key, "
                    + "so a new CRL has to be imported", domain.SignableCaIds));
                if (urgent)
                    needs.Add(new("warn", $"The CRL of {ca} needs replacing by hand before {when}", $"/trust-domains/{domain.Id}"));
            }
        }

        ticks = Enumerable.Range(0, 7)
            .Select(day => day == 0 ? "now" : TimeDisplay.FormatShort(now.AddDays(day))[5..])
            .ToList();
    }

    private static double Fraction(DateTime at, DateTime now) =>
        Math.Clamp((at - now).TotalSeconds / RunwaySpan.TotalSeconds, 0, 1);

    private static string Percent(double fraction) =>
        (fraction * 100).ToString("0.##", System.Globalization.CultureInfo.InvariantCulture) + "%";

    private static string Count(int number, string one, string many) => $"{number} {(number == 1 ? one : many)}";


    private void NavigateToCert(int trustDomainId, string thumbprint)
    {
        Navigation.NavigateTo($"/trust-domains/{trustDomainId}?thumbprint={thumbprint}");
    }

}
