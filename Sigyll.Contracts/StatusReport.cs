#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Contracts;

/// <summary>
/// What a Sigyll is doing right now, for a client that only reads: which build is running, whether it
/// can reach its database, and the state of its trust domains, CRLs, certificates and jobs.
/// Holds no key material and no certificate bodies.
/// </summary>
public sealed class StatusReport
{
    public string Version { get; set; } = string.Empty;
    public string? Revision { get; set; }
    public DateTime StartedUtc { get; set; }
    public DateTime GeneratedUtc { get; set; }

    public bool DatabaseConnected { get; set; }
    public string SigningProvider { get; set; } = string.Empty;

    public int TrustDomainCount { get; set; }
    public int CaCertificateCount { get; set; }
    public int IssuedCertificateCount { get; set; }
    public int RevokedCertificateCount { get; set; }

    public List<StatusTrustDomain> TrustDomains { get; set; } = new();
    public List<StatusCrl> Crls { get; set; } = new();
    public List<StatusCertificate> ExpiringCertificates { get; set; } = new();
    public List<StatusCertificate> ExpiredCertificates { get; set; } = new();
    public List<StatusJob> Jobs { get; set; } = new();
}

public sealed class StatusTrustDomain
{
    public int Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public int CaCount { get; set; }
    public int IssuedCount { get; set; }
    public int ExpiredCount { get; set; }
    public int ExpiringCount { get; set; }
    public int OverdueCrlCount { get; set; }
    public bool Healthy { get; set; }
}

/// <summary>The newest CRL of one CA.</summary>
public sealed class StatusCrl
{
    public string CaName { get; set; } = string.Empty;
    public string TrustDomainName { get; set; } = string.Empty;
    public long Number { get; set; }
    public DateTime ThisUpdateUtc { get; set; }
    public DateTime NextUpdateUtc { get; set; }
    public bool Overdue { get; set; }
}

public sealed class StatusCertificate
{
    public string Name { get; set; } = string.Empty;
    public string Subject { get; set; } = string.Empty;
    public string Kind { get; set; } = string.Empty;
    public string TrustDomainName { get; set; } = string.Empty;
    public DateTime NotAfterUtc { get; set; }
    public int DaysRemaining { get; set; }
}

public sealed class StatusJob
{
    public string Id { get; set; } = string.Empty;
    public string Cron { get; set; } = string.Empty;
    public bool Enabled { get; set; }
    public DateTime? LastRunUtc { get; set; }
    public DateTime? NextRunUtc { get; set; }
    public string? LastResult { get; set; }
    public bool LastRunFailed { get; set; }
}
