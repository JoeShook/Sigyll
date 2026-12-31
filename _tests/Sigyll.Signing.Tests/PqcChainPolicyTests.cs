#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.Services.Signing;
using Sigyll.Common.Services.Pqc;
using Sigyll.Common.ViewModels;
using Xunit;

namespace Sigyll.Signing.Tests;

/// <summary>
/// A post-quantum certificate under a classical CA anywhere up to the root gets no quantum protection. A trust domain
/// can ignore that (Off), warn about it (Warn) or refuse it (Require).
/// </summary>
public class PqcChainPolicyTests
{
    private const string Password = "pqc-chain-test-pw";
    private readonly TestDbContextFactory _dbFactory = new();
    private readonly CertificateIssuanceService _issuance;

    public PqcChainPolicyTests()
    {
        _issuance = new CertificateIssuanceService(_dbFactory, TestOperators.Full, NullLogger<CertificateIssuanceService>.Instance);
    }

    private static bool PqcAvailable => MLDsa.IsSupported && MLKem.IsSupported;

    // ---- Classification ----

    [Fact]
    public void EverySigningParameterSet_IsAPostQuantumIssuer_AndMlKemIsNot()
    {
        foreach (var set in PqcAlgorithms.ParameterSets)
            PqcAlgorithms.IsQuantumResistantSigner(set.Id).ShouldBe(set.CanSign, set.Id);
    }

    [Theory]
    [InlineData("RSA")]
    [InlineData("ECDSA")]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Ed25519")]
    public void ClassicalOrUnknownAlgorithms_AreNotPostQuantumIssuers(string? algorithm) =>
        PqcAlgorithms.IsQuantumResistantSigner(algorithm).ShouldBeFalse();

    [Fact]
    public void ProfileFamilyNames_ClassifyTheSameAsFullIds()
    {
        PqcAlgorithms.IsQuantumResistantSigner("ML-DSA", 87).ShouldBeTrue();
        PqcAlgorithms.IsQuantumResistantSigner("ML-KEM", 1024).ShouldBeFalse();
    }

    // ---- The rule itself ----

    [Fact]
    public void ClassicalSubject_IsNeverFlagged()
    {
        PqcChainRule.FindClassicalIssuer("RSA", [Member("Root", "RSA")]).ShouldBeNull();
        PqcChainRule.FindClassicalIssuer("ECDSA", [Member("Root", "ML-DSA-87")]).ShouldBeNull();
    }

    [Fact]
    public void PostQuantumSubject_UnderAClassicalRootAboveAPostQuantumIntermediate_NamesTheRoot()
    {
        var classical = PqcChainRule.FindClassicalIssuer("ML-DSA-65",
            [Member("PQC Intermediate", "ML-DSA-87"), Member("RSA Root", "RSA", 4096)]);

        classical.ShouldNotBeNull().Name.ShouldBe("RSA Root");
        PqcChainRule.Describe("ML-DSA-65", classical).ShouldContain("'RSA Root' (RSA 4096-bit)");
    }

    [Fact]
    public void AllPostQuantumChain_IncludingComposite_IsNotFlagged() =>
        PqcChainRule.FindClassicalIssuer("ML-DSA-87",
            [Member("Composite Intermediate", "MLDSA87-ECDSA-P384-SHA512"), Member("Root", "SLH-DSA-SHA2-128s")]).ShouldBeNull();

    [Theory]
    [InlineData("ML-KEM-1024")]
    [InlineData("MLDSA87-ECDSA-P384-SHA512")]
    [InlineData("SLH-DSA-SHA2-128s")]
    public void EveryPostQuantumSubject_UnderAClassicalCa_IsFlagged(string subject) =>
        PqcChainRule.FindClassicalIssuer(subject, [Member("ECDSA CA", "ECDSA", 384)]).ShouldNotBeNull();

    [Fact]
    public void Strictest_PicksTheTighterPolicy()
    {
        PqcChainRule.Strictest(PqcChainPolicy.Off, PqcChainPolicy.Warn).ShouldBe(PqcChainPolicy.Warn);
        PqcChainRule.Strictest(PqcChainPolicy.Require, PqcChainPolicy.Warn).ShouldBe(PqcChainPolicy.Require);
    }

    // ---- Issuance ----

    [Fact]
    public async Task Require_RefusesAnMlDsaLeafUnderAnRsaRoot_NamingTheRoot()
    {
        if (!PqcAvailable) return;
        var seed = await SeedAsync(PqcChainPolicy.Require);
        var rsaRoot = await RootAsync(seed, seed.RsaRootProfileId, "RSA Root");

        var result = await IssueAsync(seed, seed.MlDsaLeafProfileId, rsaRoot);

        result.Success.ShouldBeFalse();
        result.Error!.ShouldContain("'RSA Root'");
        result.Error.ShouldContain("requires post-quantum chains");
    }

    [Fact]
    public async Task Require_RefusesAnMlDsaLeafUnderAnMlDsaIntermediate_WhenTheRootIsClassical()
    {
        if (!PqcAvailable) return;
        var seed = await SeedAsync(PqcChainPolicy.Off);
        var rsaRoot = await RootAsync(seed, seed.RsaRootProfileId, "RSA Root");
        var intermediate = await IssueAsync(seed, seed.MlDsaIntermediateProfileId, rsaRoot, "PQC Intermediate");
        intermediate.Success.ShouldBeTrue(intermediate.Error);
        await SetPolicyAsync(seed, PqcChainPolicy.Require);

        var result = await IssueAsync(seed, seed.MlDsaLeafProfileId, intermediate.EntityId!.Value);

        result.Success.ShouldBeFalse();
        result.Error!.ShouldContain("'RSA Root'");
    }

    [Fact]
    public async Task Require_RefusesAnMlKemLeafUnderAnRsaRoot()
    {
        if (!PqcAvailable) return;
        var seed = await SeedAsync(PqcChainPolicy.Require);
        var rsaRoot = await RootAsync(seed, seed.RsaRootProfileId, "RSA Root");

        var result = await IssueAsync(seed, seed.MlKemLeafProfileId, rsaRoot);

        result.Success.ShouldBeFalse();
        result.Error!.ShouldContain("ML-KEM-1024");
    }

    [Fact]
    public async Task Require_IssuesAWholePostQuantumChain_WithoutWarnings()
    {
        if (!PqcAvailable) return;
        var seed = await SeedAsync(PqcChainPolicy.Require);
        var root = await RootAsync(seed, seed.MlDsaRootProfileId, "PQC Root");
        var intermediate = await IssueAsync(seed, seed.MlDsaIntermediateProfileId, root, "PQC Intermediate");
        intermediate.Success.ShouldBeTrue(intermediate.Error);

        var leaf = await IssueAsync(seed, seed.MlDsaLeafProfileId, intermediate.EntityId!.Value);

        leaf.Success.ShouldBeTrue(leaf.Error);
        leaf.Warnings.ShouldBeEmpty();
    }

    [Fact]
    public async Task Require_IssuesUnderACompositeIntermediate()
    {
        if (!PqcAvailable || !CompositeKeysWork()) return;
        var seed = await SeedAsync(PqcChainPolicy.Require);
        var root = await RootAsync(seed, seed.MlDsaRootProfileId, "PQC Root");
        var composite = await IssueAsync(seed, seed.CompositeIntermediateProfileId, root, "Composite Intermediate");
        composite.Success.ShouldBeTrue(composite.Error);

        var leaf = await IssueAsync(seed, seed.MlDsaLeafProfileId, composite.EntityId!.Value);

        leaf.Success.ShouldBeTrue(leaf.Error);
    }

    [Fact]
    public async Task Require_LeavesClassicalIssuanceAlone()
    {
        if (!PqcAvailable) return;
        var seed = await SeedAsync(PqcChainPolicy.Require);
        var rsaRoot = await RootAsync(seed, seed.RsaRootProfileId, "RSA Root");

        var leaf = await IssueAsync(seed, seed.RsaLeafProfileId, rsaRoot);

        leaf.Success.ShouldBeTrue(leaf.Error);
        leaf.Warnings.ShouldBeEmpty();
    }

    [Fact]
    public async Task Warn_IssuesTheMixedChain_WithAWarning_AndAuditsIt()
    {
        if (!PqcAvailable) return;
        var seed = await SeedAsync(PqcChainPolicy.Warn);
        var rsaRoot = await RootAsync(seed, seed.RsaRootProfileId, "RSA Root");

        var result = await IssueAsync(seed, seed.MlDsaLeafProfileId, rsaRoot);

        result.Success.ShouldBeTrue(result.Error);
        result.Warnings.ShouldHaveSingleItem().ShouldContain("'RSA Root'");
        await using var db = _dbFactory.CreateDbContext();
        var issued = await db.AuditEvents.Where(e => e.Action == AuditActions.CertificateIssued).ToListAsync();
        issued.Where(e => e.Detail != null && e.Detail.Contains("Warning: A post-quantum certificate"))
            .ShouldHaveSingleItem().Detail!.ShouldContain("'RSA Root'");
    }

    [Fact]
    public async Task Off_IssuesTheMixedChain_WithoutAWarning()
    {
        if (!PqcAvailable) return;
        var seed = await SeedAsync(PqcChainPolicy.Off);
        var rsaRoot = await RootAsync(seed, seed.RsaRootProfileId, "RSA Root");

        var result = await IssueAsync(seed, seed.MlDsaLeafProfileId, rsaRoot);

        result.Success.ShouldBeTrue(result.Error);
        result.Warnings.ShouldBeEmpty();
    }

    [Fact]
    public async Task IssuerInAStricterTrustDomain_AppliesThatPolicy()
    {
        if (!PqcAvailable) return;
        var seed = await SeedAsync(PqcChainPolicy.Require);
        var rsaRoot = await RootAsync(seed, seed.RsaRootProfileId, "RSA Root");
        int lenientDomain;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var domain = new TrustDomain { Name = "Lenient", Enabled = true };
            db.TrustDomains.Add(domain);
            await db.SaveChangesAsync();
            lenientDomain = domain.Id;
        }

        var result = await IssueAsync(seed with { TrustDomainId = lenientDomain }, seed.MlDsaLeafProfileId, rsaRoot);

        result.Success.ShouldBeFalse();
        result.Error!.ShouldContain("'RSA Root'");
    }

    // ---- CSR (RA portal) path ----

    [Fact]
    public async Task Csr_Require_RefusesAPostQuantumCsrUnderAClassicalCa()
    {
        if (!PqcAvailable) return;
        var seed = await SeedAsync(PqcChainPolicy.Require);
        var rsaRoot = await RootAsync(seed, seed.RsaRootProfileId, "RSA Root");

        var result = await _issuance.IssueCertificateFromCsrAsync(CsrRequest(seed, rsaRoot, MlDsaCsr()));

        result.Success.ShouldBeFalse();
        result.Error!.ShouldContain("ML-DSA-65");
        result.Error.ShouldContain("'RSA Root'");
    }

    [Fact]
    public async Task Csr_Warn_IssuesWithAWarning_AndAClassicalCsrHasNone()
    {
        if (!PqcAvailable) return;
        var seed = await SeedAsync(PqcChainPolicy.Warn);
        var rsaRoot = await RootAsync(seed, seed.RsaRootProfileId, "RSA Root");

        var pqc = await _issuance.IssueCertificateFromCsrAsync(CsrRequest(seed, rsaRoot, MlDsaCsr()));
        pqc.Success.ShouldBeTrue(pqc.Error);
        pqc.Warnings.ShouldHaveSingleItem();

        using var rsa = RSA.Create(2048);
        var rsaCsr = new CertificateRequest("CN=rsa.example.com", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSigningRequestPem();
        var classical = await _issuance.IssueCertificateFromCsrAsync(CsrRequest(seed, rsaRoot, rsaCsr, "CN=rsa.example.com"));
        classical.Success.ShouldBeTrue(classical.Error);
        classical.Warnings.ShouldBeEmpty();
    }

    // ---- Re-signing ----

    [Fact]
    public async Task Resign_OfAPostQuantumIntermediateUnderAClassicalRoot_FollowsThePolicy()
    {
        if (!PqcAvailable) return;
        var seed = await SeedAsync(PqcChainPolicy.Off);
        var rsaRoot = await RootAsync(seed, seed.RsaRootProfileId, "RSA Root");
        var intermediate = await IssueAsync(seed, seed.MlDsaIntermediateProfileId, rsaRoot, "PQC Intermediate");
        intermediate.Success.ShouldBeTrue(intermediate.Error);
        var resign = new CertificateResignRequest
        {
            ExistingCertificateId = intermediate.EntityId!.Value,
            EntityType = "CaCertificate",
            PfxPassword = Password,
        };

        await SetPolicyAsync(seed, PqcChainPolicy.Warn);
        var warned = await _issuance.ResignCertificateAsync(resign);
        warned.Success.ShouldBeTrue(warned.Error);
        warned.Warnings.ShouldHaveSingleItem().ShouldContain("'RSA Root'");

        await SetPolicyAsync(seed, PqcChainPolicy.Require);
        var refused = await _issuance.ResignCertificateAsync(resign);
        refused.Success.ShouldBeFalse();
        refused.Error!.ShouldContain("'RSA Root'");
    }

    // ---- Direct PQC pair ----

    [Fact]
    public async Task DirectPair_UnderAClassicalCa_IsRefusedByRequire_AndWarnedByWarn()
    {
        if (!PqcAvailable) return;
        var seed = await SeedAsync(PqcChainPolicy.Require);
        var rsaRoot = await RootAsync(seed, seed.RsaRootProfileId, "RSA Root");
        var chain = new ChainValidationService(_dbFactory, TestOperators.Full, Substitute.For<IHttpClientFactory>(),
            NullLogger<ChainValidationService>.Instance);
        var pairs = new DirectPqcPairService(_dbFactory, TestOperators.Full, _issuance, chain, NullLogger<DirectPqcPairService>.Instance);
        DirectPairRequest Pair(string address) => new()
        {
            TrustDomainId = seed.TrustDomainId,
            IssuingCaCertificateId = rsaRoot,
            Binding = DirectBinding.Address,
            Identifier = address,
            SigningProfileId = seed.MlDsaLeafProfileId,
            EncryptionProfileId = seed.MlKemLeafProfileId,
            PfxPassword = Password,
        };

        var refused = await pairs.IssuePairAsync(Pair("refused@example.com"));
        refused.Success.ShouldBeFalse();
        refused.Error!.ShouldContain("'RSA Root'");

        await SetPolicyAsync(seed, PqcChainPolicy.Warn);
        var warned = await pairs.IssuePairAsync(Pair("warned@example.com"));
        warned.Success.ShouldBeTrue(warned.Error);
        warned.Warnings.ShouldNotBeEmpty();
    }

    // ---- Chain validation ----

    [Fact]
    public async Task ChainValidation_WarnsAboutAMixedChain_WithoutMakingItInvalid()
    {
        if (!PqcAvailable) return;
        var seed = await SeedAsync(PqcChainPolicy.Off);
        var rsaRoot = await RootAsync(seed, seed.RsaRootProfileId, "RSA Root");
        await CrlAsync(rsaRoot);
        var leaf = await IssueAsync(seed, seed.MlDsaLeafProfileId, rsaRoot);
        leaf.Success.ShouldBeTrue(leaf.Error);

        var result = await Chain().ValidateIssuedCertificateAsync(leaf.EntityId!.Value);

        result.IsValid.ShouldBeTrue(string.Join("; ", result.ChainLinks.SelectMany(l => l.Problems)));
        result.Warnings.ShouldHaveSingleItem().ShouldContain("'RSA Root'");
        result.ChainLinks[0].PublicKeyAlgorithm.ShouldBe("ML-DSA-65");
        result.ChainLinks[^1].PublicKeyAlgorithm.ShouldBe("RSA 2048-bit");
        result.ChainLinks[^1].ClassicalAbovePostQuantum.ShouldBeTrue();
    }

    [Fact]
    public async Task ChainValidation_OfAWholePostQuantumChain_HasNoWarning()
    {
        if (!PqcAvailable) return;
        var seed = await SeedAsync(PqcChainPolicy.Off);
        var root = await RootAsync(seed, seed.MlDsaRootProfileId, "PQC Root");
        await CrlAsync(root);
        var leaf = await IssueAsync(seed, seed.MlDsaLeafProfileId, root);
        leaf.Success.ShouldBeTrue(leaf.Error);

        var result = await Chain().ValidateIssuedCertificateAsync(leaf.EntityId!.Value);

        result.Warnings.ShouldBeEmpty();
        result.ChainLinks.ShouldAllBe(l => !l.ClassicalAbovePostQuantum);
    }

    [Fact]
    public async Task ExplorerTree_FlagsAPostQuantumLeafUnderAClassicalRoot_AndNothingElse()
    {
        if (!PqcAvailable) return;
        var seed = await SeedAsync(PqcChainPolicy.Off);
        var rsaRoot = await RootAsync(seed, seed.RsaRootProfileId, "RSA Root");
        (await IssueAsync(seed, seed.MlDsaLeafProfileId, rsaRoot, "pqc-leaf")).Success.ShouldBeTrue();
        (await IssueAsync(seed, seed.RsaLeafProfileId, rsaRoot, "rsa-leaf")).Success.ShouldBeTrue();

        var httpFactory = Substitute.For<IHttpClientFactory>();
        httpFactory.CreateClient(Arg.Any<string>()).Returns(new HttpClient());
        var management = new CertificateManagementService(_dbFactory, TestOperators.Full,
            NullLogger<CertificateManagementService>.Instance,
            new ChainValidationService(_dbFactory, TestOperators.Full, httpFactory, NullLogger<ChainValidationService>.Instance),
            new CrlGenerationService(_dbFactory, TestOperators.Full, NullLogger<CrlGenerationService>.Instance, new LocalSigningProvider()));

        var root = (await management.GetTrustDomainTreeAsync(seed.TrustDomainId)).TreeNodes.ShouldHaveSingleItem();

        root.MixedPqcChainWarning.ShouldBeNull();
        root.Children.Single(c => c.Name == "rsa-leaf").MixedPqcChainWarning.ShouldBeNull();
        root.Children.Single(c => c.Name == "pqc-leaf").MixedPqcChainWarning.ShouldNotBeNull().ShouldContain("'RSA Root' (RSA 2048-bit)");
    }

    [Fact]
    public void MarkMixedPqcChain_SkipsLinksWithoutAnAlgorithm()
    {
        var links = new List<ChainLink>
        {
            new() { Name = "Leaf", KeyAlgorithm = "ML-DSA-87" },
            new() { Name = "Unreadable" },
            new() { Name = "Root", KeyAlgorithm = "ML-DSA-87" },
        };

        ChainValidationService.MarkMixedPqcChain(links).ShouldBeEmpty();
    }

    // ---- The setting ----

    [Fact]
    public async Task SettingThePolicy_NeedsAnAdmin_AndIsAudited()
    {
        var seed = await SeedAsync(PqcChainPolicy.Off);
        var asOperator = new TrustDomainService(_dbFactory, TestOperators.With(Permission.View, Permission.Operate),
            NullLogger<TrustDomainService>.Instance);
        await Should.ThrowAsync<OperatorAccessDeniedException>(
            () => asOperator.SetPqcChainPolicyAsync(seed.TrustDomainId, PqcChainPolicy.Require));

        await SetPolicyAsync(seed, PqcChainPolicy.Require);

        await using var db = _dbFactory.CreateDbContext();
        (await db.TrustDomains.FindAsync(seed.TrustDomainId))!.PqcChainPolicy.ShouldBe(PqcChainPolicy.Require);
        (await db.AuditEvents.SingleAsync(e => e.Action == AuditActions.TrustDomainPqcPolicyChanged))
            .Detail.ShouldBe("Post-quantum chain policy changed from Off to Require.");
        (await Admin().GetAllAsync()).Single().PqcChainPolicy.ShouldBe(PqcChainPolicy.Require);
    }

    [Fact]
    public async Task RequiredPqcChains_AndHsmOnlyKeys_CantBothBeOn()
    {
        var seed = await SeedAsync(PqcChainPolicy.Off);
        await Admin().SetRequireHardwareKeysAsync(seed.TrustDomainId, true);

        var turnOnPqc = await Should.ThrowAsync<InvalidOperationException>(
            () => Admin().SetPqcChainPolicyAsync(seed.TrustDomainId, PqcChainPolicy.Require));
        turnOnPqc.Message.ShouldBe(PqcChainRule.HardwareConflict);
        await Admin().SetPqcChainPolicyAsync(seed.TrustDomainId, PqcChainPolicy.Warn);

        await Admin().SetRequireHardwareKeysAsync(seed.TrustDomainId, false);
        await Admin().SetPqcChainPolicyAsync(seed.TrustDomainId, PqcChainPolicy.Require);
        await Should.ThrowAsync<InvalidOperationException>(() => Admin().SetRequireHardwareKeysAsync(seed.TrustDomainId, true));
    }

    [Fact]
    public async Task ACrlAPostQuantumCaSigned_IsImported_AndTheNextOneContinuesFromIt()
    {
        if (!PqcAvailable) return;
        var seed = await SeedAsync(PqcChainPolicy.Warn);
        var rootId = await RootAsync(seed, seed.MlDsaRootProfileId, "ML-DSA Root");
        await CrlAsync(rootId);
        await CrlAsync(rootId);
        byte[] second;
        await using (var db = _dbFactory.CreateDbContext())
        {
            second = (await db.Crls.SingleAsync(c => c.CrlNumber == 2)).RawBytes;
            db.Crls.RemoveRange(db.Crls);
            await db.SaveChangesAsync();
        }

        var imported = await new CrlImportService(_dbFactory, TestOperators.Full, NullLogger<CrlImportService>.Instance)
            .ImportCrlAsync(second, "root.crl", seed.TrustDomainId);

        imported.IsSuccess.ShouldBeTrue(imported.Error);
        await CrlAsync(rootId);
        await using var after = _dbFactory.CreateDbContext();
        (await after.Crls.MaxAsync(c => c.CrlNumber)).ShouldBe(3);
    }

    // ---- Helpers ----

    /// <summary>
    /// Some hosts (Windows today) report composite ML-DSA as supported and make the key, but can't put it in a
    /// certificate.
    /// </summary>
    private static bool CompositeKeysWork()
    {
        try
        {
            using var key = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384);
            using var cert = new CertificateRequest("CN=probe", key).CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
            return true;
        }
        catch (Exception ex) when (ex is PlatformNotSupportedException or CryptographicException)
        {
            return false;
        }
    }

    private static PqcChainMember Member(string name, string algorithm, int size = 0) => new(name, algorithm, size);

    private TrustDomainService Admin() => new(_dbFactory, TestOperators.Full, NullLogger<TrustDomainService>.Instance);

    private ChainValidationService Chain() => new(_dbFactory, TestOperators.Full, Substitute.For<IHttpClientFactory>(),
        NullLogger<ChainValidationService>.Instance);

    private Task SetPolicyAsync(Seed seed, PqcChainPolicy policy) => Admin().SetPqcChainPolicyAsync(seed.TrustDomainId, policy);

    private async Task CrlAsync(int caId)
    {
        var crl = await new Sigyll.Common.Services.Jobs.CrlGenerationService(_dbFactory, TestOperators.Full,
                NullLogger<Sigyll.Common.Services.Jobs.CrlGenerationService>.Instance, new Sigyll.Common.Services.Signing.LocalSigningProvider())
            .GenerateCrlAsync(caId);
        crl.IsSuccess.ShouldBeTrue(crl.Error);
    }

    private async Task<int> RootAsync(Seed seed, int profileId, string name)
    {
        var root = await _issuance.IssueCertificateAsync(new CertificateIssuanceRequest
        {
            ProfileId = profileId,
            TrustDomainId = seed.TrustDomainId,
            SubjectDn = $"CN={name}",
            CertificateName = name,
            PfxPassword = Password,
        });
        root.Success.ShouldBeTrue(root.Error);
        return root.EntityId!.Value;
    }

    private Task<CertificateIssuanceResult> IssueAsync(Seed seed, int profileId, int issuerId, string name = "leaf.example.com") =>
        _issuance.IssueCertificateAsync(new CertificateIssuanceRequest
        {
            IssuingCaCertificateId = issuerId,
            ProfileId = profileId,
            TrustDomainId = seed.TrustDomainId,
            SubjectDn = $"CN={name}",
            CertificateName = name,
            PfxPassword = Password,
        });

    private static string MlDsaCsr()
    {
        using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        return new CertificateRequest("CN=pqc.example.com", key).CreateSigningRequestPem();
    }

    private static CsrIssuanceRequest CsrRequest(Seed seed, int issuerId, string csrPem, string subject = "CN=pqc.example.com") => new()
    {
        Evidence = TestEvidence.StaffApprovedFor(subject),
        IssuingCaCertificateId = issuerId,
        ProfileId = seed.CsrLeafProfileId,
        TrustDomainId = seed.TrustDomainId,
        CsrPem = csrPem,
        CertificateName = "from-csr",
    };

    private sealed record Seed(int TrustDomainId, int RsaRootProfileId, int MlDsaRootProfileId, int MlDsaIntermediateProfileId,
        int CompositeIntermediateProfileId, int MlDsaLeafProfileId, int MlKemLeafProfileId, int RsaLeafProfileId, int CsrLeafProfileId);

    private async Task<Seed> SeedAsync(PqcChainPolicy policy)
    {
        await using var db = _dbFactory.CreateDbContext();
        var domain = new TrustDomain { Name = $"PQC {policy}", Enabled = true, PqcChainPolicy = policy };
        db.TrustDomains.Add(domain);

        const X509KeyUsageFlags caUsage = X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign;
        var rsaRoot = Profile("RSA Root", CertificateType.RootCa, "RSA", 2048, caUsage, ca: true);
        var mlDsaRoot = Profile("ML-DSA Root", CertificateType.RootCa, "ML-DSA-87", 87, caUsage, ca: true);
        var mlDsaIntermediate = Profile("ML-DSA Intermediate", CertificateType.IntermediateCa, "ML-DSA-87", 87, caUsage, ca: true);
        var compositeIntermediate = Profile("Composite Intermediate", CertificateType.IntermediateCa,
            "MLDSA87-ECDSA-P384-SHA512", 87, caUsage, ca: true);
        var mlDsaLeaf = Profile("ML-DSA Leaf", CertificateType.EndEntityClient, "ML-DSA-65", 65, X509KeyUsageFlags.DigitalSignature);
        var mlKemLeaf = Profile("ML-KEM Leaf", CertificateType.EndEntityClient, "ML-KEM-1024", 1024, X509KeyUsageFlags.KeyEncipherment);
        var rsaLeaf = Profile("RSA Leaf", CertificateType.EndEntityClient, "RSA", 2048, X509KeyUsageFlags.DigitalSignature);
        var csrLeaf = Profile("CSR Leaf", CertificateType.EndEntityClient, "RSA", 2048, X509KeyUsageFlags.DigitalSignature);
        csrLeaf.AllowedKeys = TestKeys.AnySigning;
        db.CertificateProfiles.AddRange(rsaRoot, mlDsaRoot, mlDsaIntermediate, compositeIntermediate, mlDsaLeaf, mlKemLeaf, rsaLeaf, csrLeaf);
        await db.SaveChangesAsync();

        return new Seed(domain.Id, rsaRoot.Id, mlDsaRoot.Id, mlDsaIntermediate.Id, compositeIntermediate.Id,
            mlDsaLeaf.Id, mlKemLeaf.Id, rsaLeaf.Id, csrLeaf.Id);
    }

    private static CertificateProfile Profile(string name, CertificateType type, string algorithm, int size,
        X509KeyUsageFlags usage, bool ca = false) => new()
    {
        Name = name,
        CertificateType = type,
        KeyAlgorithm = algorithm,
        KeySize = size,
        ValidityDays = ca ? 3650 : 365,
        KeyUsageFlags = (int)usage,
        IsKeyUsageCritical = true,
        IsBasicConstraintsCa = ca,
        PathLengthConstraint = type == CertificateType.IntermediateCa ? 0 : null,
        ExtendedKeyUsageOids = ca ? null : "1.3.6.1.5.5.7.3.2",
        HashAlgorithm = PqcAlgorithms.IsPqc(algorithm) ? "Pure" : "SHA256",
    };
}
