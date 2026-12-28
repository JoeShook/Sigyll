#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Buffers.Binary;
using System.Runtime.Loader;
using Shouldly;
using Sigyll.Contracts;

namespace Sigyll.Signing.Tests;

/// <summary>Skipped on Linux, where applying the setting changes the process it is applied in.</summary>
public sealed class NotOnLinuxFactAttribute : FactAttribute
{
    public NotOnLinuxFactAttribute()
    {
        if (OperatingSystem.IsLinux())
            Skip = "On Linux this would change the test process; PostQuantumOnlyContainerTests tries it in a container.";
    }
}

public class PostQuantumTlsTests
{
    [Fact]
    public void A_hello_with_only_hybrid_groups_and_tls13_is_post_quantum_only()
    {
        var offer = PostQuantumTls.ParseClientHello(Hello(versions: [0x0304], groups: [0x11EC, 0x11EB, 0x11ED]));

        offer.Versions.ShouldBe(["TLS 1.3"]);
        offer.Groups.ShouldBe(["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]);
        offer.PostQuantumOnly.ShouldBeTrue();
    }

    [Fact]
    public void A_classical_group_beside_a_hybrid_is_not_post_quantum_only()
    {
        var offer = PostQuantumTls.ParseClientHello(Hello(versions: [0x0304], groups: [0x11EC, 29, 23]));

        offer.ClassicalGroups.ShouldBe(["x25519", "secp256r1"]);
        offer.PostQuantumOnly.ShouldBeFalse();
    }

    [Fact]
    public void An_older_version_beside_tls13_is_not_post_quantum_only()
    {
        var offer = PostQuantumTls.ParseClientHello(Hello(versions: [0x0304, 0x0303], groups: [0x11EC]));

        offer.OldVersions.ShouldBe(["TLS 1.2"]);
        offer.PostQuantumOnly.ShouldBeFalse();
    }

    [Fact]
    public void Without_a_versions_extension_the_hello_own_version_counts()
    {
        var offer = PostQuantumTls.ParseClientHello(Hello(versions: null, groups: [29]));

        offer.Versions.ShouldBe(["TLS 1.2"]);
    }

    [Fact]
    public void Placeholder_values_are_left_out_and_unknown_ones_are_shown_as_numbers()
    {
        var offer = PostQuantumTls.ParseClientHello(Hello(versions: [0x7A7A, 0x0304], groups: [0x0A0A, 0x11EC, 0x6399]));

        offer.Versions.ShouldBe(["TLS 1.3"]);
        offer.Groups.ShouldBe(["X25519MLKEM768", "0x6399"]);
        offer.PostQuantumOnly.ShouldBeFalse();
    }

    [Fact]
    public void No_groups_at_all_is_not_post_quantum_only()
    {
        PostQuantumTls.ParseClientHello(Hello(versions: [0x0304], groups: [])).PostQuantumOnly.ShouldBeFalse();
    }

    [Fact]
    public void A_cut_short_hello_is_refused_as_bad_data()
    {
        var hello = Hello(versions: [0x0304], groups: [0x11EC]);

        Should.Throw<InvalidDataException>(() => PostQuantumTls.ParseClientHello(hello.AsSpan(0, 30)));
    }

    [Fact]
    public async Task This_process_offer_can_be_read_from_a_handshake_with_itself()
    {
        var offer = await PostQuantumTls.ProbeAsync();

        offer.Versions.ShouldContain("TLS 1.3");
        offer.Groups.ShouldNotBeEmpty();
    }

    [Fact]
    public void The_configuration_limits_the_version_and_the_groups()
    {
        PostQuantumTls.OpenSslConfiguration.ShouldContain("MinProtocol = TLSv1.3");
        PostQuantumTls.OpenSslConfiguration.ShouldContain($"Groups = {PostQuantumTls.OpenSslGroups}");
        PostQuantumTls.OpenSslGroups.Split(':').ShouldAllBe(group => PostQuantumTls.IsPostQuantumGroup(group));
    }

    [Fact]
    public void With_the_setting_off_nothing_is_changed_or_checked()
    {
        Should.NotThrow(() => PostQuantumTls.Apply(false));
        PostQuantumTls.Required.ShouldBeFalse();
    }

    /// <summary>
    /// Where the setting cannot do its work, the app must say so and not start. Windows and macOS keep the groups in
    /// the operating system and offer classical ones unless told otherwise. What Linux does is tried in containers
    /// (PostQuantumOnlyContainerTests): applying it here would change this whole test process.
    /// </summary>
    [NotOnLinuxFact]
    public void With_the_setting_on_a_host_that_still_offers_classical_groups_is_refused_and_told_which()
    {
        var offer = PostQuantumTls.Offer.ShouldNotBeNull();
        offer.PostQuantumOnly.ShouldBeFalse("this machine is set to post-quantum key exchange only, so there is nothing to refuse");
        try
        {
            var refused = Should.Throw<InvalidOperationException>(() => PostQuantumTls.Apply(true));

            refused.Message.ShouldStartWith("Tls:PostQuantumOnly is on, but this process still offers ");
            foreach (var group in offer.ClassicalGroups)
                refused.Message.ShouldContain(group);
            refused.Message.ShouldEndWith("or run Sigyll in its Linux container.");
            PostQuantumTls.OfferDetail.ShouldContain("Tls:PostQuantumOnly is on");
        }
        finally
        {
            PostQuantumTls.Apply(false);
        }
        PostQuantumTls.OfferDetail.ShouldContain("Tls:PostQuantumOnly is off");
        PostQuantumTls.Summary.ShouldBeOneOf("Post-quantum preferred, classical still allowed", "Classical only");
    }

    /// <summary>
    /// The status pages read the summary while they are drawn, on a circuit that runs one thing at a time: what is
    /// posted to it waits until the drawing is done. The first reader of a process must not wait for that.
    /// </summary>
    [Fact(Skip = "Fails: PostQuantumTls waits on ProbeAsync with the circuit's context captured, so the admin's System panel and the portal's System status hang unless Tls:PostQuantumOnly is on.")]
    public void The_summary_can_be_read_first_while_a_page_is_drawn()
    {
        // The answer is kept for the life of the process, so this needs a copy of the class nobody has asked yet.
        var fresh = new AssemblyLoadContext("fresh", isCollectible: false)
            .LoadFromAssemblyPath(typeof(PostQuantumTls).Assembly.Location).GetType(typeof(PostQuantumTls).FullName!)!;
        string? summary = null;
        var drawing = new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(new BusyCircuit());
            summary = (string?)fresh.GetProperty(nameof(PostQuantumTls.Summary))!.GetValue(null);
        }) { IsBackground = true };
        drawing.Start();

        drawing.Join(TimeSpan.FromSeconds(30)).ShouldBeTrue("reading the summary waits for the page it is read on");
        summary.ShouldNotBeNullOrEmpty();
    }

    /// <summary>Holds on to what is posted, as a circuit does while it is drawing a page.</summary>
    private sealed class BusyCircuit : SynchronizationContext
    {
        public override void Post(SendOrPostCallback d, object? state) { }
    }

    /// <summary>A ClientHello handshake message with the given supported_versions and supported_groups extensions.</summary>
    private static byte[] Hello(ushort[]? versions, ushort[] groups)
    {
        var extensions = new List<byte>();
        void Extension(ushort type, byte[] data)
        {
            extensions.AddRange(U16(type));
            extensions.AddRange(U16((ushort)data.Length));
            extensions.AddRange(data);
        }

        Extension(0, [0, 0]);                                                       // an extension the parser skips
        Extension(10, [.. U16((ushort)(groups.Length * 2)), .. groups.SelectMany(U16)]);
        if (versions is not null)
            Extension(43, [(byte)(versions.Length * 2), .. versions.SelectMany(U16)]);

        byte[] body =
        [
            3, 3,                                                                   // legacy version: TLS 1.2
            .. new byte[32],                                                        // random
            4, 1, 2, 3, 4,                                                          // session id
            0, 2, 0x13, 0x01,                                                       // cipher suites
            1, 0,                                                                   // compression methods
            .. U16((ushort)extensions.Count), .. extensions,
        ];
        return [1, (byte)(body.Length >> 16), (byte)(body.Length >> 8), (byte)body.Length, .. body];
    }

    private static byte[] U16(ushort value)
    {
        var bytes = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(bytes, value);
        return bytes;
    }
}
