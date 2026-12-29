#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Sigyll.Portal.ApiSample;

// dotnet run --project samples/Sigyll.Portal.ApiSample -- <portal> <client-id> <app-key.pem> [command]
//
//   profiles                                        what the app may ask for, with the ids to order by, and its limits (the default)
//   certificates                                    the app's certificates
//   recipes                                         the recipes the app may run
//   order <trust-domain-id> <profile-id> <uri>      a certificate for a key made here; writes <serial>.key.pem and <serial>.pem
//   revoke <serial>                                 revokes one of the app's certificates
//
// An order takes the trustDomainId (td_...) and profileId (prof_...) that "profiles" shows. The names beside them are
// for people: they can change, and the ids never do.
//
// The key file is the private key whose public half is registered for the app (an elliptic curve key, PEM).
// When the key was registered with a key ID of its own, give it in SIGYLL_KEY_ID.

if (args.Length < 3)
{
    Console.Error.WriteLine("usage: <portal> <client-id> <app-key.pem> [profiles | certificates | recipes | order <trust-domain-id> <profile-id> <uri> | revoke <serial>]");
    return 2;
}

using var appKey = ECDsa.Create();
appKey.ImportFromPem(File.ReadAllText(args[2]));
using var http = new HttpClient();
using var portal = new PortalApiClient(http, new Uri(args[0].TrimEnd('/') + "/"), args[1], appKey, Environment.GetEnvironmentVariable("SIGYLL_KEY_ID"));
var indented = new JsonSerializerOptions { WriteIndented = true };

try
{
    switch (args.ElementAtOrDefault(3) ?? "profiles")
    {
        case "profiles":
            Console.WriteLine(JsonSerializer.Serialize(await portal.ProfilesAsync(), indented));
            break;

        case "certificates":
            // Every page: the cursor of one is the start of the next.
            string? cursor = null;
            do
            {
                var page = await portal.CertificatesAsync(before: cursor);
                foreach (var c in page.GetProperty("certificates").EnumerateArray())
                    Console.WriteLine($"{c.GetProperty("serialNumber").GetString()}  {c.GetProperty("status").GetString(),-8} {c.GetProperty("notAfter").GetString()}  {c.GetProperty("subject").GetString()}");
                cursor = page.GetProperty("nextCursor").GetString();
            } while (cursor is not null);
            break;

        case "recipes":
            Console.WriteLine(JsonSerializer.Serialize(await portal.RecipesAsync(), indented));
            break;

        case "order" when args.Length == 7:
        {
            // The key is made here and never leaves: the portal sees only the request signed with it.
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var issued = await portal.OrderAsync(new
            {
                trustDomainId = args[4],
                profileId = args[5],
                subjectAltNames = new[] { new { type = "uri", value = args[6] } },
                csr = Csr.For(key, args[6]),
            }, idempotencyKey: Guid.NewGuid().ToString("N"));

            var serial = issued.GetProperty("serialNumber").GetString()!;
            File.WriteAllText(serial + ".key.pem", key.ExportPkcs8PrivateKeyPem());
            File.WriteAllText(serial + ".pem", issued.GetProperty("certificate").GetString() + issued.GetProperty("chain").GetString());
            Console.WriteLine($"Issued {serial}, good until {issued.GetProperty("notAfter").GetString()}. Wrote {serial}.key.pem and {serial}.pem.");
            break;
        }

        case "revoke" when args.Length == 5:
            var revoked = await portal.RevokeAsync(args[4], "cessationOfOperation");
            Console.WriteLine($"{revoked.GetProperty("serialNumber").GetString()} is {revoked.GetProperty("status").GetString()}.");
            break;

        default:
            Console.Error.WriteLine("That is not a command this sample has, or it is missing something.");
            return 2;
    }
    return 0;
}
catch (PortalApiException refused)
{
    Console.Error.WriteLine(refused.Message);
    if (refused.RetryAfter is { } wait)
        Console.Error.WriteLine($"Try again in {wait.TotalSeconds:N0} seconds.");
    return 1;
}

/// <summary>A PKCS #10 request for a key the app keeps.</summary>
public static class Csr
{
    /// <summary>A request signed with <paramref name="key"/>, PEM. The portal takes the names from the order, not from the request.</summary>
    public static string For(ECDsa key, string commonName) =>
        new CertificateRequest(new X500DistinguishedName($"CN={commonName.Replace(",", "\\,")}"), key, HashAlgorithmName.SHA256)
            .CreateSigningRequestPem();
}
