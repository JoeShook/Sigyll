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
using System.Text;
using Sigyll.ServiceDefaults;

namespace Sigyll.Auth.Tests;

/// <summary>What an app says about its database connection string before it starts.</summary>
public class DatabaseConnectionTests
{
    private const string Refused = "a password everyone knows";
    private static readonly string RefusedHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Refused)));

    private static string? Problem(string? connectionString, bool development) =>
        DatabaseConnection.Problem(connectionString, "SomeDb", development, RefusedHash);

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void WithNone_EveryEnvironmentIsTold_WhichSettingAndHowToSetIt(string? connectionString)
    {
        foreach (var development in new[] { true, false })
        {
            var said = Problem(connectionString, development).ShouldNotBeNull();
            said.ShouldStartWith("ConnectionStrings:SomeDb is not set.");
            said.ShouldContain("dotnet user-secrets set \"ConnectionStrings:SomeDb\"");
            said.ShouldContain("Password=<your password>");
            said.ShouldContain("ConnectionStrings__SomeDb");
            said.ShouldContain("AppHost");
        }
    }

    [Theory]
    [InlineData("gibberish")]
    [InlineData("Database=sigil;Username=someone;Password=x1")]
    [InlineData("Host=;Database=sigil")]
    public void OneThatNamesNoServer_IsRefusedEverywhere_WithoutRepeatingIt(string connectionString)
    {
        foreach (var development in new[] { true, false })
        {
            var said = Problem(connectionString, development).ShouldNotBeNull();
            said.ShouldStartWith("ConnectionStrings:SomeDb is not a connection string that names a server");
            said.ShouldNotContain(connectionString);
        }
    }

    [Theory]
    [InlineData("Host=db.example.org;Database=sigil;Username=someone")]
    [InlineData("Host=db.example.org;Database=sigil;Username=someone;Password=")]
    [InlineData("Host=10.1.2.3;Database=sigil;Username=someone")]
    [InlineData("Host=127.0.0.1,db.example.org;Database=sigil;Username=someone")]
    [InlineData("Host=localhost.example.org;Database=sigil;Username=someone")]
    public void OutsideDevelopment_OneToAnotherMachineWithNoPassword_IsRefused(string connectionString)
    {
        Problem(connectionString, development: false).ShouldNotBeNull().ShouldStartWith("ConnectionStrings:SomeDb has no password");
        Problem(connectionString, development: true).ShouldBeNull();
    }

    /// <summary>A proxy beside the app signs in to the database as the app's own service account: there is no password.</summary>
    [Theory]
    [InlineData("Host=127.0.0.1;Port=5432;Database=sigil;Username=someone@project.iam;SSL Mode=Disable")]
    [InlineData("Server=localhost;Database=sigil;Username=someone")]
    [InlineData("Host=localhost:5433;Database=sigil;Username=someone")]
    [InlineData("Host=::1;Database=sigil;Username=someone")]
    [InlineData("Host=/var/run/postgresql;Database=sigil;Username=someone")]
    public void OutsideDevelopment_NoPasswordIsNeeded_ToAServerOnThisMachine(string connectionString) =>
        Problem(connectionString, development: false).ShouldBeNull();

    [Theory]
    [InlineData("Host=db.example.org;Username=someone;Passfile=/run/secrets/pgpass")]
    [InlineData("Host=db.example.org;Username=someone;SSL Certificate=/run/secrets/client.pem")]
    [InlineData("Host=db.example.org;Username=someone;SslCertificate=/run/secrets/client.pem")]
    [InlineData("Host=db.example.org;Username=someone;Password=its own")]
    [InlineData("Host=db.example.org;Username=someone;pwd=its own")]
    [InlineData("Host=db.example.org;Username=someone;PSW=its own")]
    public void OutsideDevelopment_AnyWayOfSigningIn_IsTaken(string connectionString) =>
        Problem(connectionString, development: false).ShouldBeNull();

    [Theory]
    [InlineData("Host=db.example.org;Username=someone;Password=" + Refused)]
    [InlineData("Host=localhost;Username=someone;Password=" + Refused)]
    [InlineData("host=localhost;username=someone;PWD=" + Refused)]
    [InlineData("Host=localhost;Username=someone;Password='" + Refused + "'")]
    public void OutsideDevelopment_TheOldDefaultPassword_IsRefused_WithoutRepeatingIt(string connectionString)
    {
        var said = Problem(connectionString, development: false).ShouldNotBeNull();
        said.ShouldStartWith("ConnectionStrings:SomeDb still has the default password of earlier releases");
        said.ShouldNotContain(Refused);
        Problem(connectionString, development: true).ShouldBeNull();
    }
}
