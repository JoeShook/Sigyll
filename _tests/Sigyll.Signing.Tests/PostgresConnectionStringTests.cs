#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Npgsql;
using Shouldly;
using Sigyll.Common.Data;

namespace Sigyll.Signing.Tests;

public class PostgresConnectionStringTests
{
    [Fact]
    public void GssEncryption_IsTurnedOff_AndTheRestIsKept()
    {
        var result = new NpgsqlConnectionStringBuilder(
            PostgresConnectionString.WithoutGssEncryption("Host=db;Database=sigil;Username=sigil;SSL Mode=Require"));

        result.GssEncryptionMode.ShouldBe(GssEncryptionMode.Disable);
        result.Host.ShouldBe("db");
        result.Database.ShouldBe("sigil");
        result.SslMode.ShouldBe(SslMode.Require);
    }

    [Theory]
    [InlineData("Host=db;Database=sigil;GSS Encryption Mode=Require")]
    [InlineData("Host=db;Database=sigil;GssEncryptionMode=Prefer")]
    public void AConnectionStringThatSetsIt_IsLeftAlone(string asWritten)
    {
        PostgresConnectionString.WithoutGssEncryption(asWritten).ShouldBe(asWritten);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void NoConnectionString_StaysNone(string? connectionString) =>
        PostgresConnectionString.WithoutGssEncryption(connectionString).ShouldBe(connectionString);
}
