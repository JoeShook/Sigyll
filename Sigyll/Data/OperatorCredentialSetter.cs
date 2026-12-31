#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion


using System.ComponentModel.DataAnnotations.Schema;
using Microsoft.EntityFrameworkCore;

namespace Sigyll.Data;

/// <summary>
/// An Admin who could sign in as an operator, having created the account, set its password or reset its second factor,
/// or having been able to sign in as the Admin who did (V41__operator_credential_setters.sql). Kept by
/// <c>OperatorAccountService</c>, which refuses KeyCustodian where one Admin is behind both sides of the grant.
/// </summary>
[Table("OperatorCredentialSetters")]
[PrimaryKey(nameof(UserId), nameof(AdminId))]
public class OperatorCredentialSetter
{
    public string UserId { get; set; } = "";

    /// <summary>Not a foreign key: the row outlives the Admin's own account.</summary>
    public string AdminId { get; set; } = "";

    /// <summary>The Admin could already export keys at the time, so had nothing to gain from a second account.</summary>
    public bool HeldKeyCustodian { get; set; }

    public DateTimeOffset SetAt { get; set; }
}
