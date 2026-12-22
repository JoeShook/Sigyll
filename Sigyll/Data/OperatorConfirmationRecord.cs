#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace Sigyll.Data;

/// <summary>
/// A confirmation made from an open page and not yet collected by it (<c>ConfirmationTickets</c>,
/// V16__in_place_confirmations.sql). Deleted when collected, or a few minutes later.
/// </summary>
[Table("OperatorConfirmations")]
public class OperatorConfirmationRecord
{
    [Key]
    public string TicketHash { get; set; } = "";
    public string Account { get; set; } = "";
    public DateTimeOffset ConfirmedAt { get; set; }
}
