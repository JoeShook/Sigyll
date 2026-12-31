#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Common.Security;

namespace Sigyll.UI.Security;

/// <summary>
/// What the signed-in operator may do, so pages can disable controls they cannot use. This is
/// presentation only: the services check permissions themselves, and a refused call surfaces
/// through <c>OperatorErrorBoundary</c>.
/// </summary>
public class OperatorAccess
{
    private readonly IOperatorContext _operator;

    public OperatorAccess(IOperatorContext operatorContext)
    {
        _operator = operatorContext;
    }

    public bool CanOperate { get; private set; }
    public bool CanAdminister { get; private set; }
    public bool CanExportKeys { get; private set; }

    /// <summary>Tooltip for a key-export control the operator cannot use.</summary>
    public const string ExportKeysHint =
        "Exporting private keys requires the KeyCustodian role. Another Admin can grant it on the Operators page.";

    /// <summary>Tooltip for a move the operator may not make.</summary>
    public const string MoveHint =
        "Moving a certificate to another trust domain requires the Admin role: it comes under that trust domain's rules.";

    /// <summary>Reads the operator's permissions; call from OnInitializedAsync.</summary>
    public async Task LoadAsync()
    {
        var identity = await _operator.GetCurrentAsync();
        CanOperate = identity.Has(Permission.Operate);
        CanAdminister = identity.Has(Permission.Administer);
        CanExportKeys = identity.Has(Permission.ExportKeys);
    }
}
