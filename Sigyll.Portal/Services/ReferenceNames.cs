#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Contracts;
using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Services;

/// <summary>
/// What a request's trust domain and profile are called, for a page to show. A request goes by ids; the name is
/// read from the CA's catalog as it is now, and only when the catalog does not have the id is it the name kept
/// with the request when it was sent.
/// </summary>
public static class ReferenceNames
{
    public static (string TrustDomain, string Profile) NameOf(this CatalogResponse catalog, CertificateRequest request) =>
        (catalog.AnyTrustDomainById(request.TrustDomainId)?.Name ?? request.TrustDomainName,
         catalog.ProfileById(request.ProfileId)?.Name ?? request.ProfileName);
}
