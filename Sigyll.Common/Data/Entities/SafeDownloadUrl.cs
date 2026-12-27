#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Common.Data.Entities;

/// <summary>
/// A place Sigyll may download a CRL or a CA certificate from. An address a certificate carries is downloaded only
/// when it lies under one of these; with none listed, nothing is downloaded.
/// </summary>
public class SafeDownloadUrl
{
    public int Id { get; set; }

    /// <summary>Scheme, host, port when it is not the default, and a folder: <c>https://pki.example.com/</c>.</summary>
    public string Url { get; set; } = string.Empty;

    /// <summary>Operator account that listed it.</summary>
    public string CreatedBy { get; set; } = string.Empty;

    public DateTime CreatedAt { get; set; }
}
