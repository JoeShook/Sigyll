#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Signing.Tests;

/// <summary>Keys for a test profile whose tests are about something other than which key it allows.</summary>
internal static class TestKeys
{
    /// <summary>Every signing key an API client can ask for, as a profile's <c>AllowedKeys</c>.</summary>
    public const string AnySigning = "RSA-2048;RSA-3072;RSA-4096;ECDSA-P256;ECDSA-P384;ECDSA-P521;ML-DSA-44;ML-DSA-65;ML-DSA-87";
}
