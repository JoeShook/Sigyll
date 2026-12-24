#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Tests;

namespace Sigyll.Portal.E2E;

/// <summary>
/// Stands in for the authenticator app on a person's phone. A code is good once, so a second code is not handed
/// out until the 30 seconds of the one before have passed.
/// </summary>
public sealed class AuthenticatorApp(string key)
{
    private long _lastStep = -1;

    public async Task<string> NextCodeAsync()
    {
        while (Step() == _lastStep)
            await Task.Delay(TimeSpan.FromMilliseconds(500));

        // Not in the last moments of a step: the code has to still be current when the server reads it.
        while (DateTimeOffset.UtcNow.ToUnixTimeSeconds() % 30 > 25)
            await Task.Delay(TimeSpan.FromMilliseconds(500));

        _lastStep = Step();
        return Totp.Code(key);
    }

    private static long Step() => DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30;
}
