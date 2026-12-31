#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Buffers.Binary;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;

namespace Sigyll.ServiceDefaults;

/// <summary>
/// Identity's check of an authenticator app's code (RFC 6238), accepting each code once: a code is refused when it,
/// or one from a later 30-second step, was accepted for the account before. Identity still decides whether a code is
/// right and how far the app's clock may be off. Registered in place of Identity's own provider, so sign-in, setting
/// up the app, confirming it's you and any check added later go through it.
/// </summary>
/// <remarks>
/// A code is used up by being accepted here, whatever the caller does next. A refused one looks like a wrong code to
/// the caller, which counts and records it as such.
/// </remarks>
public abstract class SingleUseAuthenticatorTokenProvider<TUser> : AuthenticatorTokenProvider<TUser>
    where TUser : class
{
    private const int StepSeconds = 30;

    /// <summary>
    /// How far around the current step to look for the one an accepted code is from. Identity accepts two steps
    /// either way; one more, because the time may have passed into another step since it looked.
    /// </summary>
    private const int StepsAround = 3;

    /// <summary>
    /// Records <paramref name="step"/> as the account's last accepted one, only if it is later than the one recorded,
    /// in a single statement: of several requests with the same code, one gets true.
    /// </summary>
    protected abstract Task<bool> TryUseStepAsync(TUser user, long step);

    public override async Task<bool> ValidateAsync(string purpose, string token, UserManager<TUser> manager, TUser user)
    {
        if (!await base.ValidateAsync(purpose, token, manager, user))
            return false;

        return int.TryParse(token, out var code)
            && await manager.GetAuthenticatorKeyAsync(user) is { } key
            && FindStep(FromBase32(key), code) is { } step
            && await TryUseStepAsync(user, step);
    }

    /// <summary>The step the code is from; the latest, should two have the same code. Null when it is from none.</summary>
    private static long? FindStep(byte[] key, int code)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / StepSeconds;
        for (var step = now + StepsAround; step >= now - StepsAround; step--)
        {
            if (Code(key, step) == code)
                return step;
        }
        return null;
    }

    /// <summary>The six-digit code of a step (RFC 6238 with SHA-1, as Identity and authenticator apps make it).</summary>
    private static int Code(byte[] key, long step)
    {
        Span<byte> counter = stackalloc byte[sizeof(long)];
        BinaryPrimitives.WriteInt64BigEndian(counter, step);
        Span<byte> hash = stackalloc byte[HMACSHA1.HashSizeInBytes];
        HMACSHA1.HashData(key, counter, hash);
        var offset = hash[^1] & 0x0f;
        return (BinaryPrimitives.ReadInt32BigEndian(hash[offset..]) & 0x7fffffff) % 1_000_000;
    }

    /// <summary>The bytes of an authenticator key, which Identity stores in base32 and has just read itself.</summary>
    private static byte[] FromBase32(string text)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var digits = text.AsSpan().TrimEnd('=');
        var bytes = new byte[digits.Length * 5 / 8];
        int buffer = 0, bits = 0, next = 0;
        foreach (var digit in digits)
        {
            buffer = (buffer << 5) | alphabet.IndexOf(char.ToUpperInvariant(digit));
            bits += 5;
            if (bits < 8)
                continue;
            bits -= 8;
            bytes[next++] = (byte)(buffer >> bits);
            buffer &= (1 << bits) - 1;
        }
        return bytes;
    }
}
