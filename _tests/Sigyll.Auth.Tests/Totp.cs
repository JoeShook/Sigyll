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
using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace Sigyll.Tests;

/// <summary>What an authenticator app shows: the code for a key (RFC 6238: SHA-1, 30 s, 6 digits).</summary>
internal static class Totp
{
    /// <summary>How far ahead of the server's clock a code may be and still be accepted: Identity allows two steps.</summary>
    private const int StepsAhead = 2;

    private static readonly ConcurrentDictionary<string, long> LastSteps = new();

    /// <summary>The 30-second step the time is in now.</summary>
    public static long Step => DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30;

    /// <summary>
    /// A code for the key that has not been handed out before, since each is accepted once: the current one, or the
    /// next after the last one given. Waits when the codes the server would accept have all been given.
    /// </summary>
    public static string Code(string base32Key)
    {
        var step = LastSteps.AddOrUpdate(base32Key, _ => Step, (_, last) => Math.Max(Step, last + 1));
        while (step > Step + StepsAhead)
            Thread.Sleep(200);
        return Code(base32Key, step);
    }

    /// <summary>The code for one step, whether or not it has been given before.</summary>
    public static string Code(string base32Key, long step)
    {
        Span<byte> counter = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counter, step);
        var hash = HMACSHA1.HashData(Base32(base32Key), counter);
        var offset = hash[^1] & 0x0f;
        var value = (BinaryPrimitives.ReadInt32BigEndian(hash.AsSpan(offset)) & 0x7fffffff) % 1_000_000;
        return value.ToString("D6");
    }

    private static byte[] Base32(string text)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var bytes = new List<byte>();
        int buffer = 0, bits = 0;
        foreach (var c in text.TrimEnd('=').ToUpperInvariant())
        {
            buffer = (buffer << 5) | alphabet.IndexOf(c);
            bits += 5;
            if (bits >= 8)
            {
                bytes.Add((byte)(buffer >> (bits - 8)));
                bits -= 8;
            }
        }
        return [.. bytes];
    }
}
