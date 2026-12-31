#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion


using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection.XmlEncryption;

namespace Sigyll.ServiceDefaults;

/// <summary>
/// Encrypts the keys that protect sign-in cookies and anti-forgery tokens before they are stored in the database,
/// with a 32-byte master key the deployment supplies (AES-256-GCM). An app starts without a master key only in
/// Development: they are then stored as they are, and the app says so at start-up. The key is process-wide: ASP.NET Core creates the decryptor itself, by
/// type, so it can't be handed one.
/// </summary>
public static class SignInKeyProtection
{
    public const int MasterKeyLength = 32;

    private static byte[]? _masterKey;

    public static bool IsEnabled => Volatile.Read(ref _masterKey) is not null;

    public static void UseMasterKey(ReadOnlySpan<byte> masterKey)
    {
        if (masterKey.Length != MasterKeyLength)
            throw new ArgumentException($"The master key must be {MasterKeyLength} bytes.", nameof(masterKey));
        Volatile.Write(ref _masterKey, masterKey.ToArray());
    }

    /// <summary>Reads a master key written as base64 of 32 bytes.</summary>
    public static byte[] ParseMasterKey(string base64)
    {
        byte[] key;
        try
        {
            key = Convert.FromBase64String(base64.Trim());
        }
        catch (FormatException)
        {
            throw new InvalidOperationException("The master key is not valid base64.");
        }

        if (key.Length != MasterKeyLength)
            throw new InvalidOperationException(
                $"The master key must be {MasterKeyLength} bytes (base64 of {MasterKeyLength} random bytes); it is {key.Length}.");
        return key;
    }

    internal static byte[]? MasterKey => Volatile.Read(ref _masterKey);
}

/// <summary>Wraps a sign-in key for storage: encrypted when a master key is set, as it is otherwise.</summary>
public sealed class SignInKeyXmlEncryptor : IXmlEncryptor
{
    internal const string Element = "signInKey";
    internal const string Protection = "protection";
    internal const string Encrypted = "aes-256-gcm";
    internal const string None = "none";
    internal const int NonceLength = 12;
    internal const int TagLength = 16;

    public EncryptedXmlInfo Encrypt(XElement plaintextElement)
    {
        var key = SignInKeyProtection.MasterKey;
        if (key is null)
            return new EncryptedXmlInfo(
                new XElement(Element, new XAttribute(Protection, None), plaintextElement),
                typeof(SignInKeyXmlDecryptor));

        var plaintext = Encoding.UTF8.GetBytes(plaintextElement.ToString(SaveOptions.DisableFormatting));
        var payload = new byte[NonceLength + plaintext.Length + TagLength];
        RandomNumberGenerator.Fill(payload.AsSpan(0, NonceLength));
        using var aes = new AesGcm(key, TagLength);
        aes.Encrypt(payload.AsSpan(0, NonceLength), plaintext, payload.AsSpan(NonceLength, plaintext.Length),
            payload.AsSpan(NonceLength + plaintext.Length, TagLength));
        CryptographicOperations.ZeroMemory(plaintext);

        return new EncryptedXmlInfo(
            new XElement(Element, new XAttribute(Protection, Encrypted), Convert.ToBase64String(payload)),
            typeof(SignInKeyXmlDecryptor));
    }
}

/// <summary>Reads back what <see cref="SignInKeyXmlEncryptor"/> stored.</summary>
public sealed class SignInKeyXmlDecryptor : IXmlDecryptor
{
    public XElement Decrypt(XElement encryptedElement)
    {
        if ((string?)encryptedElement.Attribute(SignInKeyXmlEncryptor.Protection) == SignInKeyXmlEncryptor.None)
            return encryptedElement.Elements().Single();

        var key = SignInKeyProtection.MasterKey
            ?? throw new InvalidOperationException(
                "The stored sign-in keys are encrypted, but no master key is configured (KeyProtection:MasterKey).");

        var payload = Convert.FromBase64String(encryptedElement.Value);
        if (payload.Length < SignInKeyXmlEncryptor.NonceLength + SignInKeyXmlEncryptor.TagLength)
            throw new CryptographicException("An encrypted sign-in key is truncated.");

        var length = payload.Length - SignInKeyXmlEncryptor.NonceLength - SignInKeyXmlEncryptor.TagLength;
        var plaintext = new byte[length];
        using var aes = new AesGcm(key, SignInKeyXmlEncryptor.TagLength);
        aes.Decrypt(payload.AsSpan(0, SignInKeyXmlEncryptor.NonceLength),
            payload.AsSpan(SignInKeyXmlEncryptor.NonceLength, length),
            payload.AsSpan(SignInKeyXmlEncryptor.NonceLength + length, SignInKeyXmlEncryptor.TagLength), plaintext);
        try
        {
            return XElement.Parse(Encoding.UTF8.GetString(plaintext));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }
}
