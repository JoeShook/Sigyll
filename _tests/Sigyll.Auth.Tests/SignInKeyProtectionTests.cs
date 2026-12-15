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
using System.Xml.Linq;
using Shouldly;
using Sigyll.ServiceDefaults;

namespace Sigyll.Auth.Tests;

public class SignInKeyProtectionTests
{
    private static readonly XElement Key = XElement.Parse(
        "<descriptor><masterKey><value>c2VjcmV0LWtleS1tYXRlcmlhbA==</value></masterKey></descriptor>");

    [Fact]
    public void WithAMasterKey_AStoredKeyIsEncrypted_AndReadsBack()
    {
        SignInKeyProtection.UseMasterKey(RandomNumberGenerator.GetBytes(32));

        var stored = new SignInKeyXmlEncryptor().Encrypt(Key);

        stored.DecryptorType.ShouldBe(typeof(SignInKeyXmlDecryptor));
        stored.EncryptedElement.ToString().ShouldNotContain("c2VjcmV0LWtleS1tYXRlcmlhbA==");
        stored.EncryptedElement.ToString().ShouldNotContain("masterKey");
        XNode.DeepEquals(new SignInKeyXmlDecryptor().Decrypt(stored.EncryptedElement), Key).ShouldBeTrue();

        // Each write uses a fresh nonce, and a changed or foreign value is refused, not read as garbage.
        new SignInKeyXmlEncryptor().Encrypt(Key).EncryptedElement.Value.ShouldNotBe(stored.EncryptedElement.Value);
        var tampered = new XElement(stored.EncryptedElement);
        var bytes = Convert.FromBase64String(tampered.Value);
        bytes[^1] ^= 1;
        tampered.Value = Convert.ToBase64String(bytes);
        Should.Throw<CryptographicException>(() => new SignInKeyXmlDecryptor().Decrypt(tampered));

        SignInKeyProtection.UseMasterKey(RandomNumberGenerator.GetBytes(32));
        Should.Throw<CryptographicException>(() => new SignInKeyXmlDecryptor().Decrypt(stored.EncryptedElement));
    }

    [Fact]
    public void AKeyStoredBeforeAMasterKeyWasSet_StillReadsBack()
    {
        var unprotected = new XElement("signInKey", new XAttribute("protection", "none"), Key);

        XNode.DeepEquals(new SignInKeyXmlDecryptor().Decrypt(unprotected), Key).ShouldBeTrue();
    }

    [Fact]
    public void AMasterKey_MustBeBase64Of32Bytes()
    {
        SignInKeyProtection.ParseMasterKey(Convert.ToBase64String(new byte[32])).Length.ShouldBe(32);
        Should.Throw<InvalidOperationException>(() => SignInKeyProtection.ParseMasterKey("not base64!"));
        Should.Throw<InvalidOperationException>(() => SignInKeyProtection.ParseMasterKey(Convert.ToBase64String(new byte[16])));
    }
}
