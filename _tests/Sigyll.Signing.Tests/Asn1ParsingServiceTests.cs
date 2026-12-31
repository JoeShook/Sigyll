#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using Sigyll.Common.Services;

namespace Sigyll.Signing.Tests;

public class Asn1ParsingServiceTests
{
    private const byte Sequence = 0x30, OctetString = 0x04, Tagged = 0xA0;

    [Theory]
    [InlineData(Sequence)]
    [InlineData(OctetString)]
    [InlineData(Tagged)]
    public void BytesThatNestWithoutEnd_AreShownToADepth_OrNotAtAll(byte outer)
    {
        // An octet string is opened when a sequence or a tag is inside it, so those take turns.
        var parsed = new Asn1ParsingService().Parse(Nested(3000, level => outer == OctetString && level % 2 == 0 ? Sequence : outer));

        if (parsed is not null)
            Depth(parsed).ShouldBeLessThanOrEqualTo(Asn1ParsingService.MaxDepth + 1);
    }

    [Fact]
    public void AStructureOfOrdinaryDepth_IsShownWhole()
    {
        var parsed = new Asn1ParsingService().Parse(Nested(20, _ => Sequence)).ShouldNotBeNull();

        Depth(parsed).ShouldBe(21);
    }

    private static int Depth(Asn1Node node)
    {
        var depth = 1;
        for (; node.Children.Count > 0; node = node.Children[0]) depth++;
        return depth;
    }

    /// <summary>A NULL inside this many levels, each with the tag it is given for its level.</summary>
    private static byte[] Nested(int levels, Func<int, byte> tag)
    {
        var headers = new Stack<byte[]>();
        var length = 2;
        for (var level = 0; level < levels; level++)
        {
            byte[] header = length < 0x80 ? [tag(level), (byte)length]
                : length <= 0xFFFF ? [tag(level), 0x82, (byte)(length >> 8), (byte)length]
                : [tag(level), 0x83, (byte)(length >> 16), (byte)(length >> 8), (byte)length];
            headers.Push(header);
            length += header.Length;
        }
        return [.. headers.SelectMany(h => h), 0x05, 0x00];
    }
}
