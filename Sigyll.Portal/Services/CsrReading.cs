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

namespace Sigyll.Portal.Services;

/// <summary>
/// The CSR in the request form, and what was read from it. Names belong to the CSR they were read from: when its text
/// changes they are not sent until the CSR is read again, which replaces them. A person who never reads the CSR and
/// types the names is not held up.
/// </summary>
public sealed class CsrReading
{
    public const string ReadAgain = "The CSR has changed since it was read. Read the names from it again before you send the request.";

    private string _pem = "";
    private bool _read;

    public string Pem
    {
        get => _pem;
        set
        {
            value ??= "";
            if (value == _pem) return;
            _pem = value;
            Subject = null;
            MustReadAgain = _read;
        }
    }

    /// <summary>The subject of the CSR as it is now; null until it is read, empty when the CSR has none.</summary>
    public string? Subject { get; private set; }

    /// <summary>The names to ask for: read from the CSR, typed, or both.</summary>
    public List<ApiSanEntry> Names { get; } = [];

    /// <summary>The CSR was read and is another now, so <see cref="Names"/> may be the earlier one's.</summary>
    public bool MustReadAgain { get; private set; }

    /// <summary>Reads the subject and replaces the names. Throws, and changes nothing, when the CSR cannot be read.</summary>
    public void Read()
    {
        var parsed = CsrParser.Parse(Pem);
        Subject = parsed.SubjectDn;
        Names.Clear();
        Names.AddRange(parsed.Sans);
        _read = true;
        MustReadAgain = false;
    }
}
