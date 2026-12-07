#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Pkcs11.Terminal;

/// <summary>A PKCS #11 library the terminal may load, from configuration (<c>Pkcs11:TerminalLibraries</c>).</summary>
public sealed class Pkcs11LibraryEntry
{
    /// <summary>Short name typed after <c>use</c>, such as <c>opensc</c> or <c>softhsm</c>.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Full path of the library on the Sigyll server.</summary>
    public string Path { get; set; } = string.Empty;
}

public enum TerminalLineKind
{
    /// <summary>The command the operator typed, echoed back.</summary>
    Command,
    Output,
    Success,
    Warning,
    Error,
}

public sealed record TerminalLine(TerminalLineKind Kind, string Text);

/// <summary>What a command printed, and whether the terminal now waits for a PIN.</summary>
public sealed record TerminalResult(IReadOnlyList<TerminalLine> Lines, string? PinPrompt = null, bool Clear = false)
{
    public bool NeedsPin => PinPrompt != null;
}

/// <summary>Collects a command's output.</summary>
internal sealed class TerminalOutput
{
    private readonly List<TerminalLine> _lines = [];

    public IReadOnlyList<TerminalLine> Lines => _lines;

    public void Line(string text = "") => _lines.Add(new TerminalLine(TerminalLineKind.Output, text));
    public void Ok(string text) => _lines.Add(new TerminalLine(TerminalLineKind.Success, text));
    public void Warn(string text) => _lines.Add(new TerminalLine(TerminalLineKind.Warning, text));
    public void Error(string text) => _lines.Add(new TerminalLine(TerminalLineKind.Error, text));
    public void Command(string text) => _lines.Add(new TerminalLine(TerminalLineKind.Command, text));

    /// <summary>Prints rows as columns padded to the widest cell; the first row is the header.</summary>
    public void Table(IReadOnlyList<string[]> rows)
    {
        if (rows.Count == 0)
            return;
        var widths = Enumerable.Range(0, rows.Max(r => r.Length))
            .Select(c => rows.Max(r => c < r.Length ? r[c].Length : 0))
            .ToArray();
        foreach (var row in rows)
            Line(string.Join("  ", row.Select((cell, c) => c == row.Length - 1 ? cell : cell.PadRight(widths[c]))).TrimEnd());
    }

    /// <summary>Prints name/value pairs with the values lined up.</summary>
    public void Pairs(IEnumerable<(string Name, string Value)> pairs)
    {
        var list = pairs.ToList();
        var width = list.Count == 0 ? 0 : list.Max(p => p.Name.Length);
        foreach (var (name, value) in list)
            Line($"  {(name + ":").PadRight(width + 1)} {value}");
    }
}

/// <summary>Splits a command line into words; double quotes keep spaces in a word, such as a token label.</summary>
internal static class CommandLine
{
    public static IReadOnlyList<string> Split(string line)
    {
        var words = new List<string>();
        var current = new System.Text.StringBuilder();
        var quoted = false;
        var hasWord = false;
        foreach (var ch in line)
        {
            if (ch == '"')
            {
                quoted = !quoted;
                hasWord = true;
            }
            else if (char.IsWhiteSpace(ch) && !quoted)
            {
                if (hasWord)
                    words.Add(current.ToString());
                current.Clear();
                hasWord = false;
            }
            else
            {
                current.Append(ch);
                hasWord = true;
            }
        }
        if (hasWord)
            words.Add(current.ToString());
        return words;
    }
}
