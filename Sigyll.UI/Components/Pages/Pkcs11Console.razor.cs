#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Sigyll.Common.Security;
using Sigyll.Pkcs11.Terminal;

namespace Sigyll.UI.Components.Pages;

/// <summary>
/// The Admin PKCS #11 terminal: a command line onto <see cref="Pkcs11Terminal"/>, which is scoped to this circuit.
/// The PIN field is cleared as soon as it is submitted and never echoed into the output.
/// </summary>
public partial class Pkcs11Console
{
    private const int MaxLines = 3000;
    private static readonly string[] QuickCommands = ["help", "libraries", "slots", "status", "objects", "selftest all", "logout", "clear"];

    [Inject] private Pkcs11Terminal Terminal { get; set; } = null!;

    private readonly List<TerminalLine> lines = [];
    private readonly List<string> history = [];
    private IReadOnlyList<Pkcs11LibraryEntry>? libraries;
    private int historyIndex;
    private string input = string.Empty;
    private string pin = string.Empty;
    private string? pinPrompt;
    private bool busy;
    private bool focusPending = true;
    private ElementReference commandInput;
    private ElementReference pinInput;

    protected override async Task OnInitializedAsync()
    {
        try
        {
            libraries = await Terminal.GetLibrariesAsync();
            lines.Add(new TerminalLine(TerminalLineKind.Output, "PKCS #11 terminal. Type help, or libraries then use <name>."));
        }
        catch (OperatorAccessDeniedException ex)
        {
            lines.Add(new TerminalLine(TerminalLineKind.Error, ex.Message));
        }
    }

    protected override async Task OnAfterRenderAsync(bool firstRender)
    {
        if (!focusPending || busy)
            return;
        focusPending = false;
        await FocusAsync();
    }

    private async Task FocusAsync()
    {
        try
        {
            await (pinPrompt != null ? pinInput : commandInput).FocusAsync();
        }
        catch (Exception ex) when (ex is InvalidOperationException or Microsoft.JSInterop.JSException) { }
    }

    private async Task SubmitAsync()
    {
        var command = input.Trim();
        input = string.Empty;
        if (command.Length > 0 && (history.Count == 0 || history[^1] != command))
            history.Add(command);
        historyIndex = history.Count;
        await RunAsync(command);
    }

    private async Task RunAsync(string command)
    {
        busy = true;
        StateHasChanged();
        try
        {
            var result = await Terminal.RunAsync(command);
            if (result.Clear)
                lines.Clear();
            Append(result);
            pinPrompt = result.PinPrompt;
        }
        catch (OperatorAccessDeniedException ex)
        {
            lines.Add(new TerminalLine(TerminalLineKind.Error, ex.Message));
        }
        finally
        {
            busy = false;
            focusPending = true;
        }
    }

    private async Task SubmitPinAsync()
    {
        var entered = pin;
        pin = string.Empty;
        pinPrompt = null;
        busy = true;
        StateHasChanged();
        try
        {
            Append(await Terminal.LoginAsync(entered));
        }
        catch (OperatorAccessDeniedException ex)
        {
            lines.Add(new TerminalLine(TerminalLineKind.Error, ex.Message));
        }
        finally
        {
            busy = false;
            focusPending = true;
        }
    }

    private void CancelPin()
    {
        pin = string.Empty;
        pinPrompt = null;
        Terminal.CancelLogin();
        lines.Add(new TerminalLine(TerminalLineKind.Warning, "Login cancelled."));
        focusPending = true;
    }

    private void OnKeyDown(KeyboardEventArgs e)
    {
        if (history.Count == 0)
            return;
        if (e.Key == "ArrowUp")
        {
            historyIndex = Math.Max(0, historyIndex - 1);
            input = history[historyIndex];
        }
        else if (e.Key == "ArrowDown")
        {
            historyIndex = Math.Min(history.Count, historyIndex + 1);
            input = historyIndex == history.Count ? string.Empty : history[historyIndex];
        }
    }

    private void Append(TerminalResult result)
    {
        lines.AddRange(result.Lines);
        if (lines.Count > MaxLines)
            lines.RemoveRange(0, lines.Count - MaxLines);
    }
}
