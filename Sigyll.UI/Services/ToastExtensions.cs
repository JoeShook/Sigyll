#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.FluentUI.AspNetCore.Components;
using Sigyll.UI.Components.Shared;

namespace Sigyll.UI.Services;

/// <summary>
/// Short messages that appear in a corner of the page and go away by themselves. A page calls these without
/// waiting: the message is queued and shown by FluentUI's notification service.
/// </summary>
public interface IToastService
{
    void ShowSuccess(string message);
    void ShowInfo(string message);
    void ShowWarning(string message);
    void ShowError(string message);

    /// <summary>A success message under a "Success" heading.</summary>
    void ShowCopyableSuccess(string message, int timeoutMs = 5000);

    /// <summary>An error whose text can be selected, with a button that copies it.</summary>
    void ShowCopyableError(string message, int timeoutMs = 15000);

    /// <summary>A warning whose text can be selected, with a button that copies it.</summary>
    void ShowCopyableWarning(string message, int timeoutMs = 10000);
}

public sealed class ToastService(INotificationService notifications) : IToastService
{
    public void ShowSuccess(string message) => Show(ToastIntent.Success, message);
    public void ShowInfo(string message) => Show(ToastIntent.Info, message);
    public void ShowWarning(string message) => Show(ToastIntent.Warning, message);
    public void ShowError(string message) => Show(ToastIntent.Error, message);

    public void ShowCopyableSuccess(string message, int timeoutMs = 5000) =>
        Forget(notifications.ShowToastAsync(options =>
        {
            options.Intent = ToastIntent.Success;
            options.Title = "Success";
            options.Message = message;
            options.Lifetime = TimeSpan.FromMilliseconds(timeoutMs);
        }));

    public void ShowCopyableError(string message, int timeoutMs = 15000) =>
        ShowCopyable(ToastIntent.Error, "Error", message, timeoutMs);

    public void ShowCopyableWarning(string message, int timeoutMs = 10000) =>
        ShowCopyable(ToastIntent.Warning, "Warning", message, timeoutMs);

    private void Show(ToastIntent intent, string message) =>
        Forget(notifications.ShowToastAsync(options =>
        {
            options.Intent = intent;
            options.Title = message;
        }));

    private void ShowCopyable(ToastIntent intent, string title, string message, int timeoutMs) =>
        Forget(notifications.ShowToastAsync<CopyableToast>(options =>
        {
            options.Intent = intent;
            options.Title = title;
            options.Lifetime = TimeSpan.FromMilliseconds(timeoutMs);
            options.Parameters.Add(nameof(CopyableToast.Message), message);
        }));

    // A message that cannot be shown (the page is going away) is not worth failing the action that raised it.
    private static void Forget(Task task) =>
        task.ContinueWith(static t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
}
