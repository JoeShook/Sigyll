using Android.App;
using Android.Content;
using Android.Content.PM;

namespace Sigyll.Status.App;

/// <summary>
/// Where the browser hands the operator back after sign-in: the sigyll-status://callback address, which
/// only this app answers.
/// </summary>
[Activity(NoHistory = true, LaunchMode = LaunchMode.SingleTop, Exported = true)]
[IntentFilter(
    [Intent.ActionView],
    Categories = [Intent.CategoryDefault, Intent.CategoryBrowsable],
    DataScheme = "sigyll-status",
    DataHost = "callback")]
public class SignInCallbackActivity : WebAuthenticatorCallbackActivity
{
}
