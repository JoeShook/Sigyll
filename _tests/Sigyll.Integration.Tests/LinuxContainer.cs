#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Configurations;
using DotNet.Testcontainers.Containers;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Npgsql;
using Shouldly;

namespace Sigyll.Tests;

/// <summary>
/// An app of this repository, as built for this test run, started in a Linux container. For what depends on the
/// OpenSSL of the machine, or changes a whole process, and so cannot be tried in the test's own.
/// </summary>
public static class LinuxContainer
{
    /// <summary>What the release images are built on: OpenSSL 3.5, which has the post-quantum groups.</summary>
    public const string OpenSsl35 = "mcr.microsoft.com/dotnet/aspnet:10.0-resolute@sha256:624589046f9171f87f3976dedc1467a3d1ae34898cf3fbe7056e7164b86271eb";

    /// <summary>The usual .NET image: OpenSSL 3.0, which has none.</summary>
    public const string OpenSsl30 = "mcr.microsoft.com/dotnet/aspnet:10.0@sha256:e4f02c02f087efd118ac2d279306df7ef2c686945dd9e42e53a5666564830cd7";

    private const ushort Port = 8080;

    /// <summary>The app <paramref name="dll"/> in a container, not started, with a database on this machine.</summary>
    public static IContainer Create(string image, string dll, string connectionName, string connectionString, params (string Name, string Value)[] settings)
    {
        var database = new NpgsqlConnectionStringBuilder(connectionString) { Host = "host.docker.internal" };
        var builder = new ContainerBuilder(image)
            .WithBindMount(AppContext.BaseDirectory.TrimEnd('/', '\\'), "/app", AccessMode.ReadOnly)
            .WithWorkingDirectory("/app")
            .WithEntrypoint("dotnet", dll)
            .WithExtraHost("host.docker.internal", "host-gateway")
            .WithEnvironment("ASPNETCORE_ENVIRONMENT", "Production")
            .WithEnvironment("ASPNETCORE_FORWARDEDHEADERS_ENABLED", "true")
            .WithEnvironment($"ConnectionStrings__{connectionName}", database.ConnectionString)
            .WithPortBinding(Port, assignRandomHostPort: true);
        foreach (var (name, value) in settings)
            builder = builder.WithEnvironment(name, value);
        return builder.Build();
    }

    /// <summary>Starts it, waits until the app has started or has ended, and returns everything it wrote since.</summary>
    public static async Task<string> RunAsync(IContainer container)
    {
        var before = container.State == TestcontainersStates.Undefined ? 0 : (await LogAsync(container)).Length;
        await container.StartAsync();
        for (var end = DateTime.UtcNow.AddMinutes(2); DateTime.UtcNow < end; await Task.Delay(500))
        {
            var ended = await container.GetExitCodeAsync().WaitAsync(TimeSpan.FromMilliseconds(200)).ContinueWith(t => t.IsCompletedSuccessfully);
            var log = (await LogAsync(container))[before..];
            if (ended || log.Contains("Application started.")) return log;
        }
        throw new TimeoutException($"The app neither started nor ended in time:\n{await LogAsync(container)}");
    }

    private static async Task<string> LogAsync(IContainer container)
    {
        var (output, errors) = await container.GetLogsAsync();
        return output + errors;
    }

    /// <summary>A browser for the app as it is behind a proxy that speaks HTTPS: keeps cookies, follows redirects.</summary>
    public static HttpClient Browser(IContainer container) =>
        new(new RedirectHandler
        {
            InnerHandler = new CookieContainerHandler
            {
                InnerHandler = new HttpsProxy(container.Hostname, container.GetMappedPublicPort(Port)) { InnerHandler = new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false } },
            },
        })
        { BaseAddress = new Uri("https://localhost") };

    private sealed class HttpsProxy(string host, ushort port) : DelegatingHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var asked = request.RequestUri!;
            request.Headers.Host = asked.Host;
            request.Headers.TryAddWithoutValidation("X-Forwarded-Proto", "https");
            request.RequestUri = new UriBuilder(asked) { Scheme = "http", Host = host, Port = port }.Uri;
            var response = await base.SendAsync(request, ct);
            request.RequestUri = asked;
            return response;
        }
    }
}
