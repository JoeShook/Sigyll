# Build context: the repository root (set by DockerfileContext in Sigyll.csproj)
#
# VS builds this automatically via Docker launch profile.
# Aspire builds it with AddDockerfile when Sigyll:HostMode is "docker".

# Base images are pinned by digest; Dependabot proposes new digests as Microsoft publishes them.
# The runtime is the Ubuntu 26.04 image, not the default (24.04): post-quantum keys need OpenSSL 3.5, and 24.04
# has 3.0, where every ML-DSA, SLH-DSA, ML-KEM and composite profile is refused as "not available here".
FROM mcr.microsoft.com/dotnet/aspnet:10.0-resolute@sha256:624589046f9171f87f3976dedc1467a3d1ae34898cf3fbe7056e7164b86271eb AS base

# Take Ubuntu security fixes the base image does not have yet. Once a newer base image carries them, this
# installs nothing.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

# The 26.04 image carries Pebble, Canonical's service manager, a Go program Sigyll never starts (the entry point
# is dotnet). It is not an apt package, so the upgrade above cannot patch it; taking it out leaves nothing to patch.
RUN rm -f /usr/bin/pebble

WORKDIR /app
EXPOSE 7200

FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:aff8e56307cc2389d1b07d60a2d9512402361d445be6e24630e1edf89ae50bcd AS build
WORKDIR /src

COPY Directory.Build.props                                 ./
COPY Sigyll/Sigyll.csproj                                 Sigyll/
COPY Sigyll.Common/Sigyll.Common.csproj                    Sigyll.Common/
COPY Sigyll.Contracts/Sigyll.Contracts.csproj              Sigyll.Contracts/
COPY Sigyll.Did/Sigyll.Did.csproj                          Sigyll.Did/
COPY Sigyll.Vc/Sigyll.Vc.csproj                            Sigyll.Vc/
COPY Sigyll.UI/Sigyll.UI.csproj                            Sigyll.UI/
COPY Sigyll.ServiceDefaults/Sigyll.ServiceDefaults.csproj  Sigyll.ServiceDefaults/
COPY Sigyll.Vault/Sigyll.Vault.csproj                      Sigyll.Vault/
COPY Sigyll.Gcp/Sigyll.Gcp.csproj                          Sigyll.Gcp/
COPY Sigyll.Pkcs11/Sigyll.Pkcs11.csproj                    Sigyll.Pkcs11/
COPY Sigyll.FileSystem/Sigyll.FileSystem.csproj             Sigyll.FileSystem/

RUN dotnet restore Sigyll/Sigyll.csproj

COPY Sigyll/               Sigyll/
COPY Sigyll.Common/        Sigyll.Common/
COPY Sigyll.Contracts/     Sigyll.Contracts/
COPY Sigyll.Did/           Sigyll.Did/
COPY Sigyll.Vc/            Sigyll.Vc/
COPY Sigyll.UI/            Sigyll.UI/
COPY Sigyll.ServiceDefaults/ Sigyll.ServiceDefaults/
COPY Sigyll.Vault/         Sigyll.Vault/
COPY Sigyll.Gcp/           Sigyll.Gcp/
COPY Sigyll.Pkcs11/        Sigyll.Pkcs11/
COPY Sigyll.FileSystem/    Sigyll.FileSystem/

ARG BUILD_CONFIGURATION=Release
RUN dotnet publish Sigyll/Sigyll.csproj -c $BUILD_CONFIGURATION -o /app/publish

# The licences and notices of the packages Sigyll ships with travel with it, as /app/THIRD-PARTY-NOTICES.txt.
COPY LICENSE /app/publish/LICENSE
COPY tools/third-party-notices/ tools/third-party-notices/
RUN dotnet run tools/third-party-notices/ThirdPartyNotices.cs -- \
      /app/publish/THIRD-PARTY-NOTICES.txt /app/publish/Sigyll.deps.json

FROM base AS final
WORKDIR /app
COPY --from=build /app/publish .

# The source commit this image was built from, shown in the System panel (docker build --build-arg SOURCE_REVISION=...).
ARG SOURCE_REVISION=""
ENV SIGYLL_REVISION=$SOURCE_REVISION

# Run as the image's unprivileged "app" user, not root.
USER $APP_UID

ENTRYPOINT ["dotnet", "Sigyll.dll"]
