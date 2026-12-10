# The relay server with SoftHSM behind it: a stand-in for a network HSM, for development and tests only.
# Build context: tools/pkcs11-relay
FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:aff8e56307cc2389d1b07d60a2d9512402361d445be6e24630e1edf89ae50bcd AS build
WORKDIR /src
COPY Shared Shared
COPY Server Server
RUN dotnet publish Server -c Release -o /app

FROM mcr.microsoft.com/dotnet/aspnet:10.0@sha256:e4f02c02f087efd118ac2d279306df7ef2c686945dd9e42e53a5666564830cd7
RUN apt-get update \
    && apt-get install -y --no-install-recommends softhsm2 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /app .
EXPOSE 5696
ENTRYPOINT ["dotnet", "sigyll-pkcs11-relay-server.dll"]
