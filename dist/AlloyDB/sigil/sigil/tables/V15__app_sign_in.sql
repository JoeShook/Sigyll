-- Sign-in for apps. A Sigyll app (the status app is the first) opens the system browser, the operator signs
-- in as usual, and the app is given tokens that let it read status. These four tables are what the OAuth
-- server (OpenIddict) keeps: the apps that may ask, what each operator allowed, and the tokens given out.

CREATE TABLE "OpenIddictApplications" (
    "Id" TEXT NOT NULL,
    "ApplicationType" VARCHAR(50),
    "ClientId" VARCHAR(100),
    "ClientSecret" TEXT,
    "ClientType" VARCHAR(50),
    "ConcurrencyToken" VARCHAR(50),
    "ConsentType" VARCHAR(50),
    "DisplayName" TEXT,
    "DisplayNames" TEXT,
    "JsonWebKeySet" TEXT,
    "Permissions" TEXT,
    "PostLogoutRedirectUris" TEXT,
    "Properties" TEXT,
    "RedirectUris" TEXT,
    "Requirements" TEXT,
    "Settings" TEXT,
    CONSTRAINT "PK_OpenIddictApplications" PRIMARY KEY ("Id")
);

CREATE UNIQUE INDEX "IX_OpenIddictApplications_ClientId" ON "OpenIddictApplications" USING btree ("ClientId");

COMMENT ON TABLE "OpenIddictApplications" IS 'Apps that may ask an operator to sign in and then call Sigyll with a token; the status app is the first';

COMMENT ON COLUMN "OpenIddictApplications"."Id" IS 'Row identifier, a GUID as text (primary key)';

COMMENT ON COLUMN "OpenIddictApplications"."ApplicationType" IS 'native for an app installed on a device, web for a site';

COMMENT ON COLUMN "OpenIddictApplications"."ClientId" IS 'The name the app gives when it asks for sign-in; unique';

COMMENT ON COLUMN "OpenIddictApplications"."ClientSecret" IS 'A hashed secret for an app that can keep one; empty for an installed app';

COMMENT ON COLUMN "OpenIddictApplications"."ClientType" IS 'public for an app that cannot keep a secret, confidential for one that can';

COMMENT ON COLUMN "OpenIddictApplications"."ConcurrencyToken" IS 'Changes on every update, so two writers cannot overwrite each other';

COMMENT ON COLUMN "OpenIddictApplications"."ConsentType" IS 'Whether the operator is asked to allow the app: implicit means never, for an app that is part of Sigyll';

COMMENT ON COLUMN "OpenIddictApplications"."DisplayName" IS 'The name shown to people';

COMMENT ON COLUMN "OpenIddictApplications"."DisplayNames" IS 'The display name in other languages, as JSON';

COMMENT ON COLUMN "OpenIddictApplications"."JsonWebKeySet" IS 'Public keys of an app that proves itself with a signed assertion, as JSON; not used by an installed app';

COMMENT ON COLUMN "OpenIddictApplications"."Permissions" IS 'What the app may use (endpoints, grant types, scopes), as a JSON list';

COMMENT ON COLUMN "OpenIddictApplications"."PostLogoutRedirectUris" IS 'Addresses the app may be sent back to after sign-out, as a JSON list';

COMMENT ON COLUMN "OpenIddictApplications"."Properties" IS 'Extra values, as JSON';

COMMENT ON COLUMN "OpenIddictApplications"."RedirectUris" IS 'Addresses the app may be sent back to after sign-in, as a JSON list; anything else is refused';

COMMENT ON COLUMN "OpenIddictApplications"."Requirements" IS 'What the app must do, such as proof key for code exchange, as a JSON list';

COMMENT ON COLUMN "OpenIddictApplications"."Settings" IS 'Per-app settings such as token lifetimes, as JSON';

CREATE TABLE "OpenIddictAuthorizations" (
    "Id" TEXT NOT NULL,
    "ApplicationId" TEXT,
    "ConcurrencyToken" VARCHAR(50),
    "CreationDate" TIMESTAMP WITH TIME ZONE,
    "Properties" TEXT,
    "Scopes" TEXT,
    "Status" VARCHAR(50),
    "Subject" VARCHAR(400),
    "Type" VARCHAR(50),
    CONSTRAINT "PK_OpenIddictAuthorizations" PRIMARY KEY ("Id"),
    CONSTRAINT "FK_OpenIddictAuthorizations_OpenIddictApplications_ApplicationId" FOREIGN KEY ("ApplicationId") REFERENCES "OpenIddictApplications" ("Id")
);

CREATE INDEX "IX_OpenIddictAuthorizations_ApplicationId_Status_Subject_Type" ON "OpenIddictAuthorizations" USING btree ("ApplicationId", "Status", "Subject", "Type");

COMMENT ON TABLE "OpenIddictAuthorizations" IS 'One row each time an operator signs an app in: which app, which operator, and what it may do. Revoking the row stops every token given under it';

COMMENT ON COLUMN "OpenIddictAuthorizations"."Id" IS 'Row identifier, a GUID as text (primary key)';

COMMENT ON COLUMN "OpenIddictAuthorizations"."ApplicationId" IS 'The app that was signed in';

COMMENT ON COLUMN "OpenIddictAuthorizations"."ConcurrencyToken" IS 'Changes on every update, so two writers cannot overwrite each other';

COMMENT ON COLUMN "OpenIddictAuthorizations"."CreationDate" IS 'When the operator signed the app in (UTC)';

COMMENT ON COLUMN "OpenIddictAuthorizations"."Properties" IS 'Extra values, as JSON';

COMMENT ON COLUMN "OpenIddictAuthorizations"."Scopes" IS 'What the app was allowed, as a JSON list of scope names';

COMMENT ON COLUMN "OpenIddictAuthorizations"."Status" IS 'valid, or revoked once it has been withdrawn';

COMMENT ON COLUMN "OpenIddictAuthorizations"."Subject" IS 'The operator account id that signed the app in';

COMMENT ON COLUMN "OpenIddictAuthorizations"."Type" IS 'ad-hoc for one sign-in, permanent for a standing permission';

CREATE TABLE "OpenIddictScopes" (
    "Id" TEXT NOT NULL,
    "ConcurrencyToken" VARCHAR(50),
    "Description" TEXT,
    "Descriptions" TEXT,
    "DisplayName" TEXT,
    "DisplayNames" TEXT,
    "Name" VARCHAR(200),
    "Properties" TEXT,
    "Resources" TEXT,
    CONSTRAINT "PK_OpenIddictScopes" PRIMARY KEY ("Id")
);

CREATE UNIQUE INDEX "IX_OpenIddictScopes_Name" ON "OpenIddictScopes" USING btree ("Name");

COMMENT ON TABLE "OpenIddictScopes" IS 'Named permissions an app can ask for. Sigyll registers its own in code, so this is empty unless one is added here';

COMMENT ON COLUMN "OpenIddictScopes"."Id" IS 'Row identifier, a GUID as text (primary key)';

COMMENT ON COLUMN "OpenIddictScopes"."ConcurrencyToken" IS 'Changes on every update, so two writers cannot overwrite each other';

COMMENT ON COLUMN "OpenIddictScopes"."Description" IS 'What the permission allows, for people';

COMMENT ON COLUMN "OpenIddictScopes"."Descriptions" IS 'The description in other languages, as JSON';

COMMENT ON COLUMN "OpenIddictScopes"."DisplayName" IS 'The name shown to people';

COMMENT ON COLUMN "OpenIddictScopes"."DisplayNames" IS 'The display name in other languages, as JSON';

COMMENT ON COLUMN "OpenIddictScopes"."Name" IS 'The scope name an app sends, such as status.read; unique';

COMMENT ON COLUMN "OpenIddictScopes"."Properties" IS 'Extra values, as JSON';

COMMENT ON COLUMN "OpenIddictScopes"."Resources" IS 'The APIs the scope applies to, as a JSON list';

CREATE TABLE "OpenIddictTokens" (
    "Id" TEXT NOT NULL,
    "ApplicationId" TEXT,
    "AuthorizationId" TEXT,
    "ConcurrencyToken" VARCHAR(50),
    "CreationDate" TIMESTAMP WITH TIME ZONE,
    "ExpirationDate" TIMESTAMP WITH TIME ZONE,
    "Payload" TEXT,
    "Properties" TEXT,
    "RedemptionDate" TIMESTAMP WITH TIME ZONE,
    "ReferenceId" VARCHAR(100),
    "Status" VARCHAR(50),
    "Subject" VARCHAR(400),
    "Type" VARCHAR(150),
    CONSTRAINT "PK_OpenIddictTokens" PRIMARY KEY ("Id"),
    CONSTRAINT "FK_OpenIddictTokens_OpenIddictApplications_ApplicationId" FOREIGN KEY ("ApplicationId") REFERENCES "OpenIddictApplications" ("Id"),
    CONSTRAINT "FK_OpenIddictTokens_OpenIddictAuthorizations_AuthorizationId" FOREIGN KEY ("AuthorizationId") REFERENCES "OpenIddictAuthorizations" ("Id")
);

CREATE INDEX "IX_OpenIddictTokens_ApplicationId_Status_Subject_Type" ON "OpenIddictTokens" USING btree ("ApplicationId", "Status", "Subject", "Type");

CREATE INDEX "IX_OpenIddictTokens_AuthorizationId" ON "OpenIddictTokens" USING btree ("AuthorizationId");

CREATE UNIQUE INDEX "IX_OpenIddictTokens_ReferenceId" ON "OpenIddictTokens" USING btree ("ReferenceId");

COMMENT ON TABLE "OpenIddictTokens" IS 'One row for each code and token given to an app, so each can be checked, used once where that is the rule, and revoked';

COMMENT ON COLUMN "OpenIddictTokens"."Id" IS 'Row identifier, a GUID as text (primary key)';

COMMENT ON COLUMN "OpenIddictTokens"."ApplicationId" IS 'The app the token was given to';

COMMENT ON COLUMN "OpenIddictTokens"."AuthorizationId" IS 'The sign-in the token was given under; revoking that revokes this';

COMMENT ON COLUMN "OpenIddictTokens"."ConcurrencyToken" IS 'Changes on every update, so two writers cannot overwrite each other';

COMMENT ON COLUMN "OpenIddictTokens"."CreationDate" IS 'When the token was given (UTC)';

COMMENT ON COLUMN "OpenIddictTokens"."ExpirationDate" IS 'When the token stops working (UTC)';

COMMENT ON COLUMN "OpenIddictTokens"."Payload" IS 'The protected token itself, kept only for kinds the app is given a reference to instead of the token';

COMMENT ON COLUMN "OpenIddictTokens"."Properties" IS 'Extra values, as JSON';

COMMENT ON COLUMN "OpenIddictTokens"."RedemptionDate" IS 'When a one-use code or refresh token was used (UTC); a second use after that is refused';

COMMENT ON COLUMN "OpenIddictTokens"."ReferenceId" IS 'The reference the app holds in place of the token, for kinds stored in Payload; unique';

COMMENT ON COLUMN "OpenIddictTokens"."Status" IS 'valid, redeemed once used, or revoked';

COMMENT ON COLUMN "OpenIddictTokens"."Subject" IS 'The operator account id the token speaks for';

COMMENT ON COLUMN "OpenIddictTokens"."Type" IS 'The kind of token: access token, refresh token or authorization code';
