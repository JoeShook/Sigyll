-- An organization gets an id that never changes and is never given to another. The portal tells the CA by it which
-- organization a certificate is for, so an exchange purpose withdrawn from one revokes no other's certificates.

ALTER TABLE "Organizations" ADD COLUMN "PublicId" CHARACTER VARYING(64);
UPDATE "Organizations" SET "PublicId" = 'org_' || REPLACE(gen_random_uuid()::TEXT, '-', '');
ALTER TABLE "Organizations" ALTER COLUMN "PublicId" SET NOT NULL;
-- A portal from before the ids, still running or put back for a while, can go on adding organizations.
ALTER TABLE "Organizations" ALTER COLUMN "PublicId" SET DEFAULT 'org_' || REPLACE(gen_random_uuid()::TEXT, '-', '');
CREATE UNIQUE INDEX "IX_Organizations_PublicId" ON "Organizations" USING btree ("PublicId");

COMMENT ON COLUMN "Organizations"."PublicId" IS 'The id the CA knows the organization by: org_ and 32 hex digits, set once and never changed';

-- An app's certificate says which organization the app acted for when it was ordered: the app may act for another by
-- the time that organization loses an exchange purpose and its certificates have to be found.

ALTER TABLE "ApiCertificates" ADD COLUMN "OrganizationId" INTEGER;

-- For those ordered earlier the audit trail knows: the last change of the app's organization before the order.
-- An app whose organization is not in the audit trail before then leaves it null.
UPDATE "ApiCertificates" c
SET "OrganizationId" = o."Id"
FROM "ApiClients" a, "Organizations" o
WHERE a."Id" = c."ApiClientId"
  AND o."Id"::TEXT = (
    SELECT substring(e."Detail" FROM '\(#([0-9]+)\) and is authorized for its exchange purposes\.$')
    FROM "AuditEvents" e
    WHERE e."Action" = 'api-client.organization-changed'
      AND e."Succeeded"
      AND starts_with(e."Detail", 'API client ' || a."ClientId" || ' (')
      AND e."OccurredAt" <= c."CreatedAt"
    ORDER BY e."OccurredAt" DESC, e."Id" DESC
    LIMIT 1);

ALTER TABLE "ApiCertificates" ADD CONSTRAINT "FK_ApiCertificates_Organizations_OrganizationId" FOREIGN KEY ("OrganizationId") REFERENCES "Organizations" ("Id") ON DELETE SET NULL;
CREATE INDEX "IX_ApiCertificates_OrganizationId" ON "ApiCertificates" USING btree ("OrganizationId");

COMMENT ON COLUMN "ApiCertificates"."OrganizationId" IS 'The organization the app acted for when it asked (Organizations.Id), whatever it acts for now; null when it acted for none, and when that is not known for one asked for before this was kept';
