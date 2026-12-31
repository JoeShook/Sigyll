-- The portal may revoke only what was issued through it, and for an API client only that client's certificates.
-- The certificate's own row says so from here on; for those issued earlier, the audit trail does.

ALTER TABLE "IssuedCertificates"
    ADD COLUMN "IssuedThroughRa" BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN "ApiClientId" CHARACTER VARYING(64);

COMMENT ON COLUMN "IssuedCertificates"."IssuedThroughRa" IS 'True when the portal (the registration authority) asked for the certificate; only such a certificate can be revoked by the portal';

COMMENT ON COLUMN "IssuedCertificates"."ApiClientId" IS 'Client id of the portal''s API client the certificate was issued to; only that client may have it revoked. Null when it was not issued to an API client';

UPDATE "IssuedCertificates" c
SET "IssuedThroughRa" = true,
    "ApiClientId" = left(substring(e."Detail" FROM '^Issued from a CSR by CA #[0-9]+ for API client ([^ ,]+)'), 64)
FROM "AuditEvents" e
WHERE e."Action" = 'certificate.issued'
  AND e."Succeeded"
  AND e."ActorIsSystem"
  AND e."Actor" = 'ra-client'
  AND e."EntityType" = 'IssuedCertificate'
  AND e."EntityId" = c."Id"
  AND e."Thumbprint" = c."Thumbprint";
