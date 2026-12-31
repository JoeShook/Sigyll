-- The portal withdraws an exchange purpose from one organization, and the CA revokes only that organization's
-- certificates for it. The certificate's own row says which organization it was issued for from here on. The CA was
-- never told for those issued earlier: they stay without one, and are revoked on the portal's word.

ALTER TABLE "IssuedCertificates"
    ADD COLUMN "RaOrganizationId" CHARACTER VARYING(64);

COMMENT ON COLUMN "IssuedCertificates"."RaOrganizationId" IS 'Permanent id (org_...) in the portal of the organization the certificate was issued for; only a withdrawal of that organization''s exchange purpose revokes it. Null when it was for none, and on a certificate issued before this was kept';
