-- The hash a CA signs with belongs to the CA, not to the certificate profile: one CA signs every certificate and CRL
-- the same way. A CA that existed before this is marked so that Sigyll gives it, at its next start, the hash its
-- certificate profiles used when they all agree, and records that in the audit trail.

ALTER TABLE "CaCertificates" ADD COLUMN "SignatureHash" VARCHAR(10);
ALTER TABLE "CaCertificates" ADD COLUMN "SignatureHashPending" BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE "CaCertificates" SET "SignatureHashPending" = TRUE;

COMMENT ON COLUMN "CaCertificates"."SignatureHash" IS 'The hash this CA signs certificates and CRLs with: SHA256, SHA384 or SHA512. NULL means the one that goes with its key (RSA and P-256: SHA256, P-384: SHA384, P-521: SHA512); a post-quantum CA uses none';

COMMENT ON COLUMN "CaCertificates"."SignatureHashPending" IS 'TRUE for a CA that existed before the hash belonged to the CA, until Sigyll has given it the hash its certificate profiles used. FALSE for every CA made since';

COMMENT ON COLUMN "CertificateProfiles"."HashAlgorithm" IS 'No longer used when issuing: the issuing CA''s SignatureHash decides. Kept for the one-time fill of each CA''s hash';
