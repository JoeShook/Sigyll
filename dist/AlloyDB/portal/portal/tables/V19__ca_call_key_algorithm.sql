-- A key the portal signs its calls to the CA with records its signature algorithm. Keys made before this were
-- all EC P-256 keys, so they are marked ES256 and keep signing as they did.

ALTER TABLE "CaCallKeys" ADD COLUMN "Algorithm" VARCHAR(16) NOT NULL DEFAULT 'ES256';

COMMENT ON COLUMN "CaCallKeys"."Algorithm" IS 'The signature algorithm the key signs with, by its JOSE name (ES256, ML-DSA-44, ML-DSA-65 or ML-DSA-87)';

COMMENT ON COLUMN "CaCallKeys"."ProtectedPrivateKey" IS 'The private half, encrypted by the portal before it is stored: PKCS #8 for an ES256 key, the seed alone for an ML-DSA key; never shown and never logged';
