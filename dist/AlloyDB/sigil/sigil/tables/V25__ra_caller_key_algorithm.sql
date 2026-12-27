-- A key the portal signs its calls with records the one signature algorithm it is used with. Keys registered
-- before this were all EC P-256 keys, so they are marked ES256 and keep working as they did.

ALTER TABLE "RaCallerKeys" ADD COLUMN "Algorithm" VARCHAR(16) NOT NULL DEFAULT 'ES256';

COMMENT ON COLUMN "RaCallerKeys"."Algorithm" IS 'The one signature algorithm the key is taken with, by its JOSE name (ES256, ML-DSA-44, ML-DSA-65 or ML-DSA-87), read from the key when it was registered; a call signed any other way with this key is refused';

COMMENT ON COLUMN "RaCallerKeys"."PublicKeyPem" IS 'The public key alone, as PEM (EC P-256 or ML-DSA, as Algorithm says)';
