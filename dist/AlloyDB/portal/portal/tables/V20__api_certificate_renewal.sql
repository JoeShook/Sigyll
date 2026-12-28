-- An API client can renew one certificate. The new record says which certificate it replaces, a certificate made
-- from a recipe records the version and entry fingerprint it was made from, and the subject a client asked for
-- is kept so a renewal can ask for the same.

ALTER TABLE "ApiCertificates" ADD COLUMN "ReplacesSerialNumber" CHARACTER VARYING(64);
ALTER TABLE "ApiCertificates" ADD COLUMN "RecipeVersion" INTEGER;
ALTER TABLE "ApiCertificates" ADD COLUMN "RecipeFingerprint" CHARACTER VARYING(64);
ALTER TABLE "ApiCertificates" ADD COLUMN "RequestedSubject" TEXT;
ALTER TABLE "ApiRecipeRuns" ADD COLUMN "RecipeVersion" INTEGER;

COMMENT ON COLUMN "ApiCertificates"."ReplacesSerialNumber" IS 'The serial number of the certificate this one renews; null for a certificate that renews none';
COMMENT ON COLUMN "ApiCertificates"."RecipeVersion" IS 'The version of the recipe the certificate was made from; null for one asked for on its own or made before recipes had versions';
COMMENT ON COLUMN "ApiCertificates"."RecipeFingerprint" IS 'The fingerprint of the recipe entry when the certificate was made; null as RecipeVersion is';
COMMENT ON COLUMN "ApiCertificates"."RequestedSubject" IS 'The subject the client asked for, as JSON; null when it asked for none';
COMMENT ON COLUMN "ApiRecipeRuns"."RecipeVersion" IS 'The version of the recipe that was run; null for a run from before recipes had versions';
