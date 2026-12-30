-- Each certificate a recipe makes gets an id that never changes and is never given to another. The portal and
-- its API clients refer to an entry by it, so an entry keeps its identity when its label or anything else is edited.

ALTER TABLE "CertificateRecipeEntries" ADD COLUMN "PublicId" CHARACTER VARYING(64);
UPDATE "CertificateRecipeEntries" SET "PublicId" = 'rce_' || REPLACE(gen_random_uuid()::TEXT, '-', '');
ALTER TABLE "CertificateRecipeEntries" ALTER COLUMN "PublicId" SET NOT NULL;
CREATE UNIQUE INDEX "IX_CertificateRecipeEntries_PublicId" ON "CertificateRecipeEntries" USING btree ("PublicId");

COMMENT ON COLUMN "CertificateRecipeEntries"."PublicId" IS 'The id the portal and API clients know the entry by: rce_ and 32 hex digits, kept through every edit of the entry and never given to another';
