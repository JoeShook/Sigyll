-- A trust domain, a certificate profile and a recipe each get an id that never changes and is never given to
-- another. The portal, its API clients and exports refer to them by it, so a rename breaks nothing.

ALTER TABLE "TrustDomains" ADD COLUMN "PublicId" CHARACTER VARYING(64);
UPDATE "TrustDomains" SET "PublicId" = 'td_' || REPLACE(gen_random_uuid()::TEXT, '-', '');
ALTER TABLE "TrustDomains" ALTER COLUMN "PublicId" SET NOT NULL;
CREATE UNIQUE INDEX "IX_TrustDomains_PublicId" ON "TrustDomains" USING btree ("PublicId");

COMMENT ON COLUMN "TrustDomains"."PublicId" IS 'The id the portal, API clients and exports know the trust domain by: td_ and 32 hex digits, set once and never changed';

ALTER TABLE "CertificateProfiles" ADD COLUMN "PublicId" CHARACTER VARYING(64);
UPDATE "CertificateProfiles" SET "PublicId" = 'prof_' || REPLACE(gen_random_uuid()::TEXT, '-', '');
ALTER TABLE "CertificateProfiles" ALTER COLUMN "PublicId" SET NOT NULL;
CREATE UNIQUE INDEX "IX_CertificateProfiles_PublicId" ON "CertificateProfiles" USING btree ("PublicId");

COMMENT ON COLUMN "CertificateProfiles"."PublicId" IS 'The id the portal, API clients and exports know the profile by: prof_ and 32 hex digits, set once and never changed';

ALTER TABLE "CertificateRecipes" ADD COLUMN "PublicId" CHARACTER VARYING(64);
UPDATE "CertificateRecipes" SET "PublicId" = 'rcp_' || REPLACE(gen_random_uuid()::TEXT, '-', '');
ALTER TABLE "CertificateRecipes" ALTER COLUMN "PublicId" SET NOT NULL;
CREATE UNIQUE INDEX "IX_CertificateRecipes_PublicId" ON "CertificateRecipes" USING btree ("PublicId");

COMMENT ON COLUMN "CertificateRecipes"."PublicId" IS 'The id the portal and API clients know the recipe by: rcp_ and 32 hex digits, set once and never changed';

-- A profile merged into another leaves its id behind as well as its name, so what refers to it by id is led to
-- the profile that stayed.
ALTER TABLE "CertificateProfileFormerNames" ADD COLUMN "PublicId" CHARACTER VARYING(64);
CREATE UNIQUE INDEX "IX_CertificateProfileFormerNames_PublicId" ON "CertificateProfileFormerNames" USING btree ("PublicId");

COMMENT ON COLUMN "CertificateProfileFormerNames"."PublicId" IS 'The id the merged profile had; null for a profile merged before profiles had ids';
