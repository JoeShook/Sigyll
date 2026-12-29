-- What an API client may use, and what it asked for, refer to the CA's trust domains, certificate profiles and
-- recipes by their ids (td_..., prof_..., rcp_...), which never change. The name columns stay as what each was
-- called when the row was written, for people to read; nothing is looked up by them any more. The portal fills
-- the ids of the rows already here from the CA's catalog when it starts.

ALTER TABLE "ApiClientGrants" ADD COLUMN "TrustDomainId" CHARACTER VARYING(64);
ALTER TABLE "ApiClientGrants" ADD COLUMN "ProfileId" CHARACTER VARYING(64);
ALTER TABLE "ApiClientRecipeGrants" ADD COLUMN "TrustDomainId" CHARACTER VARYING(64);
ALTER TABLE "ApiClientRecipeGrants" ADD COLUMN "RecipeId" CHARACTER VARYING(64);
ALTER TABLE "ApiCertificates" ADD COLUMN "TrustDomainId" CHARACTER VARYING(64);
ALTER TABLE "ApiCertificates" ADD COLUMN "ProfileId" CHARACTER VARYING(64);
ALTER TABLE "ApiRecipeRuns" ADD COLUMN "TrustDomainId" CHARACTER VARYING(64);
ALTER TABLE "ApiRecipeRuns" ADD COLUMN "RecipeId" CHARACTER VARYING(64);

-- A client holds each pair once, by id. Two things can have had the same name at different times, so the names
-- no longer have to be unique.
DROP INDEX "IX_ApiClientGrants_ApiClientId_TrustDomainName_ProfileName";
DROP INDEX "IX_ApiClientRecipeGrants_ApiClientId_TrustDomainName_RecipeName";
CREATE UNIQUE INDEX "IX_ApiClientGrants_ApiClientId_TrustDomainId_ProfileId" ON "ApiClientGrants" USING btree ("ApiClientId", "TrustDomainId", "ProfileId");
CREATE UNIQUE INDEX "IX_ApiClientRecipeGrants_ApiClientId_TrustDomainId_RecipeId" ON "ApiClientRecipeGrants" USING btree ("ApiClientId", "TrustDomainId", "RecipeId");

COMMENT ON COLUMN "ApiClientGrants"."TrustDomainId" IS 'The trust domain, by the id the CA gives it; what the grant goes by. Null only on a grant from before ids whose trust domain the CA no longer has';
COMMENT ON COLUMN "ApiClientGrants"."ProfileId" IS 'The certificate profile, by the id the CA gives it; what the grant goes by. Null as TrustDomainId is';
COMMENT ON COLUMN "ApiClientGrants"."TrustDomainName" IS 'What the trust domain was called when the grant was made; for people to read, nothing is looked up by it';
COMMENT ON COLUMN "ApiClientGrants"."ProfileName" IS 'What the certificate profile was called when the grant was made; for people to read, nothing is looked up by it';

COMMENT ON COLUMN "ApiClientRecipeGrants"."TrustDomainId" IS 'The trust domain, by the id the CA gives it; what the grant goes by. Null only on a grant from before ids whose trust domain the CA no longer has';
COMMENT ON COLUMN "ApiClientRecipeGrants"."RecipeId" IS 'The recipe, by the id the CA gives it; what the grant goes by. Null as TrustDomainId is';
COMMENT ON COLUMN "ApiClientRecipeGrants"."TrustDomainName" IS 'What the trust domain was called when the grant was made; for people to read, nothing is looked up by it';
COMMENT ON COLUMN "ApiClientRecipeGrants"."RecipeName" IS 'What the recipe was called when the grant was made; for people to read, nothing is looked up by it';

COMMENT ON COLUMN "ApiCertificates"."TrustDomainId" IS 'The trust domain asked for, by the id the CA gives it. Null only on a record from before ids whose trust domain the CA no longer has';
COMMENT ON COLUMN "ApiCertificates"."ProfileId" IS 'The certificate profile asked for, by the id the CA gives it. Null as TrustDomainId is';
COMMENT ON COLUMN "ApiCertificates"."TrustDomainName" IS 'What the trust domain was called when the certificate was asked for; for people to read, nothing is looked up by it';
COMMENT ON COLUMN "ApiCertificates"."ProfileName" IS 'What the certificate profile was called when the certificate was asked for; for people to read, nothing is looked up by it';

COMMENT ON COLUMN "ApiRecipeRuns"."TrustDomainId" IS 'The trust domain the recipe was run in, by the id the CA gives it. Null only on a run from before ids whose trust domain the CA no longer has';
COMMENT ON COLUMN "ApiRecipeRuns"."RecipeId" IS 'The recipe that was run, by the id the CA gives it. Null as TrustDomainId is';
COMMENT ON COLUMN "ApiRecipeRuns"."TrustDomainName" IS 'What the trust domain was called when the recipe was run; for people to read, nothing is looked up by it';
COMMENT ON COLUMN "ApiRecipeRuns"."RecipeName" IS 'What the recipe was called when it was run; for people to read, nothing is looked up by it';
