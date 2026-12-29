-- Everything that refers to a trust domain, a certificate profile or a recipe now holds its id, so a renamed one
-- no longer has to answer to the names it had. The lists of those names go. A merged profile's row stays: it
-- leads the merged profile's id to the profile that stayed, and its name is only a record.

DROP TABLE "TrustDomainFormerNames";

DROP TABLE "CertificateRecipeFormerNames";

DROP INDEX "IX_CertificateProfileFormerNames_Name";

COMMENT ON TABLE "CertificateProfileFormerNames" IS 'Certificate profiles that were merged into another: the profile that stayed answers to their ids';

COMMENT ON COLUMN "CertificateProfileFormerNames"."Name" IS 'What the merged profile was called, as a record; nothing is looked up by it, and another profile may take the name';

COMMENT ON COLUMN "CertificateProfileFormerNames"."CertificateProfileId" IS 'The profile that answers to the merged profile''s id now (CertificateProfiles.Id)';
