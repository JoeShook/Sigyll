-- A CA certificate says which certificate profile it was made with, as an issued certificate already does. Those
-- made earlier, and those imported, stay without one.

ALTER TABLE "CaCertificates"
    ADD COLUMN "ProfileId" INTEGER;

ALTER TABLE "CaCertificates" ADD CONSTRAINT "FK_CaCertificates_CertificateProfiles_ProfileId" FOREIGN KEY ("ProfileId") REFERENCES "CertificateProfiles" ("Id") ON DELETE SET NULL;
CREATE INDEX "IX_CaCertificates_ProfileId" ON "CaCertificates" USING btree ("ProfileId");

COMMENT ON COLUMN "CaCertificates"."ProfileId" IS 'The certificate profile the CA certificate was made with (CertificateProfiles.Id). Null on one that was imported, and on one made before this was kept';
