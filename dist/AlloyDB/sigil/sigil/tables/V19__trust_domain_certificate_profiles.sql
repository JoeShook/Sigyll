-- Each trust domain has its own list of certificate profiles: a certificate is issued in a trust domain only from
-- a profile the trust domain offers. Every trust domain starts with every profile, so nothing that was issued
-- before stops being issued; an operator narrows a trust domain's list afterwards.

CREATE TABLE "TrustDomainCertificateProfiles" (
    "TrustDomainId" INTEGER NOT NULL,
    "CertificateProfileId" INTEGER NOT NULL,
    CONSTRAINT "PK_TrustDomainCertificateProfiles" PRIMARY KEY ("TrustDomainId", "CertificateProfileId"),
    CONSTRAINT "FK_TrustDomainCertificateProfiles_TrustDomains" FOREIGN KEY ("TrustDomainId") REFERENCES "TrustDomains" ("Id") ON DELETE CASCADE,
    CONSTRAINT "FK_TrustDomainCertificateProfiles_CertificateProfiles" FOREIGN KEY ("CertificateProfileId") REFERENCES "CertificateProfiles" ("Id") ON DELETE CASCADE
);

COMMENT ON TABLE "TrustDomainCertificateProfiles" IS 'Join table: the certificate profiles each trust domain offers; a certificate is issued in a trust domain only from a profile listed here for it';

COMMENT ON COLUMN "TrustDomainCertificateProfiles"."TrustDomainId" IS 'Trust domain (TrustDomains.Id)';

COMMENT ON COLUMN "TrustDomainCertificateProfiles"."CertificateProfileId" IS 'Certificate profile the trust domain offers (CertificateProfiles.Id)';

CREATE INDEX "IX_TrustDomainCertificateProfiles_CertificateProfileId" ON "TrustDomainCertificateProfiles" ("CertificateProfileId");

INSERT INTO "TrustDomainCertificateProfiles" ("TrustDomainId", "CertificateProfileId")
SELECT t."Id", p."Id"
FROM "TrustDomains" t
CROSS JOIN "CertificateProfiles" p;
