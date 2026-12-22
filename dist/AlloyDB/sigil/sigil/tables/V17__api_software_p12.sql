-- A trust domain can let API clients of the portal ask the CA to make the key and return it with the certificate
-- as a P12, and says whether that P12 holds the root certificate. Off by default: an API client sends a CSR.

ALTER TABLE "TrustDomains" ADD COLUMN "ApiSoftwareP12" BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE "TrustDomains" ADD COLUMN "ApiP12IncludesRoot" BOOLEAN NOT NULL DEFAULT FALSE;

COMMENT ON COLUMN "TrustDomains"."ApiSoftwareP12" IS 'Whether the CA makes the key and returns a P12 when an API client of the portal asks for a certificate in this trust domain; false means the client must send a CSR';

COMMENT ON COLUMN "TrustDomains"."ApiP12IncludesRoot" IS 'Whether a P12 made for an API client holds the root certificate as well as the issuing CAs';
