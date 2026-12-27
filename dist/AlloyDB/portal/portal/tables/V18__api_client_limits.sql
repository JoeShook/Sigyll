-- A portal admin can give one API client its own limits on how many certificates it may ask for. A number here
-- replaces the portal's default (ApiAccess:Limits) for that client; null leaves the default in force.

ALTER TABLE "ApiClients" ADD COLUMN "CertificatesPerHour" INTEGER;
ALTER TABLE "ApiClients" ADD COLUMN "CertificatesPerDay" INTEGER;

COMMENT ON COLUMN "ApiClients"."CertificatesPerHour" IS 'How many requests for certificates the client may make in any hour, in place of the portal''s default; 0 for no limit; null to use the default';
COMMENT ON COLUMN "ApiClients"."CertificatesPerDay" IS 'How many requests for certificates the client may make in any 24 hours, in place of the portal''s default; 0 for no limit; null to use the default';
