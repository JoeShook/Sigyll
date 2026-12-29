-- A trust domain says whether names in its certificates may carry an exchange purpose (a TEFCA XP code). Where it
-- does not, issuance refuses such a name on every route. Until now nothing refused one, so the trust domains that
-- exist keep that; a new one starts with it off.

ALTER TABLE "TrustDomains" ADD COLUMN "UsesExchangePurposes" BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE "TrustDomains" SET "UsesExchangePurposes" = TRUE;

COMMENT ON COLUMN "TrustDomains"."UsesExchangePurposes" IS 'Whether a name in this trust domain''s certificates may carry an exchange purpose; off, such a name is refused on every route';
