-- A P12 made for an API client holds the root certificate unless the trust domain says otherwise: the packs
-- test tools hand out today hold the whole chain. V17 added the setting a few hours earlier with the opposite
-- default, before any trust domain used it, so every row moves to the new default.

ALTER TABLE "TrustDomains" ALTER COLUMN "ApiP12IncludesRoot" SET DEFAULT TRUE;

UPDATE "TrustDomains" SET "ApiP12IncludesRoot" = TRUE;

COMMENT ON COLUMN "TrustDomains"."ApiP12IncludesRoot" IS 'Whether a P12 made for an API client holds the root certificate as well as the issuing CAs; true unless an Admin switches it off';
