-- Every public key of an API client has an expiry, taken from what the owner uploads. A key stored before this had
-- none: it gets 30 days from now, so its app keeps working while the owner uploads a key that says when it expires.

ALTER TABLE "ApiClientKeys" ADD COLUMN "ExpiresAt" TIMESTAMP WITH TIME ZONE;

UPDATE "ApiClientKeys" SET "ExpiresAt" = CURRENT_TIMESTAMP + INTERVAL '30 days';

ALTER TABLE "ApiClientKeys" ALTER COLUMN "ExpiresAt" SET NOT NULL;

COMMENT ON COLUMN "ApiClientKeys"."ExpiresAt" IS 'When the key stops being accepted (UTC): the end date of the uploaded certificate, or the exp of the uploaded JWK; at most one year after it was added';
