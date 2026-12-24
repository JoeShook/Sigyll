-- The portal's own sign-in key says when it expires, so the provider can hold it to a lifetime. A key made from now
-- on is shown to the provider as a certificate it signed itself, or as a JWK with exp, both ending on this date.

ALTER TABLE "SignInProviderKeys" ADD COLUMN "ExpiresAt" TIMESTAMP WITH TIME ZONE;

COMMENT ON COLUMN "SignInProviderKeys"."ExpiresAt" IS 'When the key expires (UTC): the end date of its self-signed certificate and the exp of its JWK; null for a key made before keys had an expiry';

COMMENT ON COLUMN "SignInProviderKeys"."PublicPem" IS 'The public half as PEM, for registering at the provider: a certificate the key signed itself, or a bare public key for a key made before keys had an expiry';
