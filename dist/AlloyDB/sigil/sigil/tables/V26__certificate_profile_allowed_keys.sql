-- A certificate profile says what a certificate is for, and more than one kind of key can serve that purpose.
-- A profile keeps the key it had as its default and may now list others it allows. No list means the default is
-- the only key, so every profile that exists allows exactly what it made before.

ALTER TABLE "CertificateProfiles" ADD COLUMN "AllowedKeys" VARCHAR(2000);

COMMENT ON COLUMN "CertificateProfiles"."AllowedKeys" IS 'The keys the profile allows besides its default, by name and semicolon-delimited (RSA-3072;ECDSA-P384;ML-DSA-65); NULL when the default is the only one. Every way of issuing holds the certificate''s key to the default plus this list';

COMMENT ON COLUMN "CertificateProfiles"."KeyAlgorithm" IS 'With KeySize and EcdsaCurve, the profile''s default key, the one made when nobody asks for another: RSA, ECDSA, or a post-quantum parameter set by name (ML-DSA-65)';
