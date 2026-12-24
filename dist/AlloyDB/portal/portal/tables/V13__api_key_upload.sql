-- What the owner uploaded for a key is kept as it was, so it can be read again and checked: the certificate as PEM,
-- or the JWK. It holds no private key: an upload with one is refused before anything is stored.

ALTER TABLE "ApiClientKeys" ADD COLUMN "Uploaded" TEXT;

COMMENT ON COLUMN "ApiClientKeys"."Uploaded" IS 'What the owner uploaded for this key, as it was: the self-signed certificate as PEM, or the JWK; public material only; null for a key stored before uploads were kept';
