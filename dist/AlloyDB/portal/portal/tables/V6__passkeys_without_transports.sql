-- A passkey from an authenticator that does not say how it can be reached was stored with a JSON null where its
-- list of transports belongs. The application cannot read that back as a list, so every page failed for the
-- account that owns it. An empty list means the same and reads back. Passkeys are saved that way from now on.

UPDATE "AspNetUserPasskeys"
SET "Data" = jsonb_set("Data", '{Transports}', '[]'::jsonb)
WHERE COALESCE("Data" -> 'Transports', 'null'::jsonb) = 'null'::jsonb;
