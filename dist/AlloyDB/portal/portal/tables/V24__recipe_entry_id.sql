-- A certificate made by a recipe refers to the recipe's entry by the id the CA gives it (rce_...), which stays
-- with the entry through every edit. The label column stays as what the entry was called when the certificate
-- was made, for people to read and for the certificates made before entries had ids.

ALTER TABLE "ApiCertificates" ADD COLUMN "RecipeEntryId" CHARACTER VARYING(64);

COMMENT ON COLUMN "ApiCertificates"."RecipeEntryId" IS 'The entry of the recipe the certificate was made from, by the id the CA gives it. Null outside a recipe, and for a certificate made before entries had ids';
COMMENT ON COLUMN "ApiCertificates"."RecipeLabel" IS 'What the entry was labelled in its recipe when the certificate was made; null outside a recipe';
