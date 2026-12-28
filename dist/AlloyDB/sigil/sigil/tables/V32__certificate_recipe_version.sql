-- A recipe counts its changes, so a client that kept the version a set of certificates was made from can tell
-- that the recipe is no longer what it was.

ALTER TABLE "CertificateRecipes" ADD COLUMN "Version" INTEGER NOT NULL DEFAULT 1;

COMMENT ON COLUMN "CertificateRecipes"."Version" IS 'Goes up by one each time the recipe is changed, from 1';

COMMENT ON COLUMN "CertificateRecipes"."UpdatedAt" IS 'When the recipe was last changed: its name, its description or what it makes';
