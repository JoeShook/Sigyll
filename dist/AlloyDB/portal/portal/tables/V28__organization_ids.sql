-- An organization gets an id that never changes and is never given to another. The portal tells the CA by it which
-- organization a certificate is for, so an exchange purpose withdrawn from one revokes no other's certificates.

ALTER TABLE "Organizations" ADD COLUMN "PublicId" CHARACTER VARYING(64);
UPDATE "Organizations" SET "PublicId" = 'org_' || REPLACE(gen_random_uuid()::TEXT, '-', '');
ALTER TABLE "Organizations" ALTER COLUMN "PublicId" SET NOT NULL;
-- A portal from before the ids, still running or put back for a while, can go on adding organizations.
ALTER TABLE "Organizations" ALTER COLUMN "PublicId" SET DEFAULT 'org_' || REPLACE(gen_random_uuid()::TEXT, '-', '');
CREATE UNIQUE INDEX "IX_Organizations_PublicId" ON "Organizations" USING btree ("PublicId");

COMMENT ON COLUMN "Organizations"."PublicId" IS 'The id the CA knows the organization by: org_ and 32 hex digits, set once and never changed';
