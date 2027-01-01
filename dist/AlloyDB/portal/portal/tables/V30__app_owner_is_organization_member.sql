-- An app is given certificates only while the account that owns it is a member of the organization the app acts
-- for. Until now staff said which organization an app acts for, whoever owned it. What they said stays true: the
-- owner of each such app becomes a member of that organization, unless they already are.
INSERT INTO "OrganizationMemberships" ("OrganizationId", "UserId", "Role", "CreatedAt")
SELECT DISTINCT c."OrganizationId", c."OwnerUserId", 0, now()
FROM "ApiClients" AS c
WHERE c."OrganizationId" IS NOT NULL
  AND NOT EXISTS (
      SELECT 1
      FROM "OrganizationMemberships" AS m
      WHERE m."OrganizationId" = c."OrganizationId"
        AND m."UserId" = c."OwnerUserId"
  );

COMMENT ON COLUMN "ApiClients"."OrganizationId" IS 'The organization the app acts for (Organizations.Id), chosen by its owner when the app is registered and not changed afterwards; null for none';
