-- KeyCustodian (key export) takes two Admins: one who sets up an account's sign-in cannot be the one who grants it.
-- For every account, the Admins who could still sign in as it because they created it, set its password or reset its
-- second factor, or because they could sign in as the Admin who did.

CREATE TABLE "OperatorCredentialSetters" (
    "UserId" TEXT NOT NULL,
    "AdminId" TEXT NOT NULL,
    "HeldKeyCustodian" BOOLEAN NOT NULL,
    "SetAt" TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT "PK_OperatorCredentialSetters" PRIMARY KEY ("UserId", "AdminId"),
    CONSTRAINT "FK_OperatorCredentialSetters_AspNetUsers_UserId" FOREIGN KEY ("UserId") REFERENCES "AspNetUsers" ("Id") ON DELETE CASCADE
);

COMMENT ON TABLE "OperatorCredentialSetters" IS 'Admins behind an operator account''s sign-in: who created it, set its password or reset its second factor, and the Admins behind those Admins at that moment. None of them can grant it KeyCustodian. No rows for the first operator, or for an account nobody has done this to since version 1.87.0';

COMMENT ON COLUMN "OperatorCredentialSetters"."UserId" IS 'The account whose sign-in was set (AspNetUsers.Id)';

COMMENT ON COLUMN "OperatorCredentialSetters"."AdminId" IS 'AspNetUsers.Id of the Admin. Deliberately not a foreign key: the row must outlive that Admin''s account, or deleting it would erase who is behind the accounts it made';

COMMENT ON COLUMN "OperatorCredentialSetters"."HeldKeyCustodian" IS 'Whether the Admin held KeyCustodian at the time, and so had nothing to gain by making an account to grant it with. Such an Admin still cannot grant KeyCustodian to this account, but is not counted when two accounts are compared';

COMMENT ON COLUMN "OperatorCredentialSetters"."SetAt" IS 'When the sign-in was set';
