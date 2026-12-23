CREATE TABLE "ApiDpopProofs" (
    "ProofHash" CHARACTER VARYING(64) NOT NULL,
    "ExpiresAt" TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT "PK_ApiDpopProofs" PRIMARY KEY ("ProofHash")
);

CREATE INDEX "IX_ApiDpopProofs_ExpiresAt" ON "ApiDpopProofs" USING btree ("ExpiresAt");

COMMENT ON TABLE "ApiDpopProofs" IS 'DPoP proofs the token endpoint and the API have accepted, kept until each is too old to be accepted so the same one is refused if sent again';

COMMENT ON COLUMN "ApiDpopProofs"."ProofHash" IS 'SHA-256 of the proof key thumbprint, a colon and the proof identifier (jti), lowercase hex';

COMMENT ON COLUMN "ApiDpopProofs"."ExpiresAt" IS 'When the proof is too old to be accepted (UTC); the row is deleted after that';
