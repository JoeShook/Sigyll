-- A trust domain can name the CA that signs orders from the portal and its API. Not set, the only CA that can
-- sign does; where several can, orders are refused until one is chosen.

ALTER TABLE "TrustDomains" ADD COLUMN "OrderIssuingCaId" INTEGER;

ALTER TABLE "TrustDomains" ADD CONSTRAINT "FK_TrustDomains_CaCertificates_OrderIssuingCaId" FOREIGN KEY ("OrderIssuingCaId") REFERENCES "CaCertificates" ("Id") ON DELETE SET NULL;

CREATE INDEX "IX_TrustDomains_OrderIssuingCaId" ON "TrustDomains" USING btree ("OrderIssuingCaId");

COMMENT ON COLUMN "TrustDomains"."OrderIssuingCaId" IS 'The CA in this trust domain that signs orders from the portal and its API; null leaves it to the only CA that can sign';
