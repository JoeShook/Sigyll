-- An API client may act for an organization. It is then authorized for the exchange purposes that organization
-- is authorized for; a client that acts for none is authorized for no exchange purpose. Staff decide.

ALTER TABLE "ApiClients" ADD COLUMN "OrganizationId" INTEGER;

ALTER TABLE "ApiClients" ADD CONSTRAINT "FK_ApiClients_Organizations_OrganizationId" FOREIGN KEY ("OrganizationId") REFERENCES "Organizations" ("Id") ON DELETE SET NULL;

COMMENT ON COLUMN "ApiClients"."OrganizationId" IS 'The organization the client acts for (Organizations.Id), whose exchange purposes it is authorized for; null when it acts for none';

CREATE INDEX "IX_ApiClients_OrganizationId" ON "ApiClients" USING btree ("OrganizationId");
