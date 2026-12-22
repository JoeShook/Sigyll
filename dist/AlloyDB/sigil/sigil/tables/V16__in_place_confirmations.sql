-- An operator confirms it's them (passkey or authenticator code) without leaving the page they are on. The open
-- page hands the browser a one-time ticket; the confirmation is recorded here against it, and the page that
-- holds the ticket collects it once. Rows are short-lived: they are deleted when collected, or a few minutes later.

CREATE TABLE "OperatorConfirmations" (
    "TicketHash" TEXT NOT NULL,
    "Account" TEXT NOT NULL,
    "ConfirmedAt" TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT "PK_OperatorConfirmations" PRIMARY KEY ("TicketHash")
);

COMMENT ON TABLE "OperatorConfirmations" IS 'Confirmations (passkey or authenticator code) made from an open page and not yet collected by it; a row lives a few minutes at most';

COMMENT ON COLUMN "OperatorConfirmations"."TicketHash" IS 'SHA-256, in hex, of the one-time ticket the open page made (primary key); the ticket itself is not stored';

COMMENT ON COLUMN "OperatorConfirmations"."Account" IS 'The operator who confirmed; only a page signed in as this account can collect the row';

COMMENT ON COLUMN "OperatorConfirmations"."ConfirmedAt" IS 'When the operator confirmed';
