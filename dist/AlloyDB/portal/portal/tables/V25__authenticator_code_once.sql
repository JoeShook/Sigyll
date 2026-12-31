-- Each authenticator code is accepted once. An account keeps the time step of the last code accepted for it, and a
-- code from that step or an earlier one is refused.

ALTER TABLE "AspNetUsers" ADD COLUMN "LastAuthenticatorStep" BIGINT;

COMMENT ON COLUMN "AspNetUsers"."LastAuthenticatorStep" IS 'Time step of the last authenticator code accepted: Unix time in seconds divided by 30 (RFC 6238). Null until a code has been accepted';
