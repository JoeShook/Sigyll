-- A trust domain can warn about, or refuse, a post-quantum certificate issued under a classical (RSA or ECDSA) CA.
-- Existing trust domains get 0 (off), so they behave as before.

ALTER TABLE "TrustDomains" ADD COLUMN "PqcChainPolicy" SMALLINT NOT NULL DEFAULT 0;

COMMENT ON COLUMN "TrustDomains"."PqcChainPolicy" IS 'What happens when a post-quantum certificate would be issued under a classical CA anywhere up to the root: 0 Off (no check), 1 Warn (issue, warn and audit), 2 Require (refuse)';
