-- Staff can limit the names an API client may ask for: when a client has prefixes here, every subject alternative
-- name in its orders must be a URI that starts with one of them. Null leaves the client without such a limit.

ALTER TABLE "ApiClients" ADD COLUMN "UriPrefixes" TEXT;

COMMENT ON COLUMN "ApiClients"."UriPrefixes" IS 'The URI prefixes the client may ask for names under, one per line, each an http or https address ending in a slash; null when staff set no such limit';
