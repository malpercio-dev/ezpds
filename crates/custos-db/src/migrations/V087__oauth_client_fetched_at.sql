-- V087: when a URL client_id's cached metadata document was last fetched.
--
-- The row caches a document the client controls, and clients change it: a public client
-- that becomes confidential (`token_endpoint_auth_method` none -> private_key_jwt) or
-- rotates its inline `jwks` must not be held to the copy cached at its first sign-in.
-- `fetched_at` lets the resolver re-fetch a copy past its TTL. NULL means pinned: seeded
-- rows (the identity wallet's clients, test fixtures) are never re-fetched.
ALTER TABLE oauth_clients ADD COLUMN fetched_at TEXT;

-- Every URL client_id row already here was fetched, except the seeded canonical wallet
-- client (V042), which stays pinned. Backdating to created_at makes them stale at once,
-- so the first request after upgrade re-fetches them.
UPDATE oauth_clients
SET fetched_at = created_at
WHERE (client_id LIKE 'https://%' OR client_id LIKE 'http://%')
  AND client_id != 'https://identitywallet.obsign.org/oauth/client-metadata.json';
