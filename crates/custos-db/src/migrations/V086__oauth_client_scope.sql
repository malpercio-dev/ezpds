-- V086: the scope string as the client sent it.
--
-- The grant is stored and enforced in canonical form (`scope`, `granted_scope`). The token
-- response answers in the client's own spelling, so the string the client pushed at PAR rides
-- with the flow: the pending consent request, the authorization code, and every refresh token of
-- the family. NULL on rows written before this migration, which answer in canonical form.
ALTER TABLE pending_oauth_authorizations ADD COLUMN client_scope TEXT;
ALTER TABLE oauth_authorization_codes ADD COLUMN client_scope TEXT;
ALTER TABLE oauth_tokens ADD COLUMN client_scope TEXT;
