-- V088: the consent cards a pending wallet-confirmed request was shown with.
--
-- The sign-in page builds its capability cards (`custos_core::consent_summary`) from the
-- request's scope plus the permission sets and space declarations it resolved. The wallet's
-- preview carries the same cards, so they are snapshotted here as JSON at creation, the way the
-- client metadata is, and the preview never re-resolves anything. NULL on rows written before
-- this migration; their preview builds the cards from the scope alone.
ALTER TABLE pending_oauth_authorizations ADD COLUMN consent_cards TEXT;
