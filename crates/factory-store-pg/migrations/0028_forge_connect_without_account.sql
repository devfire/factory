-- Connecting discovers the installations the person administers, so a pending
-- connect no longer names an account.
ALTER TABLE forge_connect_requests DROP COLUMN account;
