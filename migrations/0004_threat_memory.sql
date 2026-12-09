-- Persistent threat memory. Observe-only: nothing here is read by request scoring or enforcement.
CREATE TABLE IF NOT EXISTS tm_campaigns (id TEXT PRIMARY KEY NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, episodes INTEGER NOT NULL, requests INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_tm_campaigns_last ON tm_campaigns(last_seen);
-- Evidence used to recognise a returning campaign: source IPs, networks, client fingerprints, device keys and paths.
CREATE TABLE IF NOT EXISTS tm_indicators (campaign_id TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, hits INTEGER NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY(campaign_id,kind,value)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_tm_indicators_value ON tm_indicators(kind,value);
CREATE INDEX IF NOT EXISTS idx_tm_indicators_expires ON tm_indicators(expires_at);
-- Progression: when each campaign used each technique on each protected site, and what happened.
CREATE TABLE IF NOT EXISTS tm_stages (campaign_id TEXT NOT NULL, host TEXT NOT NULL, type TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, requests INTEGER NOT NULL, blocked INTEGER NOT NULL, challenged INTEGER NOT NULL, origin_contacted INTEGER NOT NULL, PRIMARY KEY(campaign_id,host,type)) WITHOUT ROWID;
-- Position in the events table that has already been absorbed.
CREATE TABLE IF NOT EXISTS tm_state (key TEXT PRIMARY KEY NOT NULL, value INTEGER NOT NULL) WITHOUT ROWID;
