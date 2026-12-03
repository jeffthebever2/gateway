-- Schema as it existed before migrations were tracked. Every statement is IF NOT EXISTS, so this is a no-op on the live database.
CREATE TABLE IF NOT EXISTS events (ts INTEGER NOT NULL, ip TEXT, country TEXT, asn INTEGER, asorg TEXT, host TEXT, path TEXT, ua TEXT, score INTEGER, action TEXT, reasons TEXT, weight INTEGER DEFAULT 1, city TEXT, region TEXT, region_code TEXT, continent TEXT, latitude REAL, longitude REAL, timezone TEXT, colo TEXT, verified_bot_category TEXT, tls_version TEXT, mitigation_source TEXT, method TEXT, status INTEGER, threat_score INTEGER, automation_score INTEGER, behavior_score INTEGER, confidence INTEGER, fingerprint TEXT, bot_score INTEGER, ja4 TEXT, detection_ids TEXT, verified_bot INTEGER, js_detection_passed INTEGER, bot_tags TEXT);
CREATE INDEX IF NOT EXISTS idx_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_action_ts ON events(action, ts);
CREATE INDEX IF NOT EXISTS idx_ip ON events(ip);
CREATE INDEX IF NOT EXISTS idx_city ON events(city);
CREATE INDEX IF NOT EXISTS idx_colo ON events(colo);
CREATE TABLE IF NOT EXISTS cf_hourly (bucket INTEGER PRIMARY KEY, events INTEGER NOT NULL DEFAULT 0, mitigated INTEGER NOT NULL DEFAULT 0, unique_ips INTEGER NOT NULL DEFAULT 0, top_ips TEXT NOT NULL DEFAULT '[]', top_countries TEXT NOT NULL DEFAULT '[]', top_paths TEXT NOT NULL DEFAULT '[]', actions TEXT NOT NULL DEFAULT '[]', updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS cf_edge_hour_v1 (zone TEXT NOT NULL, bucket INTEGER NOT NULL, events INTEGER NOT NULL, mitigations INTEGER NOT NULL, sampled INTEGER NOT NULL, groups TEXT NOT NULL, observed INTEGER NOT NULL, PRIMARY KEY(zone,bucket)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS cf_edge_hour_source_v1 (zone TEXT PRIMARY KEY NOT NULL, status TEXT NOT NULL, requested_from INTEGER NOT NULL, requested_to INTEGER NOT NULL, observed INTEGER NOT NULL) WITHOUT ROWID;
