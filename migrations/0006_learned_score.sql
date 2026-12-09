-- Learned bot score (watch-only). Anonymous counts only; ls_seen holds keyed hashes for at most two days.
CREATE TABLE IF NOT EXISTS ls_counts (token TEXT NOT NULL, label INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY(token,label)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ls_seen (key TEXT PRIMARY KEY NOT NULL, label INTEGER NOT NULL, day INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_ls_seen_day ON ls_seen(day,label);
