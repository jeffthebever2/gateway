-- Separate policy decisions, local responses and attempted origin contact.
-- Nullable columns preserve unknown outcomes for historical records.
ALTER TABLE events ADD COLUMN detector_decision TEXT;
ALTER TABLE events ADD COLUMN delivery TEXT;
ALTER TABLE events ADD COLUMN origin_contacted INTEGER;
ALTER TABLE events ADD COLUMN suspicious INTEGER;
ALTER TABLE events ADD COLUMN coverage_code TEXT;
ALTER TABLE events ADD COLUMN policy_version TEXT;
ALTER TABLE events ADD COLUMN ray_id TEXT;
