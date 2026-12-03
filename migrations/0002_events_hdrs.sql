-- Compact header snapshot per logged request, used by tools/replay.mjs to test rule changes against real traffic.
ALTER TABLE events ADD COLUMN hdrs TEXT;
