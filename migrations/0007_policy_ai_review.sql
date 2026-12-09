-- Every adaptive enforcement candidate needs a recorded Jeff AI review before it can enter shadow or go live.
ALTER TABLE it_policies ADD COLUMN ai_review TEXT NOT NULL DEFAULT 'pending';
ALTER TABLE it_policies ADD COLUMN ai_reviewed_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE it_policies ADD COLUMN ai_review_detail TEXT NOT NULL DEFAULT '';
