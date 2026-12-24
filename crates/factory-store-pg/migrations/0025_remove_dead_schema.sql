-- Issue #225: remove schema that has no runtime readers or writers.
-- Skill bodies and snapshots retain the canonical content. The content column
-- on the deduplication table was never read after insertion.
ALTER TABLE skill_blobs DROP COLUMN IF EXISTS content;

-- Task graph dependencies were never materialized by the current scheduler.
DROP TABLE IF EXISTS task_dependencies;
ALTER TABLE workflow_tasks
    DROP COLUMN IF EXISTS parent_task_id,
    DROP COLUMN IF EXISTS branch_id;
