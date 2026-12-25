-- Drop dead schema left by the source audit (#225).
--
-- `skill_blobs.content` was written but never read (blobs are addressed by
-- their SHA-256, computed in Rust), `task_dependencies` and the
-- `workflow_tasks.parent_task_id` / `branch_id` columns were never
-- referenced by any query, and the task graph they suggest is not planned
-- work. `DROP ... IF EXISTS` keeps fresh and pre-existing databases
-- converging on the same schema.

ALTER TABLE skill_blobs DROP COLUMN IF EXISTS content;
DROP TABLE IF EXISTS task_dependencies;
ALTER TABLE workflow_tasks DROP COLUMN IF EXISTS parent_task_id;
ALTER TABLE workflow_tasks DROP COLUMN IF EXISTS branch_id;
