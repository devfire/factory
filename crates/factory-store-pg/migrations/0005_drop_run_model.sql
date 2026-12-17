-- Drop the never-executed run-level model override (#35).
--
-- `WorkflowRun::model` / `CreateRunRequest::model` were accepted, persisted,
-- and echoed back by the API but never influenced execution: the effective
-- model is the per-state `omp_yolo.model` in the workflow DSL. The fields are
-- removed from the domain/API/CLI surface; dropping the column completes the
-- removal. `DROP COLUMN IF EXISTS` keeps fresh and pre-existing databases
-- converging on the same schema.

ALTER TABLE workflow_runs DROP COLUMN IF EXISTS model;
