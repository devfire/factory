-- Every run, work item, intake rule, and schedule names its workflow
-- explicitly; repositories carry no default workflow.

UPDATE work_items wi
SET workflow_id = wr.workflow_id
FROM workflow_runs wr
WHERE wr.tenant_id = wi.tenant_id
  AND wr.id = wi.run_id
  AND wi.workflow_id IS NULL
  AND wr.workflow_id IS NOT NULL;

UPDATE work_items wi
SET workflow_id = r.default_workflow_id
FROM repositories r
WHERE r.tenant_id = wi.tenant_id
  AND r.id = wi.repository_id
  AND wi.workflow_id IS NULL
  AND r.default_workflow_id IS NOT NULL;

UPDATE schedules s
SET workflow_id = r.default_workflow_id
FROM repositories r
WHERE r.tenant_id = s.tenant_id
  AND r.id = s.repository_id
  AND s.workflow_id IS NULL
  AND r.default_workflow_id IS NOT NULL;

UPDATE intake_rules ir
SET workflow_id = r.default_workflow_id
FROM repositories r
WHERE r.tenant_id = ir.tenant_id
  AND r.id = ir.repository_id
  AND ir.workflow_id IS NULL
  AND r.default_workflow_id IS NOT NULL;

-- Drop any legacy unresolvable rows that lacked both an explicit workflow and
-- a repository default so NOT NULL constraints apply cleanly.
UPDATE workflow_runs wr
SET work_item_id = NULL
FROM work_items wi
WHERE wr.tenant_id = wi.tenant_id
  AND wr.work_item_id = wi.id
  AND wi.workflow_id IS NULL;

DELETE FROM work_items WHERE workflow_id IS NULL;

UPDATE work_items wi
SET schedule_id = NULL
FROM schedules s
WHERE wi.tenant_id = s.tenant_id
  AND wi.schedule_id = s.id
  AND s.workflow_id IS NULL;

DELETE FROM schedules WHERE workflow_id IS NULL;

UPDATE work_items wi
SET rule_id = NULL
FROM intake_rules ir
WHERE wi.tenant_id = ir.tenant_id
  AND wi.rule_id = ir.id
  AND ir.workflow_id IS NULL;

DELETE FROM intake_rules WHERE workflow_id IS NULL;

ALTER TABLE repositories DROP COLUMN default_workflow_id;
ALTER TABLE schedules ALTER COLUMN workflow_id SET NOT NULL;
ALTER TABLE intake_rules ALTER COLUMN workflow_id SET NOT NULL;
ALTER TABLE work_items ALTER COLUMN workflow_id SET NOT NULL;
