-- Announces every work_items change on the change-notification channel.
--
-- A trigger rather than application code: rows also change from inside the
-- database (sync_work_item_from_run), and a new write path cannot forget it.
-- The payload is the JSON form of factory_core::events::ChangeEvent::WorkItem.
CREATE OR REPLACE FUNCTION notify_work_item_change() RETURNS TRIGGER AS $$
DECLARE
    item work_items%ROWTYPE;
BEGIN
    IF TG_OP = 'DELETE' THEN
        item := OLD;
    ELSE
        item := NEW;
    END IF;
    PERFORM pg_notify(
        'factory_events',
        json_build_object(
            'kind', 'work_item',
            'tenant_id', item.tenant_id,
            'work_item_id', item.id
        )::text
    );
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_work_items_notify_change
    AFTER INSERT OR UPDATE OR DELETE ON work_items
    FOR EACH ROW
    EXECUTE FUNCTION notify_work_item_change();
