//! `OpenAPI` route registration for work intake (`/v1/work-items*`,
//! `/v1/intake-rules*`, `/v1/schedules*`, and a later phase's
//! `/v1/intake-sources*`), keeping `lib.rs` concise.

use axum::Router;
use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::ApiState;
use crate::handlers::{intake_rules, resource_streams, schedules, streams, work_items};
use crate::openapi::ApiDoc;

/// Builds the authenticated `/v1` intake router and its `OpenAPI` fragment.
pub(crate) fn router() -> (Router<ApiState>, utoipa::openapi::OpenApi) {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(
            work_items::create_work_item,
            work_items::list_work_items
        ))
        .routes(routes!(
            work_items::get_work_item,
            work_items::update_work_item
        ))
        .routes(routes!(streams::stream_work_items))
        .routes(routes!(streams::stream_work_item))
        .routes(routes!(work_items::cancel_work_item))
        .routes(routes!(work_items::retry_work_item))
        .routes(routes!(
            intake_rules::create_intake_rule,
            intake_rules::list_intake_rules
        ))
        .routes(routes!(
            intake_rules::get_intake_rule,
            intake_rules::update_intake_rule,
            intake_rules::delete_intake_rule
        ))
        .routes(routes!(
            schedules::create_schedule,
            schedules::list_schedules
        ))
        .routes(routes!(resource_streams::stream_schedules))
        .routes(routes!(
            schedules::get_schedule,
            schedules::update_schedule,
            schedules::delete_schedule
        ))
        .split_for_parts()
}
