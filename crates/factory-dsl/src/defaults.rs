/// Built-in default workflow YAML reproducing the 5-step walking-skeleton pipeline:
/// `DraftPlan -> WaitForApproval -> Implement -> Verify -> Publish`.
///
/// Source of truth: `crates/factory-dsl/examples/walking-skeleton.yaml`
/// (symlinked as `examples/walking-skeleton.yaml` at the workspace root).
#[must_use]
pub const fn default_walking_skeleton_yaml() -> &'static str {
    include_str!("../examples/walking-skeleton.yaml")
}
