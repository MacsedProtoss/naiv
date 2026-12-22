use crate::client::{percent_encode, NaiClient};
use crate::output::{render_tasks, OutputCtx};
use anyhow::Result;
use clap::Subcommand;
use nai_protocol::api::TaskInfo;

#[derive(Subcommand, Debug)]
pub enum TaskCmd {
    /// List recent and active background tasks (`pull`, `import`, `materialize`, `promote`).
    #[command(visible_alias = "list")]
    Ls,
    /// Inspect status and result of a background task.
    Inspect { task_id: String },
    /// Watch live progress of a background task via SSE until it finishes.
    Watch { task_id: String },
    /// Cancel a queued or running background task.
    Cancel { task_id: String },
}

pub async fn handle(client: &NaiClient, sub: TaskCmd, out: OutputCtx) -> Result<()> {
    match sub {
        TaskCmd::Ls => {
            let tasks: Vec<TaskInfo> = client.get_typed("/v1/tasks").await?;
            render_tasks(out, &tasks)
        }
        TaskCmd::Inspect { task_id } => {
            let url = format!("/v1/tasks/{}", percent_encode(&task_id));
            let info: TaskInfo = client.get_typed(&url).await?;
            if out.is_json() {
                out.print_json(&info)
            } else {
                render_tasks(out, &[info])
            }
        }
        TaskCmd::Watch { task_id } => {
            let info = client
                .wait_for_task(&task_id, crate::progress::progress_enabled(&out))
                .await?;
            if out.is_json() {
                out.print_json(&info)
            } else {
                render_tasks(out, &[info])
            }
        }
        TaskCmd::Cancel { task_id } => {
            let url = format!("/v1/tasks/{}", percent_encode(&task_id));
            let val = client.delete_json(&url).await?;
            if out.quiet {
                out.print_id(&task_id);
                Ok(())
            } else {
                out.print_value(&val)
            }
        }
    }
}
