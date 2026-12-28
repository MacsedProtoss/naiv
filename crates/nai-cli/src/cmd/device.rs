use super::gui::{self, CameraCmd, GuiCmd};
use crate::client::{percent_encode, NaiClient};
use crate::output::OutputCtx;
use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use tabled::Tabled;

#[derive(Subcommand, Debug)]
pub enum DeviceCmd {
    /// List configured devices without starting the VM.
    Ls { vm_id: String },
    #[command(subcommand)]
    Display(Display),
    #[command(subcommand)]
    Camera(Camera),
}

#[derive(Subcommand, Debug)]
pub enum Display {
    Status {
        vm_id: String,
    },
    Resize {
        vm_id: String,
        #[arg(long)]
        width: Option<u32>,
        #[arg(long)]
        height: Option<u32>,
        #[arg(long)]
        hidpi: Option<bool>,
        #[arg(long, default_value_t = 60)]
        refresh_hz: u32,
    },
}

#[derive(Args, Debug)]
pub struct Port {
    vm_id: String,
    /// Select a USB port (0–7, default 0).
    #[arg(long,value_parser=clap::value_parser!(u8).range(0..8))]
    index: Option<u8>,
}

#[derive(Subcommand, Debug)]
pub enum Camera {
    Status(Port),
    Attach {
        #[command(flatten)]
        port: Port,
        #[arg(long)]
        source: String,
        #[arg(long)]
        label: Option<String>,
    },
    SetLabel {
        #[command(flatten)]
        port: Port,
        label: Option<String>,
    },
    Detach(Port),
}

pub async fn handle(client: &NaiClient, sub: DeviceCmd, out: OutputCtx) -> Result<()> {
    let cmd = match sub {
        DeviceCmd::Ls { vm_id } => {
            let vm = client
                .get_json(&format!("/v1/vms/{}", percent_encode(&vm_id)))
                .await?;
            let devices = vm["record"]["devices"]
                .as_array()
                .context("missing VM devices")?;
            if out.is_json() {
                return out.print_json(devices);
            }
            #[derive(Tabled)]
            struct Row {
                device: String,
                settings: String,
            }
            let rows = devices
                .iter()
                .map(|spec| Row {
                    device: spec["type"].as_str().unwrap_or_default().to_owned(),
                    settings: spec
                        .as_object()
                        .into_iter()
                        .flatten()
                        .filter(|(k, _)| *k != "type")
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join(" "),
                })
                .collect::<Vec<_>>();
            out.print_table(&rows);
            return Ok(());
        }
        DeviceCmd::Display(Display::Status { vm_id }) => GuiCmd::Display {
            vm_id,
            ctrl_sock: None,
        },
        DeviceCmd::Display(Display::Resize {
            vm_id,
            width,
            height,
            hidpi,
            refresh_hz,
        }) => GuiCmd::Resize {
            vm_id,
            width,
            height,
            hidpi,
            refresh_hz,
            ctrl_sock: None,
        },
        DeviceCmd::Camera(cam) => {
            let (port, action) = match cam {
                Camera::Status(p) => (p, CameraCmd::Status),
                Camera::Detach(p) => (p, CameraCmd::Detach),
                Camera::Attach {
                    port,
                    source,
                    label,
                } => (port, CameraCmd::Attach { source, label }),
                Camera::SetLabel { port, label } => (port, CameraCmd::SetLabel { label }),
            };
            GuiCmd::Camera {
                vm_id: port.vm_id,
                index: port.index,
                ctrl_sock: None,
                action,
            }
        }
    };
    gui::handle(client, cmd, out).await
}
