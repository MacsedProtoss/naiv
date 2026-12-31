use anyhow::Result;
use clap::{Args, Command};
use clap_complete::{generate, Shell};

#[derive(Args, Debug)]
pub struct CompletionArgs {
    /// Target shell (`bash`, `zsh`, `fish`).
    #[arg(value_enum)]
    pub shell: Shell,
}

pub fn handle(args: CompletionArgs, cmd: &mut Command) -> Result<()> {
    let mut stdout = std::io::stdout();
    generate(args.shell, cmd, env!("CARGO_BIN_NAME"), &mut stdout);
    Ok(())
}
