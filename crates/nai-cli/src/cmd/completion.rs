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
    generate(args.shell, cmd, "nai", &mut stdout);
    // clap_complete 4.6 skips Fish options below the second subcommand level.
    if matches!(args.shell, Shell::Fish) {
        use std::io::Write;
        writeln!(
            stdout,
            r#"complete -c nai -n "__fish_nai_using_subcommand gui; and __fish_seen_subcommand_from input; and __fish_seen_subcommand_from click move" -l space -r -f -a "pixels normalized""#
        )?;
    }
    Ok(())
}
