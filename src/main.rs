use clap::Parser;
use farfield::cli::{self, Cli, Cmd};

fn main() {
    let cli = Cli::parse();
    // SEC-1: the TUI and CLI never run as root.
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 && !cli.i_know {
        eprintln!("farfield does not run as root. The privileged parts live in the helper (Farfield Shield on macOS, farfieldd on Linux): see `farfield doctor`. Pass --i-know for diagnostics only.");
        std::process::exit(cli::STATUS_ERROR);
    }
    let code = match &cli.cmd {
        Some(cmd) => match cli::run(&cli, cmd) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("farfield: {e:#}");
                if matches!(cmd, Cmd::Status { .. }) {
                    cli::STATUS_ERROR
                } else {
                    1
                }
            }
        },
        None => match farfield::tui::run(&cli, cli.demo) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("farfield: {e:#}");
                1
            }
        },
    };
    std::process::exit(code);
}
