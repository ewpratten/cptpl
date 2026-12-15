use console::{Style, style};
use indicatif::{ProgressBar, ProgressStyle};
use std::borrow::Cow;
use std::fmt::Display;
use std::time::Duration;

const SUCCESS: Style = Style::new().green().for_stderr();
const WARNING: Style = Style::new().yellow().for_stderr();
const FAILURE: Style = Style::new().red().bold().for_stderr();

/// A spinner on stderr for a step that may take a while, drawn only when stderr is a terminal and cleared once dropped
pub fn spinner(message: impl Into<Cow<'static, str>>) -> ProgressBar {
    let spinner = ProgressBar::new_spinner()
        .with_style(ProgressStyle::with_template("{spinner:.cyan} {msg}").expect("Spinner template is valid"))
        .with_message(message);
    spinner.enable_steady_tick(Duration::from_millis(80));
    spinner
}

/// Highlight a name, such as a path or host, inside a status line
pub fn emphasis(text: impl Display) -> String {
    style(text).for_stderr().bold().to_string()
}

/// Print a status line marked with a green check
pub fn success(message: impl Display) {
    eprintln!("{} {message}", SUCCESS.apply_to("✔"));
}

/// Print a status line marked with a yellow `!`
pub fn warning(message: impl Display) {
    eprintln!("{} {message}", WARNING.apply_to("!"));
}

/// Print an error with each of its causes on its own line
pub fn failure(error: &anyhow::Error) {
    eprintln!("{} {error}", FAILURE.apply_to("✘"));
    for cause in error.chain().skip(1) {
        eprintln!("  {} {cause}", style("↳").for_stderr().dim());
    }
}
