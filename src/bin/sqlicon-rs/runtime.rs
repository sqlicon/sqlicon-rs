//! Shell state shared by the REPL, scripts and dot commands.

use crate::interrupt::Interrupts;
use crate::render::OutputMode;
use sqlicon_rs::ConnectParams;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};

pub(crate) struct ShellRuntime {
    pub(crate) mode: OutputMode,
    pub(crate) headers: bool,
    pub(crate) bail_on_error: bool,
    pub(crate) timer_on: bool,
    pub(crate) null_value: String,
    /// `.output FILE`: opened (and truncated) once by the command, then appended to by
    /// every statement until `.output stdout`, as in libsqli.
    pub(crate) output: Option<(String, fs::File)>,
    /// `.once FILE`: used by the next statement whose query succeeds.
    pub(crate) once_path: Option<String>,
    pub(crate) width_overrides: Vec<usize>,
    pub(crate) read_depth: usize,
    pub(crate) conn_profile: Option<String>,
    /// Set by [`dot_error!`] while a dot command runs, so it counts as failed for bail and
    /// the exit code.
    pub(crate) dot_failed: bool,
    /// Ctrl+C state.
    pub(crate) interrupts: Interrupts,
    /// Parameters to reconnect with after an interrupt discarded the connection (REPL).
    pub(crate) reconnect: Option<ConnectParams>,
}

impl Default for ShellRuntime {
    fn default() -> Self {
        Self {
            mode: OutputMode::Aligned,
            headers: true,
            bail_on_error: false,
            timer_on: false,
            null_value: "NULL".into(),
            output: None,
            once_path: None,
            width_overrides: Vec::new(),
            read_depth: 0,
            conn_profile: None,
            dot_failed: false,
            interrupts: Interrupts::default(),
            reconnect: None,
        }
    }
}

impl ShellRuntime {
    /// Returns the destination for the next output: a pending `.once` file (truncated,
    /// consumed here), else the `.output` file, else stdout. Statements call this only after
    /// their query succeeded, so a failing statement leaves `.once` pending.
    pub(crate) fn get_writer(&mut self) -> Result<Box<dyn Write>, io::Error> {
        if let Some(path) = self.once_path.take() {
            let file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(path)?;
            Ok(Box::new(file))
        } else if let Some((_, file)) = &self.output {
            Ok(Box::new(file.try_clone()?))
        } else {
            Ok(Box::new(io::stdout()))
        }
    }
}
