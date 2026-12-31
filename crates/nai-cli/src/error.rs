use std::fmt;

/// Error wrapper carrying an explicit process exit code (e.g. `2` for unimplemented placeholders,
/// or passthrough guest command exit codes for `naiv exec` / `naiv run <target> <cmd>`).
#[derive(Debug)]
pub struct ExitCodeError {
    pub code: i32,
    pub message: String,
    pub hint: Option<String>,
    /// When true, `main()` exits with `code` without printing an extra `error:` line to stderr.
    pub silent: bool,
}

impl ExitCodeError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            silent: false,
        }
    }

    pub fn silent(code: i32) -> Self {
        Self {
            code,
            message: String::new(),
            hint: None,
            silent: true,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
}

impl fmt::Display for ExitCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ExitCodeError {}
