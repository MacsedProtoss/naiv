use std::fmt;

/// Error wrapper carrying an explicit process exit code (e.g. `2` for unimplemented placeholders).
#[derive(Debug)]
pub struct ExitCodeError {
    pub code: i32,
    pub message: String,
    pub hint: Option<String>,
}

impl ExitCodeError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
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
