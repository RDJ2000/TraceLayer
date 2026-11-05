//! Administrator status and "restart as administrator".
//!
//! Elevation is requested through the normal Windows UAC prompt (`Start-Process -Verb RunAs`), so the user always
//! sees and approves it. If they decline, the current app keeps running unchanged.

use std::process::{Command, Stdio};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

fn hidden(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    cmd
}

/// True when this process runs with an elevated (High or System integrity) token.
pub fn is_elevated() -> bool {
    if !cfg!(windows) {
        return false;
    }
    let mut cmd = Command::new("whoami");
    cmd.args(["/groups", "/fo", "csv"]).stdin(Stdio::null()).stderr(Stdio::null());
    match hidden(&mut cmd).output() {
        // S-1-16-12288 = High mandatory level (elevated admin), S-1-16-16384 = System.
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            text.contains("S-1-16-12288") || text.contains("S-1-16-16384")
        }
        Err(_) => false,
    }
}

/// Starts a new elevated copy of this program and returns Ok once it has been launched.
/// Blocks while the UAC prompt is open. Err when the user declines or Windows blocks it; the caller then keeps running.
pub fn relaunch_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find this program: {e}"))?;
    let script = format!(
        "$ErrorActionPreference='Stop'\ntry {{ Start-Process -FilePath {} -Verb RunAs }} catch {{ exit 1 }}\n",
        crate::scan::ps(&exe.to_string_lossy())
    );
    let encoded = crate::scan::encode_command(&script);
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    let status = hidden(&mut cmd).status().map_err(|e| format!("cannot start PowerShell: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("The administrator restart was cancelled or blocked.".into())
    }
}
