#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde_json::Value;

/// Single entry point for the UI: `invoke('tl', { cmd, args })`.
/// Runs on a worker thread so large queries never block the window.
#[tauri::command]
async fn tl(cmd: String, args: Value) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || tl_core::api::dispatch(&cmd, &args))
        .await
        .map_err(|e| e.to_string())?
}

/// Relaunches this app with administrator rights (UAC prompt). The current window closes only if the new one started.
#[tauri::command]
async fn restart_as_admin(app: tauri::AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(tl_core::elevate::relaunch_as_admin).await.map_err(|e| e.to_string())??;
    app.exit(0);
    Ok(())
}

fn main() {
    // The analyzer starts this program as a helper to read SRUM databases in isolation; it never opens a window.
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some(tl_core::parsers::srum_reader::CHILD_FLAG) {
        std::process::exit(tl_core::parsers::srum_reader::child_main(&args[2..]));
    }
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![tl, restart_as_admin])
        .run(tauri::generate_context!())
        .expect("error while running TraceLayer");
}
