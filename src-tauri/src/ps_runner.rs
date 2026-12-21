use crate::paths::ensure_ps_scripts_dir;
use serde_json::Value;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait PsExecutor: Send + Sync {
    fn run_ps<'a>(
        &'a self,
        script: &'a str,
        action: &'a str,
        payload: Value,
    ) -> BoxFuture<'a, Result<Value, String>>;

    fn check_is_admin<'a>(&'a self) -> BoxFuture<'a, Result<bool, String>>;

    fn elevate_self<'a>(&'a self) -> BoxFuture<'a, Result<(), String>>;
}

fn resolve_script_file(script: &str, action: &str) -> Result<&'static str, String> {
    let (file, allowed): (&'static str, &[&str]) = match script {
        "audit" => ("audit-offline.ps1", &[""]),
        "snapshot" => ("snapshot.ps1", &["capture", "restore"]),
        "privacy" => ("apply-privacy.ps1", &["applyPreset", "fixItem"]),
        "firewall" => (
            "firewall-shield.ps1",
            &[
                "status",
                "enable",
                "disable",
                "listProcesses",
                "scanExecutables",
                "enableForceProxy",
                "disableForceProxy",
            ],
        ),
        "session" => ("session.ps1", &["isAdmin", "elevate"]),
        _ => return Err("未知操作".to_string()),
    };
    if !allowed.contains(&action) {
        return Err("未知操作".to_string());
    }
    Ok(file)
}

/// Each script writes exactly one compact JSON line. Never take a warning as data.
pub fn parse_ps_output(output: &str) -> Result<Value, String> {
    let mut results = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        let value = trimmed
            .strip_prefix("WOCOW_JSON:")
            .map(|rest| rest.trim_start())
            .unwrap_or(trimmed);
        let looks_json = value.starts_with('{')
            || value.starts_with('[')
            || value == "true"
            || value == "false";
        if !looks_json {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(value) {
            results.push(parsed);
        }
    }
    if results.len() != 1 {
        return Err("PowerShell 返回的数据无效".to_string());
    }
    Ok(results.into_iter().next().unwrap())
}

pub struct WindowsPsExecutor {
    data_dir: PathBuf,
}

impl WindowsPsExecutor {
    pub fn new(data_dir: PathBuf) -> Self {
        Self { data_dir }
    }
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        for _ in 0..3 {
            if std::fs::remove_dir_all(&self.0).is_ok() || !self.0.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl PsExecutor for WindowsPsExecutor {
    fn run_ps<'a>(
        &'a self,
        script: &'a str,
        action: &'a str,
        payload: Value,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            let file = resolve_script_file(script, action)?;
            let scripts_dir = ensure_ps_scripts_dir(&self.data_dir)?;
            let script_path = scripts_dir.join(file);

            let tmp_dir = std::env::temp_dir().join(format!("wocow-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("无法创建临时目录: {e}"))?;
            let _guard = TempDirGuard(tmp_dir.clone());

            let payload_path = tmp_dir.join("payload.json");
            let serialized =
                serde_json::to_vec(&payload).map_err(|e| format!("序列化参数失败: {e}"))?;
            {
                use std::io::Write;
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&payload_path)
                    .map_err(|e| format!("写入参数失败: {e}"))?;
                f.write_all(&serialized)
                    .map_err(|e| format!("写入参数失败: {e}"))?;
            }

            let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            let system32 = PathBuf::from(&system_root).join("System32");
            let ps_exe = system32
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe");

            let mut cmd = Command::new(&ps_exe);
            cmd.current_dir(&system32)
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                ])
                .arg(&script_path);
            if !action.is_empty() {
                cmd.arg("-Action").arg(action);
            }
            cmd.arg("-PayloadPath").arg(&payload_path);
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            #[cfg(windows)]
            cmd.creation_flags(CREATE_NO_WINDOW);

            let timeout_secs = if script == "firewall" { 45 } else { 120 };
            let child = cmd
                .spawn()
                .map_err(|e| format!("启动 PowerShell 失败: {e}"))?;

            let output = match tokio::time::timeout(
                Duration::from_secs(timeout_secs),
                child.wait_with_output(),
            )
            .await
            {
                Ok(Ok(out)) => out,
                Ok(Err(e)) => {
                    return Err(format!(
                        "PowerShell {} 失败 {}",
                        if action.is_empty() { script } else { action },
                        e
                    ));
                }
                Err(_) => {
                    return Err(format!(
                        "PowerShell {} 失败 操作超时",
                        if action.is_empty() { script } else { action }
                    ));
                }
            };

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let first_line: String = stderr
                    .trim()
                    .lines()
                    .next()
                    .unwrap_or("")
                    .chars()
                    .take(300)
                    .collect();
                return Err(format!(
                    "PowerShell {} 失败 {}",
                    if action.is_empty() { script } else { action },
                    first_line
                ));
            }

            let stdout = String::from_utf8_lossy(&output.stdout);
            parse_ps_output(&stdout)
        })
    }

    fn check_is_admin<'a>(&'a self) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            let val = self.run_ps("session", "isAdmin", serde_json::json!({})).await?;
            Ok(val == Value::Bool(true))
        })
    }

    fn elevate_self<'a>(&'a self) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let exe = std::env::current_exe()
                .map_err(|e| format!("无法获取程序路径: {e}"))?
                .to_string_lossy()
                .to_string();
            let cwd = std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .to_string_lossy()
                .to_string();
            let ok = self
                .run_ps(
                    "session",
                    "elevate",
                    serde_json::json!({
                        "exe": exe,
                        "cwd": cwd,
                    }),
                )
                .await?;
            if ok != Value::Bool(true) {
                return Err("提权失败".to_string());
            }
            Ok(())
        })
    }
}
