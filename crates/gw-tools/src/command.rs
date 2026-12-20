use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{ChildStdin, Command};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::files::{truncate_utf8_bytes, FileToolOutput};
use crate::path_utils::{path_to_file_uri, resolve_cwd, resolve_under_cwd};

pub const DEFAULT_HOLD_MS: u64 = 45_000;
pub const MAX_TOOL_OUTPUT_BYTES: usize = 10_240;
pub const TAIL_PREVIEW_BYTES: usize = 1_000;
pub const MAX_IN_MEMORY_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
const DRAIN_TIMEOUT_AFTER_EXIT: Duration = Duration::from_secs(2);
const COMPLETED_TASK_TTL: Duration = Duration::from_secs(30 * 60);
const MAX_COMPLETED_TASKS_PER_SESSION: usize = 32;
pub const DEFAULT_SESSION_IDLE_TTL_MS: u64 = 30 * 60 * 1_000;
#[cfg(test)]
const SESSION_IDLE_TTL: Duration = Duration::from_millis(DEFAULT_SESSION_IDLE_TTL_MS);
const MAX_SESSIONS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskStatus {
    Running,
    Done,
    Canceled,
}

impl TaskStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            TaskStatus::Running => "RUNNING",
            TaskStatus::Done => "DONE",
            TaskStatus::Canceled => "CANCELED",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SessionNotice {
    pub ts: String,
    pub sender: String,
    pub text: String,
    pub delivered: bool,
}

struct TaskRuntimeState {
    status: TaskStatus,
    exit_code: i32,
    killed_by_user: bool,
    backgrounded: bool,
    full_result_delivered: bool,
    output_buf: Vec<u8>,
    last_progress: Instant,
    completed_at: Option<Instant>,
    pid: Option<u32>,
}

struct ManagedTask {
    task_id: String,
    step_index: usize,
    command_line: String,
    tool_summary: String,
    is_daemon: bool,
    start_time_utc: String,
    started_at: Instant,
    log_uri: String,
    step_output_path: PathBuf,
    runtime: Mutex<TaskRuntimeState>,
    stdin: tokio::sync::Mutex<Option<ChildStdin>>,
    notify_done: Notify,
}

struct SessionInner {
    session_uuid: String,
    step_counter: isize,
    tasks_by_step: HashMap<usize, Arc<ManagedTask>>,
    notices: Vec<SessionNotice>,
    last_used: Instant,
}

struct SessionEntry {
    inner: Mutex<SessionInner>,
}

impl SessionEntry {
    fn new() -> Self {
        Self {
            inner: Mutex::new(SessionInner {
                session_uuid: Uuid::new_v4().to_string(),
                step_counter: -2,
                tasks_by_step: HashMap::new(),
                notices: Vec::new(),
                last_used: Instant::now(),
            }),
        }
    }

    fn touch(&self) {
        self.inner.lock().unwrap().last_used = Instant::now();
    }

    fn last_used_and_has_running(&self) -> (Instant, bool) {
        let guard = self.inner.lock().unwrap();
        let has_running = guard
            .tasks_by_step
            .values()
            .any(|t| t.runtime.lock().unwrap().status == TaskStatus::Running);
        (guard.last_used, has_running)
    }

    fn next_step(&self) -> (String, usize) {
        let mut guard = self.inner.lock().unwrap();
        guard.step_counter += 4;
        let step = guard.step_counter as usize;
        (guard.session_uuid.clone(), step)
    }

    fn current_step_count(&self) -> usize {
        let guard = self.inner.lock().unwrap();
        (guard.step_counter + 2).max(1) as usize
    }

    fn session_uuid(&self) -> String {
        self.inner.lock().unwrap().session_uuid.clone()
    }

    fn push_notice(&self, notice: SessionNotice) {
        self.inner.lock().unwrap().notices.push(notice);
    }

    fn mark_notice_delivered(&self, sender: &str) {
        let mut guard = self.inner.lock().unwrap();
        for n in &mut guard.notices {
            if n.sender == sender {
                n.delivered = true;
            }
        }
    }

    fn take_fresh_notices(&self, exclude_task_id: Option<&str>) -> String {
        let mut guard = self.inner.lock().unwrap();
        let mut rendered = Vec::new();
        for n in &mut guard.notices {
            if !n.delivered {
                n.delivered = true;
                if exclude_task_id != Some(n.sender.as_str()) {
                    rendered.push(format!("[Notice {}] {}", n.ts, n.text));
                }
            }
        }
        if rendered.is_empty() {
            String::new()
        } else {
            format!("\n\n{}", rendered.join("\n\n"))
        }
    }

    fn kill_all_running(&self) {
        let tasks: Vec<Arc<ManagedTask>> = {
            let guard = self.inner.lock().unwrap();
            guard.tasks_by_step.values().cloned().collect()
        };
        for task in tasks {
            let pid = {
                let mut rt = task.runtime.lock().unwrap();
                if rt.status != TaskStatus::Running {
                    continue;
                }
                rt.killed_by_user = true;
                rt.status = TaskStatus::Canceled;
                rt.pid
            };
            if let Some(p) = pid {
                kill_process_group(p);
            }
            if let Ok(mut stdin_guard) = task.stdin.try_lock() {
                let _ = stdin_guard.take();
            }
            task.notify_done.notify_waiters();
        }
    }

    fn evict_completed_tasks(&self) {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap();
        let mut completed: Vec<(usize, Instant)> = Vec::new();
        for (&step, task) in &guard.tasks_by_step {
            let rt = task.runtime.lock().unwrap();
            if rt.status != TaskStatus::Running {
                let finished_at = rt.completed_at.unwrap_or(now);
                completed.push((step, finished_at));
            }
        }
        // Drop entries past TTL
        let mut survivors: Vec<(usize, Instant)> = Vec::new();
        for (step, finished_at) in completed {
            if now.duration_since(finished_at) > COMPLETED_TASK_TTL {
                guard.tasks_by_step.remove(&step);
            } else {
                survivors.push((step, finished_at));
            }
        }
        // Enforce bounded cap on remaining completed/canceled tasks
        if survivors.len() > MAX_COMPLETED_TASKS_PER_SESSION {
            survivors.sort_by_key(|&(step, finished_at)| (finished_at, step));
            let to_evict = survivors.len() - MAX_COMPLETED_TASKS_PER_SESSION;
            for (step, _) in survivors.into_iter().take(to_evict) {
                guard.tasks_by_step.remove(&step);
            }
        }
    }
}

/// Manages local command execution, foreground-to-background task transitions,
/// per-session task registries, and completion notices.
pub struct CommandManager {
    state_root: PathBuf,
    default_workspace: PathBuf,
    hold_ms: u64,
    session_idle_ttl: Duration,
    sessions: Mutex<HashMap<String, Arc<SessionEntry>>>,
}

impl CommandManager {
    pub fn new(state_root: PathBuf, default_workspace: PathBuf, hold_ms: u64) -> Self {
        Self::with_session_ttl(
            state_root,
            default_workspace,
            hold_ms,
            Duration::from_millis(DEFAULT_SESSION_IDLE_TTL_MS),
        )
    }

    pub fn with_session_ttl(
        state_root: PathBuf,
        default_workspace: PathBuf,
        hold_ms: u64,
        session_idle_ttl: Duration,
    ) -> Self {
        let _ = fs::create_dir_all(&state_root);
        let _ = fs::create_dir_all(&default_workspace);
        Self {
            state_root,
            default_workspace,
            hold_ms,
            session_idle_ttl,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub fn hold_ms(&self) -> u64 {
        self.hold_ms
    }

    pub fn active_session_count(&self) -> usize {
        let mut guard = self.sessions.lock().unwrap();
        Self::evict_idle_sessions_locked(&mut guard, None, self.session_idle_ttl);
        guard.len()
    }

    pub fn evict_idle_sessions(&self) -> usize {
        let mut guard = self.sessions.lock().unwrap();
        let before = guard.len();
        Self::evict_idle_sessions_locked(&mut guard, None, self.session_idle_ttl);
        before.saturating_sub(guard.len())
    }

    fn evict_idle_sessions_locked(
        sessions: &mut HashMap<String, Arc<SessionEntry>>,
        current_key: Option<&str>,
        session_idle_ttl: Duration,
    ) {
        let now = Instant::now();
        let mut idle_candidates: Vec<(String, Instant)> = Vec::new();
        for (key, entry) in sessions.iter() {
            if current_key == Some(key.as_str()) {
                continue;
            }
            let (last_used, has_running) = entry.last_used_and_has_running();
            if !has_running {
                idle_candidates.push((key.clone(), last_used));
            }
        }
        let mut survivors: Vec<(String, Instant)> = Vec::new();
        for (key, last_used) in idle_candidates {
            if now.duration_since(last_used) > session_idle_ttl {
                sessions.remove(&key);
            } else {
                survivors.push((key, last_used));
            }
        }
        if sessions.len() > MAX_SESSIONS {
            survivors.sort_by_key(|(_, last_used)| *last_used);
            let to_evict = sessions.len() - MAX_SESSIONS;
            for (key, _) in survivors.into_iter().take(to_evict) {
                sessions.remove(&key);
            }
        }
    }

    fn get_or_create_session(&self, mcp_session_id: &str) -> Arc<SessionEntry> {
        let mut guard = self.sessions.lock().unwrap();
        let entry = guard
            .entry(mcp_session_id.to_string())
            .or_insert_with(|| Arc::new(SessionEntry::new()))
            .clone();
        entry.touch();
        Self::evict_idle_sessions_locked(&mut guard, Some(mcp_session_id), self.session_idle_ttl);
        entry
    }

    pub fn drop_session(&self, mcp_session_id: &str) {
        let removed = self.sessions.lock().unwrap().remove(mcp_session_id);
        if let Some(session) = removed {
            session.kill_all_running();
        }
    }

    pub fn take_fresh_notices(&self, mcp_session_id: &str, exclude_task_id: Option<&str>) -> String {
        let session = {
            let guard = self.sessions.lock().unwrap();
            guard.get(mcp_session_id).cloned()
        };
        match session {
            Some(s) => s.take_fresh_notices(exclude_task_id),
            None => String::new(),
        }
    }

    /// Executes `run_command` with up to `hold_ms` (default 45s) foreground hold,
    /// transitioning long-running processes to a background task returning its `TaskId`.
    pub async fn execute_run_command(
        &self,
        mcp_session_id: &str,
        args: &Value,
    ) -> Result<FileToolOutput, String> {
        let command_line = args
            .get("CommandLine")
            .and_then(Value::as_str)
            .unwrap_or("");
        if command_line.is_empty() {
            return Err("run_command: CommandLine is required".to_string());
        }
        let tool_summary = args
            .get("toolSummary")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let is_daemon = args.get("IsDaemon").and_then(Value::as_bool).unwrap_or(false);
        let wait_ms_raw = match args.get("WaitMsBeforeAsync") {
            Some(v) => v
                .as_u64()
                .ok_or_else(|| "run_command: WaitMsBeforeAsync must be a non-negative integer".to_string())?,
            None => 5_000,
        };
        let notification_sec = match args.get("NotificationTimeoutSeconds") {
            None | Some(Value::Null) => 0,
            Some(v) => v.as_u64().ok_or_else(|| {
                "run_command: NotificationTimeoutSeconds must be a non-negative integer".to_string()
            })?,
        };

        let clamped_wait = wait_ms_raw.clamp(500, 10_000);
        let wants_server_hold = !is_daemon && wait_ms_raw > 500;
        let effective_wait_ms = if wants_server_hold {
            clamped_wait.max(self.hold_ms)
        } else {
            clamped_wait
        };

        let session = self.get_or_create_session(mcp_session_id);
        let (session_uuid, step_index) = session.next_step();
        let task_id = format!("{session_uuid}/task-{step_index}");

        let tasks_dir = self
            .state_root
            .join("brain")
            .join(&session_uuid)
            .join(".system_generated")
            .join("tasks");
        let step_output_path = self
            .state_root
            .join("brain")
            .join(&session_uuid)
            .join(".system_generated")
            .join("steps")
            .join(step_index.to_string())
            .join("output.txt");
        fs::create_dir_all(&tasks_dir)
            .map_err(|e| format!("failed to create tasks dir: {e}"))?;

        let log_path = tasks_dir.join(format!("task-{step_index}.log"));
        let log_file = Arc::new(Mutex::new(
            File::create(&log_path).map_err(|e| format!("failed to create task log: {e}"))?,
        ));
        let log_uri = path_to_file_uri(&log_path);

        let shell = if Path::new("/bin/zsh").exists() {
            "/bin/zsh"
        } else {
            "/bin/sh"
        };

        let mut cmd = Command::new(shell);
        cmd.arg("-c")
            .arg(command_line)
            .current_dir(&self.default_workspace)
            .env("PWD", &self.default_workspace)
            .env("TERM", "dumb")
            .env("COLUMNS", "80")
            .env("LINES", "24")
            .env("PAGER", "cat")
            .env("GIT_PAGER", "cat")
            .env("JJ_PAGER", "cat")
            .env("GIT_EDITOR", "false")
            .env("HGEDITOR", "false")
            .env("JJ_EDITOR", "false")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("run_command: failed to spawn shell: {e}"))?;

        let pid = child.id();
        let child_stdin = child.stdin.take();
        let child_stdout = child.stdout.take();
        let child_stderr = child.stderr.take();

        let task = Arc::new(ManagedTask {
            task_id: task_id.clone(),
            step_index,
            command_line: command_line.to_string(),
            tool_summary,
            is_daemon,
            start_time_utc: format_utc_timestamp(),
            started_at: Instant::now(),
            log_uri: log_uri.clone(),
            step_output_path: step_output_path.clone(),
            runtime: Mutex::new(TaskRuntimeState {
                status: TaskStatus::Running,
                exit_code: 0,
                killed_by_user: false,
                backgrounded: false,
                full_result_delivered: false,
                output_buf: Vec::new(),
                last_progress: Instant::now(),
                completed_at: None,
                pid,
            }),
            stdin: tokio::sync::Mutex::new(child_stdin),
            notify_done: Notify::new(),
        });

        // Spawn stdout & stderr readers
        let stdout_handle = child_stdout.map(|out| {
            let t = task.clone();
            let lf = log_file.clone();
            tokio::spawn(async move { drain_stream(out, t, lf).await })
        });
        let stderr_handle = child_stderr.map(|err| {
            let t = task.clone();
            let lf = log_file.clone();
            tokio::spawn(async move { drain_stream(err, t, lf).await })
        });

        // Spawn process waiter
        let waiter_task = task.clone();
        let waiter_session = session.clone();
        tokio::spawn(async move {
            let status_res = child.wait().await;
            // Close child stdin immediately so pipe FDs are never retained after exit.
            let _ = waiter_task.stdin.lock().await.take();
            if let Some(mut h) = stdout_handle {
                let abort = h.abort_handle();
                if tokio::time::timeout(DRAIN_TIMEOUT_AFTER_EXIT, &mut h)
                    .await
                    .is_err()
                {
                    abort.abort();
                }
            }
            if let Some(mut h) = stderr_handle {
                let abort = h.abort_handle();
                if tokio::time::timeout(DRAIN_TIMEOUT_AFTER_EXIT, &mut h)
                    .await
                    .is_err()
                {
                    abort.abort();
                }
            }

            let (final_status, exit_code, was_bg, clean_output) = {
                let mut rt = waiter_task.runtime.lock().unwrap();
                let (code, sig) = match status_res {
                    Ok(st) => {
                        #[cfg(unix)]
                        let signal = {
                            use std::os::unix::process::ExitStatusExt;
                            st.signal()
                        };
                        #[cfg(not(unix))]
                        let signal: Option<i32> = None;

                        if let Some(c) = st.code() {
                            (c, signal)
                        } else if let Some(s) = signal {
                            (128 + s, Some(s))
                        } else {
                            (1, None)
                        }
                    }
                    Err(_) => (1, None),
                };

                rt.exit_code = code;
                if rt.killed_by_user || matches!(sig, Some(2) | Some(15)) {
                    rt.status = TaskStatus::Canceled;
                } else {
                    rt.status = TaskStatus::Done;
                }
                rt.completed_at = Some(Instant::now());
                let out_str = String::from_utf8_lossy(&rt.output_buf).into_owned();
                (rt.status, rt.exit_code, rt.backgrounded, out_str)
            };

            waiter_session.evict_completed_tasks();

            if was_bg && !waiter_task.is_daemon {
                let ts = format_utc_timestamp();
                let text = if final_status == TaskStatus::Canceled {
                    format!(
                        "Task id \"{}\" was canceled with result:\nTool execution was canceled\nLog: {}",
                        waiter_task.task_id, waiter_task.log_uri
                    )
                } else {
                    let body = format_completed_body(exit_code, &clean_output);
                    let truncated =
                        truncate_and_persist_output(&body, &waiter_task.step_output_path);
                    let dur = format_go_duration(waiter_task.started_at.elapsed());
                    format!(
                        "Task id \"{}\" finished with result:\nDuration: {dur}\n{truncated}\nLog: {}",
                        waiter_task.task_id, waiter_task.log_uri
                    )
                };
                waiter_session.push_notice(SessionNotice {
                    ts,
                    sender: waiter_task.task_id.clone(),
                    text,
                    delivered: false,
                });
            }

            waiter_task.notify_done.notify_waiters();
        });

        // Wait up to effective_wait_ms
        let finished = wait_for_task(&task, Duration::from_millis(effective_wait_ms)).await;
        if finished {
            let (status, exit_code, clean_out) = {
                let rt = task.runtime.lock().unwrap();
                (
                    rt.status,
                    rt.exit_code,
                    String::from_utf8_lossy(&rt.output_buf).into_owned(),
                )
            };
            if status == TaskStatus::Canceled {
                return Ok(FileToolOutput::err("Tool execution was canceled"));
            }
            let body = format_completed_body(exit_code, &clean_out);
            let truncated = truncate_and_persist_output(&body, &step_output_path);
            return Ok(FileToolOutput::ok(truncated));
        }

        // Transition to background
        {
            let mut rt = task.runtime.lock().unwrap();
            rt.backgrounded = true;
        }
        {
            let mut guard = session.inner.lock().unwrap();
            guard.tasks_by_step.insert(step_index, task.clone());
        }
        session.evict_completed_tasks();

        if notification_sec > 0 {
            let nt = task.clone();
            let ns = session.clone();
            let cmd_copy = command_line.to_string();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(notification_sec)).await;
                let still_running = nt.runtime.lock().unwrap().status == TaskStatus::Running;
                if still_running {
                    ns.push_notice(SessionNotice {
                        ts: format_utc_timestamp(),
                        sender: nt.task_id.clone(),
                        text: format!(
                            "Background command is still running after {notification_sec}s: {cmd_copy}"
                        ),
                        delivered: false,
                    });
                }
            });
        }

        let preview = {
            let rt = task.runtime.lock().unwrap();
            build_tail_log_preview(&rt.output_buf)
        };
        let mut out = format!(
            "Tool is running as a background task with task id: {}\nTask logs are available at: {}",
            task.task_id, task.log_uri
        );
        if !preview.is_empty() {
            out.push_str(&format!("\nLog output:\n{preview}"));
        }
        if wants_server_hold {
            let hold_sec = (self.hold_ms + 500) / 1_000;
            out.push_str(&format!(
                "\n\n[Server held {hold_sec}s; task is still running. Call manage_task with Action \"status\" and TaskId \"{}\" to wait up to another {hold_sec}s.]",
                task.task_id
            ));
        }

        Ok(FileToolOutput::ok(out))
    }

    /// Executes `manage_task` (`list`, `status`, `send_input`, `kill`).
    pub async fn execute_manage_task(
        &self,
        mcp_session_id: &str,
        args: &Value,
    ) -> Result<(FileToolOutput, Option<String>), String> {
        let action = args.get("Action").and_then(Value::as_str).unwrap_or("");
        let session = self.get_or_create_session(mcp_session_id);

        if action == "list" {
            let mut running: Vec<Arc<ManagedTask>> = {
                let guard = session.inner.lock().unwrap();
                guard
                    .tasks_by_step
                    .values()
                    .filter(|t| t.runtime.lock().unwrap().status == TaskStatus::Running)
                    .cloned()
                    .collect()
            };
            running.sort_by_key(|t| t.step_index);
            if running.is_empty() {
                return Ok((
                    FileToolOutput::ok("No background tasks are currently running."),
                    None,
                ));
            }
            let items: Vec<Value> = running
                .iter()
                .map(|t| {
                    let mut obj = json!({
                        "taskId": t.task_id,
                        "toolName": "run_command",
                        "toolSummary": t.tool_summary,
                        "description": t.command_line,
                        "startTime": t.start_time_utc,
                        "logUri": t.log_uri,
                    });
                    if t.is_daemon {
                        obj.as_object_mut()
                            .unwrap()
                            .insert("isDaemon".to_string(), Value::Bool(true));
                    }
                    obj
                })
                .collect();
            let text = format!(
                "You have {} background task(s) currently running:\n{}",
                running.len(),
                serde_json::to_string(&items).unwrap_or_else(|_| "[]".to_string())
            );
            return Ok((FileToolOutput::ok(text), None));
        }

        let raw_task_id = args.get("TaskId").and_then(Value::as_str).unwrap_or("");
        let (resolved_id, step_index) = parse_task_id_for_session(raw_task_id, &session)?;
        let total_steps = session.current_step_count();
        let record = {
            let guard = session.inner.lock().unwrap();
            guard.tasks_by_step.get(&step_index).cloned()
        };

        match action {
            "status" => {
                let Some(task) = record else {
                    if step_index > total_steps {
                        return Err(format!(
                            "task \"{resolved_id}\" refers to a non-existent step index {step_index} (total steps: {total_steps})"
                        ));
                    }
                    return Ok((
                        FileToolOutput::ok(format!("Task: {resolved_id}\nStatus: DONE\n")),
                        None,
                    ));
                };

                if self.hold_ms > 0 {
                    let _ = wait_for_task(&task, Duration::from_millis(self.hold_ms)).await;
                }

                // First time observing DONE: deliver full result
                let first_done_payload = {
                    let mut rt = task.runtime.lock().unwrap();
                    if rt.status == TaskStatus::Done && !rt.full_result_delivered {
                        rt.full_result_delivered = true;
                        Some((
                            rt.exit_code,
                            String::from_utf8_lossy(&rt.output_buf).into_owned(),
                        ))
                    } else {
                        None
                    }
                };

                if let Some((exit_code, clean_out)) = first_done_payload {
                    session.mark_notice_delivered(&task.task_id);
                    let raw_body = format_completed_body(exit_code, &clean_out);
                    let truncated = truncate_and_persist_output(&raw_body, &task.step_output_path);
                    let dur = format_go_duration(task.started_at.elapsed());
                    let text = format!(
                        "Task id \"{}\" finished with result:\nDuration: {dur}\n{truncated}\nLog: {}",
                        task.task_id, task.log_uri
                    );
                    return Ok((FileToolOutput::ok(text), Some(task.task_id.clone())));
                }

                let (status, preview, ago) = {
                    let rt = task.runtime.lock().unwrap();
                    (
                        rt.status,
                        build_tail_log_preview(&rt.output_buf),
                        format_go_duration(rt.last_progress.elapsed()),
                    )
                };

                let mut out = format!(
                    "Task: {}\nStatus: {}\nLog: {}\n",
                    task.task_id,
                    status.as_str(),
                    task.log_uri
                );
                if !preview.is_empty() {
                    out.push_str(&format!("Log output:\n{preview}\nLast progress: {ago} ago\n"));
                }
                if status == TaskStatus::Running && self.hold_ms > 0 {
                    let hold_sec = (self.hold_ms + 500) / 1_000;
                    out.push_str(&format!(
                        "\n[Server held {hold_sec}s; task is still running. Call manage_task with Action \"status\" and TaskId \"{}\" to wait up to another {hold_sec}s.]",
                        task.task_id
                    ));
                }
                Ok((FileToolOutput::ok(out), Some(task.task_id.clone())))
            }

            "send_input" => {
                let input = args.get("Input").and_then(Value::as_str).unwrap_or("");
                if input.is_empty() {
                    return Err("Input is required for the \"send_input\" action".to_string());
                }
                let Some(task) = record else {
                    return Err(format!(
                        "task \"{resolved_id}\" refers to a non-existent step index {step_index} (total steps: {total_steps})"
                    ));
                };
                let status = task.runtime.lock().unwrap().status;
                if status != TaskStatus::Running {
                    return Err(format!(
                        "cannot send_input task \"{}\": task is not running (status: {})",
                        task.task_id,
                        status.as_str()
                    ));
                }
                let mut stdin_guard = task.stdin.lock().await;
                let Some(stdin) = stdin_guard.as_mut() else {
                    return Err(format!(
                        "cannot send_input task \"{}\": stdin is closed",
                        task.task_id
                    ));
                };
                stdin
                    .write_all(input.as_bytes())
                    .await
                    .map_err(|e| format!("cannot send_input task \"{}\": {e}", task.task_id))?;
                stdin
                    .flush()
                    .await
                    .map_err(|e| format!("cannot send_input task \"{}\": {e}", task.task_id))?;
                Ok((
                    FileToolOutput::ok(format!("Input sent to task \"{}\".", task.task_id)),
                    None,
                ))
            }

            "kill" => {
                let Some(task) = record else {
                    return Err(format!(
                        "task \"{resolved_id}\" refers to a non-existent step index {step_index} (total steps: {total_steps})"
                    ));
                };
                let pid = {
                    let mut rt = task.runtime.lock().unwrap();
                    if rt.status != TaskStatus::Running {
                        return Err(format!(
                            "cannot kill task \"{}\": task is not running (status: {})",
                            task.task_id,
                            rt.status.as_str()
                        ));
                    }
                    rt.killed_by_user = true;
                    rt.pid
                };
                if let Some(p) = pid {
                    kill_process_group(p);
                }
                let _ = task.stdin.lock().await.take();
                let _ = wait_for_task(&task, Duration::from_millis(1_500)).await;
                {
                    let mut rt = task.runtime.lock().unwrap();
                    rt.status = TaskStatus::Canceled;
                    if rt.completed_at.is_none() {
                        rt.completed_at = Some(Instant::now());
                    }
                }
                session.evict_completed_tasks();
                Ok((
                    FileToolOutput::ok(format!("Task \"{}\" cancelled.", task.task_id)),
                    Some(task.task_id.clone()),
                ))
            }

            other => Err(format!("unsupported action: {other}")),
        }
    }
}

// ---------------------------------------------------------------------------
// run_checks (parallel non-interactive shell commands)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RunChecksInput {
    cwd: String,
    commands: Vec<CheckCommand>,
    #[serde(default)]
    concurrency: Option<usize>,
    #[serde(default)]
    timeout_sec: Option<u64>,
    #[serde(default)]
    output_mode: Option<String>,
    #[serde(default)]
    max_chars: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CheckCommand {
    #[serde(default)]
    name: Option<String>,
    command: String,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    timeout_sec: Option<u64>,
}

pub async fn execute_run_checks(args: &Value) -> Result<FileToolOutput, String> {
    let input: RunChecksInput = serde_json::from_value(args.clone())
        .map_err(|e| format!("Invalid run_checks arguments: {e}"))?;

    let base_cwd = resolve_cwd(&input.cwd)?;
    if !base_cwd.is_dir() {
        return Err(format!("Error: cwd does not exist: {}", base_cwd.display()));
    }
    if input.commands.is_empty() || input.commands.len() > 12 {
        return Err("Error: 'commands' must contain between 1 and 12 entries.".to_string());
    }

    let concurrency = input.concurrency.unwrap_or(4).clamp(1, 8);
    let default_timeout = input.timeout_sec.unwrap_or(45).clamp(1, 45);
    let compact = input.output_mode.as_deref().unwrap_or("compact") != "full";
    let max_bytes = input.max_chars.unwrap_or(24_000).clamp(500, 32_768);

    let sem = Arc::new(Semaphore::new(concurrency));
    let mut set: JoinSet<(usize, bool, String)> = JoinSet::new();

    for (idx, item) in input.commands.into_iter().enumerate() {
        let sem_clone = sem.clone();
        let cmd_cwd = match item.cwd {
            Some(ref c) => resolve_under_cwd(&base_cwd, c),
            None => base_cwd.clone(),
        };
        let label = item.name.unwrap_or_else(|| format!("check-{}", idx + 1));
        let timeout_sec = item.timeout_sec.unwrap_or(default_timeout).clamp(1, 45);

        set.spawn(async move {
            let _permit = sem_clone.acquire().await.unwrap();
            let started = Instant::now();
            let shell = if Path::new("/bin/zsh").exists() {
                "/bin/zsh"
            } else {
                "/bin/sh"
            };
            let mut command = Command::new(shell);
            command
                .arg("-c")
                .arg(&item.command)
                .current_dir(&cmd_cwd)
                .env("TERM", "dumb")
                .env("PAGER", "cat")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);

            let child = match command.spawn() {
                Ok(c) => c,
                Err(e) => {
                    return (
                        idx,
                        false,
                        format!("## [FAIL] {label}\nFailed to spawn: {e}"),
                    )
                }
            };

            match tokio::time::timeout(Duration::from_secs(timeout_sec), child.wait_with_output())
                .await
            {
                Ok(Ok(out)) => {
                    let ok = out.status.success();
                    let code = out.status.code().unwrap_or(-1);
                    let dur_ms = started.elapsed().as_millis();
                    let status_tag = if ok { "PASS" } else { "FAIL" };
                    let mut section =
                        format!("## [{status_tag}] {label} (exit {code}, {dur_ms}ms)");
                    if !ok || !compact {
                        let stdout = strip_ansi(&String::from_utf8_lossy(&out.stdout));
                        let stderr = strip_ansi(&String::from_utf8_lossy(&out.stderr));
                        if !stdout.trim().is_empty() {
                            section.push_str(&format!("\n{}", stdout.trim_end()));
                        }
                        if !stderr.trim().is_empty() {
                            section.push_str(&format!("\n{}", stderr.trim_end()));
                        }
                    }
                    (idx, ok, section)
                }
                Ok(Err(e)) => (idx, false, format!("## [FAIL] {label}\nError: {e}")),
                Err(_) => (
                    idx,
                    false,
                    format!("## [TIMEOUT] {label} (exceeded {timeout_sec}s)"),
                ),
            }
        });
    }

    let mut results: Vec<(usize, bool, String)> = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(tuple) = res {
            results.push(tuple);
        }
    }
    results.sort_by_key(|(idx, _, _)| *idx);

    let all_ok = results.iter().all(|(_, ok, _)| *ok);
    let body = results
        .into_iter()
        .map(|(_, _, s)| s)
        .collect::<Vec<_>>()
        .join("\n\n");
    let final_text = truncate_utf8_bytes(&body, max_bytes);

    Ok(FileToolOutput {
        text: final_text,
        images: Vec::new(),
        is_error: !all_ok,
    })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn drain_stream<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    task: Arc<ManagedTask>,
    log_file: Arc<Mutex<File>>,
) {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                let raw = String::from_utf8_lossy(&buf[..n]);
                let cleaned = strip_ansi(&raw);
                if cleaned.is_empty() {
                    continue;
                }
                let bytes = cleaned.as_bytes();
                {
                    let mut rt = task.runtime.lock().unwrap();
                    if rt.output_buf.len() < MAX_IN_MEMORY_OUTPUT_BYTES {
                        let avail = MAX_IN_MEMORY_OUTPUT_BYTES - rt.output_buf.len();
                        let take = bytes.len().min(avail);
                        rt.output_buf.extend_from_slice(&bytes[..take]);
                    }
                    rt.last_progress = Instant::now();
                }
                if let Ok(mut lf) = log_file.lock() {
                    let _ = lf.write_all(bytes);
                }
            }
            Err(_) => break,
        }
    }
}

async fn wait_for_task(task: &Arc<ManagedTask>, timeout: Duration) -> bool {
    let notified = task.notify_done.notified();
    {
        if task.runtime.lock().unwrap().status != TaskStatus::Running {
            return true;
        }
    }
    tokio::time::timeout(timeout, notified).await.is_ok()
}

fn parse_task_id_for_session(
    raw_task_id: &str,
    session: &SessionEntry,
) -> Result<(String, usize), String> {
    if raw_task_id.is_empty() {
        return Err(
            "TaskId is required for this action; run the \"list\" action to get the ids of the running tasks"
                .to_string(),
        );
    }

    let session_uuid = session.session_uuid();
    let local_part = if let Some((sid, rest)) = raw_task_id.split_once('/') {
        if rest.contains('/') {
            return Err(format!("invalid local task ID format: \"{rest}\""));
        }
        if sid != session_uuid {
            return Err(format!(
                "task \"{raw_task_id}\" belongs to a different conversation"
            ));
        }
        rest
    } else {
        raw_task_id
    };

    let Some(num_str) = local_part.strip_prefix("task-") else {
        return Err(format!("invalid task ID format: \"{raw_task_id}\""));
    };
    let step_index = num_str
        .parse::<usize>()
        .map_err(|_| format!("invalid step index in local task ID \"{local_part}\""))?;

    Ok((format!("{session_uuid}/task-{step_index}"), step_index))
}

#[cfg(unix)]
fn kill_process_group(pid: u32) {
    unsafe {
        let pgid = -(pid as libc::pid_t);
        libc::kill(pgid, libc::SIGKILL);
        libc::kill(pid as libc::pid_t, libc::SIGKILL);
    }
}

#[cfg(not(unix))]
fn kill_process_group(_pid: u32) {}

pub fn strip_ansi(input: &str) -> String {
    static ANSI_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = ANSI_RE.get_or_init(|| {
        Regex::new(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][\s\S]*?(?:\x07|\x1b\\)|\x1b[@-Z\\-_]").unwrap()
    });
    re.replace_all(input, "").into_owned()
}

fn format_completed_body(exit_code: i32, clean_output: &str) -> String {
    let payload = if clean_output.is_empty() {
        "No output from the command.".to_string()
    } else {
        format!("Command output:\n{clean_output}")
    };
    format!("Command exited with code {exit_code}.\n\n{payload}")
}

pub fn truncate_and_persist_output(full_text: &str, output_txt_path: &Path) -> String {
    let total_bytes = full_text.len();
    if total_bytes <= MAX_TOOL_OUTPUT_BYTES {
        return full_text.to_string();
    }
    if let Some(parent) = output_txt_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(output_txt_path, full_text.as_bytes());

    let file_uri = path_to_file_uri(output_txt_path);
    let prefix = format!(
        "The tool's output was truncated due to being too long. You can find the full output in a file at {file_uri}.\n\nHere is a preview with the middle of the output truncated:\n"
    );
    let digits = total_bytes.to_string().len();
    let half = 10_186usize
        .saturating_sub(prefix.len())
        .saturating_sub(2 * digits)
        / 2;
    let half = half.max(64);

    let head = trim_head_utf8(full_text.as_bytes(), half);
    let tail = trim_tail_utf8(full_text.as_bytes(), half);
    let removed = total_bytes.saturating_sub(head.len() + tail.len());

    format!(
        "{prefix}{head}\n<truncated {removed} of {total_bytes} bytes from the middle of the output>\n{tail}"
    )
}

pub fn build_tail_log_preview(clean_bytes: &[u8]) -> String {
    if clean_bytes.is_empty() {
        return String::new();
    }
    if clean_bytes.len() <= TAIL_PREVIEW_BYTES {
        return String::from_utf8_lossy(clean_bytes).into_owned();
    }
    let tail = trim_tail_utf8(clean_bytes, TAIL_PREVIEW_BYTES);
    let dropped_len = clean_bytes.len().saturating_sub(tail.len());
    let dropped = &clean_bytes[..dropped_len];
    let mut newlines = dropped.iter().filter(|&&b| b == b'\n').count();
    if !dropped.is_empty() && *dropped.last().unwrap() != b'\n' {
        newlines += 1;
    }
    if newlines > 0 {
        format!("<truncated {newlines} lines>\n{tail}")
    } else {
        tail
    }
}

fn trim_head_utf8(bytes: &[u8], max_bytes: usize) -> String {
    if bytes.len() <= max_bytes {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut end = max_bytes;
    while end > 0 && (bytes[end] & 0xc0) == 0x80 {
        end -= 1;
    }
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn trim_tail_utf8(bytes: &[u8], max_bytes: usize) -> String {
    if bytes.len() <= max_bytes {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut start = bytes.len() - max_bytes;
    while start < bytes.len() && (bytes[start] & 0xc0) == 0x80 {
        start += 1;
    }
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

fn format_go_duration(dur: Duration) -> String {
    let total_sec = dur.as_secs();
    if total_sec < 60 {
        return format!("{total_sec}s");
    }
    let hours = total_sec / 3_600;
    let mins = (total_sec % 3_600) / 60;
    let secs = total_sec % 60;
    if hours > 0 {
        format!("{hours}h{mins}m{secs}s")
    } else {
        format!("{mins}m{secs}s")
    }
}

fn format_utc_timestamp() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_dummy_task(step_index: usize, status: TaskStatus, completed_at: Option<Instant>) -> Arc<ManagedTask> {
        Arc::new(ManagedTask {
            task_id: format!("sess/task-{step_index}"),
            step_index,
            command_line: "echo test".to_string(),
            tool_summary: "test".to_string(),
            is_daemon: false,
            start_time_utc: format_utc_timestamp(),
            started_at: Instant::now(),
            log_uri: format!("file:///tmp/task-{step_index}.log"),
            step_output_path: PathBuf::from(format!("/tmp/output-{step_index}.txt")),
            runtime: Mutex::new(TaskRuntimeState {
                status,
                exit_code: 0,
                killed_by_user: false,
                backgrounded: true,
                full_result_delivered: false,
                output_buf: Vec::new(),
                last_progress: Instant::now(),
                completed_at,
                pid: None,
            }),
            stdin: tokio::sync::Mutex::new(None),
            notify_done: Notify::new(),
        })
    }

    #[test]
    fn evict_completed_tasks_enforces_ttl_and_cap() {
        let session = SessionEntry::new();
        let now = Instant::now();
        {
            let mut guard = session.inner.lock().unwrap();
            // 1 running task must never be evicted
            guard.tasks_by_step.insert(0, make_dummy_task(0, TaskStatus::Running, None));
            // 1 expired completed task must be evicted by TTL
            guard.tasks_by_step.insert(
                1,
                make_dummy_task(1, TaskStatus::Done, Some(now - COMPLETED_TASK_TTL - Duration::from_secs(5))),
            );
            // Insert more than MAX_COMPLETED_TASKS_PER_SESSION fresh completed tasks
            for i in 2..(2 + MAX_COMPLETED_TASKS_PER_SESSION + 5) {
                let ts = now - Duration::from_secs((100 - i) as u64);
                guard.tasks_by_step.insert(i, make_dummy_task(i, TaskStatus::Done, Some(ts)));
            }
        }
        session.evict_completed_tasks();

        let guard = session.inner.lock().unwrap();
        assert!(guard.tasks_by_step.contains_key(&0), "running task must remain");
        assert!(!guard.tasks_by_step.contains_key(&1), "TTL-expired task must be evicted");
        let completed_count = guard
            .tasks_by_step
            .values()
            .filter(|t| t.runtime.lock().unwrap().status != TaskStatus::Running)
            .count();
        assert_eq!(completed_count, MAX_COMPLETED_TASKS_PER_SESSION);
    }

    #[tokio::test]
    async fn run_command_closes_stdin_after_exit() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = CommandManager::new(tmp.path().join("state"), tmp.path().to_path_buf(), 50);
        // Trigger background transition with a short sleep > 50ms hold
        let out = mgr
            .execute_run_command(
                "sess-stdin",
                &json!({
                    "CommandLine": "sleep 0.15 && echo done",
                    "toolSummary": "stdin close test",
                    "WaitMsBeforeAsync": 500
                }),
            )
            .await;
        // Regardless of hold vs bg, wait briefly for task exit and verify stdin was taken
        let _ = out;
        let session = mgr.get_or_create_session("sess-stdin");
        let tasks: Vec<Arc<ManagedTask>> = session
            .inner
            .lock()
            .unwrap()
            .tasks_by_step
            .values()
            .cloned()
            .collect();
        for task in tasks {
            let _ = wait_for_task(&task, Duration::from_secs(3)).await;
            assert!(
                task.stdin.lock().await.is_none(),
                "child stdin must be dropped after process exit"
            );
        }
    }

    #[test]
    fn evict_idle_sessions_drops_expired_only() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = CommandManager::new(tmp.path().join("state"), tmp.path().to_path_buf(), 50);
        let now = Instant::now();
        {
            let mut guard = mgr.sessions.lock().unwrap();
            let fresh = Arc::new(SessionEntry::new());
            fresh.inner.lock().unwrap().last_used = now;
            guard.insert("fresh".to_string(), fresh);

            let expired = Arc::new(SessionEntry::new());
            expired.inner.lock().unwrap().last_used = now - SESSION_IDLE_TTL - Duration::from_secs(5);
            guard.insert("expired".to_string(), expired);
        }
        assert_eq!(mgr.active_session_count(), 1);
        let guard = mgr.sessions.lock().unwrap();
        assert!(guard.contains_key("fresh"));
        assert!(!guard.contains_key("expired"));
    }

    #[test]
    fn evict_idle_sessions_enforces_max_cap_oldest_first() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = CommandManager::new(tmp.path().join("state"), tmp.path().to_path_buf(), 50);
        let now = Instant::now();
        {
            let mut guard = mgr.sessions.lock().unwrap();
            for i in 0..(MAX_SESSIONS + 10) {
                let entry = Arc::new(SessionEntry::new());
                // Older indices have older last_used timestamps
                entry.inner.lock().unwrap().last_used =
                    now - Duration::from_secs((MAX_SESSIONS + 20 - i) as u64);
                guard.insert(format!("sess-{i}"), entry);
            }
        }
        assert_eq!(mgr.active_session_count(), MAX_SESSIONS);
        let guard = mgr.sessions.lock().unwrap();
        assert!(!guard.contains_key("sess-0"), "oldest idle session must be evicted");
        assert!(
            guard.contains_key(&format!("sess-{}", MAX_SESSIONS + 9)),
            "newest session must remain"
        );
    }

    #[test]
    fn evict_idle_sessions_protects_sessions_with_running_tasks() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = CommandManager::new(tmp.path().join("state"), tmp.path().to_path_buf(), 50);
        let now = Instant::now();
        {
            let mut guard = mgr.sessions.lock().unwrap();
            // Expired session WITH a running task must be protected
            let busy = Arc::new(SessionEntry::new());
            {
                let mut inner = busy.inner.lock().unwrap();
                inner.last_used = now - SESSION_IDLE_TTL - Duration::from_secs(60);
                inner
                    .tasks_by_step
                    .insert(0, make_dummy_task(0, TaskStatus::Running, None));
            }
            guard.insert("busy".to_string(), busy);

            // Expired idle session must be evicted
            let idle = Arc::new(SessionEntry::new());
            idle.inner.lock().unwrap().last_used = now - SESSION_IDLE_TTL - Duration::from_secs(60);
            guard.insert("idle".to_string(), idle);
        }
        assert_eq!(mgr.active_session_count(), 1);
        let guard = mgr.sessions.lock().unwrap();
        assert!(guard.contains_key("busy"), "session with running task must not be evicted");
        assert!(!guard.contains_key("idle"), "expired idle session must be evicted");
    }
}
