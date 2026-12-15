use chrono::{DateTime, Utc};
use log::warn;
use serde::Serialize;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Mutex;

pub(crate) struct CommandLogEvent<'a> {
    pub(crate) session_id: &'a str,
    pub(crate) command_id: &'a str,
    pub(crate) src_ip: &'a str,
    pub(crate) src_port: u16,
    pub(crate) username: &'a str,
    pub(crate) command: &'a str,
    pub(crate) cwd: &'a str,
    pub(crate) input_timestamp: DateTime<Utc>,
    pub(crate) command_started_at: Option<DateTime<Utc>>,
    pub(crate) backend_sent_at: Option<DateTime<Utc>>,
    pub(crate) first_output_byte_at: Option<DateTime<Utc>>,
    pub(crate) first_output_latency_ms: Option<i64>,
    pub(crate) prompt_detected_at: Option<DateTime<Utc>>,
    pub(crate) command_finished_at: Option<DateTime<Utc>>,
    pub(crate) execution_duration_ms: Option<i64>,
    pub(crate) response_timestamp: DateTime<Utc>,
    pub(crate) response_latency_ms: i64,
    pub(crate) prompt_returned: bool,
    pub(crate) end_reason: &'a str,
    pub(crate) backend_response_raw: Option<&'a str>,
    pub(crate) backend_response_displayed: Option<&'a str>,
    pub(crate) backend_response_error: Option<&'a str>,
    pub(crate) success: bool,
    pub(crate) dest_backend: Option<&'a str>,
    pub(crate) dest_ip: Option<&'a str>,
    pub(crate) dest_port: Option<u16>,
}

pub(crate) struct AuthLogEvent<'a> {
    pub(crate) session_id: &'a str,
    pub(crate) src_ip: &'a str,
    pub(crate) src_port: u16,
    pub(crate) dest_backend: Option<&'a str>,
    pub(crate) dest_ip: Option<&'a str>,
    pub(crate) dest_port: Option<u16>,
    pub(crate) username: &'a str,
    pub(crate) password: &'a str,
    pub(crate) success: bool,
}

pub(crate) struct SessionCloseLogEvent<'a> {
    pub(crate) session_id: &'a str,
    pub(crate) src_ip: &'a str,
    pub(crate) src_port: u16,
    pub(crate) username: &'a str,
    pub(crate) duration_ms: u128,
    pub(crate) message: &'a str,
    pub(crate) close_reason: &'a str,
    pub(crate) exit_point: &'a str,
    pub(crate) active_sessions: usize,
}

#[derive(Serialize)]
struct AuthLogEntry<'a> {
    timestamp: String,
    #[serde(rename = "type")]
    event_type: &'a str,
    eventid: &'a str,
    session_id: &'a str,
    src_ip: &'a str,
    src_port: u16,
    dest_backend: Option<&'a str>,
    dest_ip: Option<&'a str>,
    dest_port: Option<u16>,
    username: &'a str,
    password: &'a str,
    protocol: &'a str,
    success: bool,
}

#[derive(Serialize)]
struct CommandLogEntry<'a> {
    timestamp: String,
    #[serde(rename = "type")]
    event_type: &'a str,
    eventid: &'a str,
    session_id: &'a str,
    command_id: &'a str,
    src_ip: &'a str,
    src_port: u16,
    username: &'a str,
    command: &'a str,
    cwd: &'a str,
    input_timestamp: String,
    command_started_at: Option<String>,
    backend_sent_at: Option<String>,
    first_output_byte_at: Option<String>,
    first_output_latency_ms: Option<i64>,
    prompt_detected_at: Option<String>,
    command_finished_at: Option<String>,
    execution_duration_ms: Option<i64>,
    response_timestamp: String,
    response_latency_ms: i64,
    prompt_returned: bool,
    end_reason: &'a str,
    backend_response_raw: Option<&'a str>,
    backend_response_displayed: Option<&'a str>,
    backend_response_error: Option<&'a str>,
    success: bool,
    protocol: &'a str,
    dest_backend: Option<&'a str>,
    dest_ip: Option<&'a str>,
    dest_port: Option<u16>,
}

#[derive(Serialize)]
struct SessionCloseLogEntry<'a> {
    timestamp: String,
    #[serde(rename = "type")]
    event_type: &'a str,
    eventid: &'a str,
    session_id: &'a str,
    src_ip: &'a str,
    src_port: u16,
    username: &'a str,
    duration: String,
    duration_ms: u128,
    message: &'a str,
    close_reason: &'a str,
    exit_point: &'a str,
    active_sessions: usize,
    protocol: &'a str,
}

#[derive(Serialize)]
struct SessionStartLogEntry<'a> {
    timestamp: String,
    #[serde(rename = "type")]
    event_type: &'a str,
    eventid: &'a str,
    session_id: &'a str,
    src_ip: &'a str,
    src_port: u16,
    username: &'a str,
    session_type: &'a str,
    active_sessions: usize,
    protocol: &'a str,
}

pub(crate) struct SessionLogger {
    log_path: String,
}

impl SessionLogger {
    fn new(log_path: &str) -> Self {
        if let Some(parent) = Path::new(log_path).parent()
            && let Err(e) = std::fs::create_dir_all(parent)
        {
            warn!("Failed to create log directory {}: {}", parent.display(), e);
        }
        Self {
            log_path: log_path.to_string(),
        }
    }

    pub(crate) fn log_auth_event(&self, event: &AuthLogEvent<'_>) {
        let log_entry = AuthLogEntry {
            timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            event_type: "ReverSSH",
            eventid: "reverssh.login.attempt",
            session_id: event.session_id,
            src_ip: event.src_ip,
            src_port: event.src_port,
            dest_ip: event.dest_ip,
            dest_port: event.dest_port,
            dest_backend: event.dest_backend,
            username: event.username,
            password: event.password,
            protocol: "ssh",
            success: event.success,
        };

        if let Err(e) = self.write_log(&log_entry) {
            warn!("Failed to write auth log: {}", e);
        }
    }

    pub(crate) fn log_command_event(&self, event: &CommandLogEvent<'_>) {
        let log_entry =
            CommandLogEntry {
                timestamp: event
                    .input_timestamp
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                event_type: "ReverSSH",
                eventid: "reverssh.command.input",
                session_id: event.session_id,
                command_id: event.command_id,
                src_ip: event.src_ip,
                src_port: event.src_port,
                username: event.username,
                command: event.command,
                cwd: event.cwd,
                input_timestamp: event
                    .input_timestamp
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                command_started_at: event.command_started_at.as_ref().map(|timestamp| {
                    timestamp.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                }),
                backend_sent_at: event.backend_sent_at.as_ref().map(|timestamp| {
                    timestamp.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                }),
                first_output_byte_at: event.first_output_byte_at.as_ref().map(|timestamp| {
                    timestamp.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                }),
                first_output_latency_ms: event.first_output_latency_ms,
                prompt_detected_at: event.prompt_detected_at.as_ref().map(|timestamp| {
                    timestamp.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                }),
                command_finished_at: event.command_finished_at.as_ref().map(|timestamp| {
                    timestamp.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                }),
                execution_duration_ms: event.execution_duration_ms,
                response_timestamp: event
                    .response_timestamp
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                response_latency_ms: event.response_latency_ms,
                prompt_returned: event.prompt_returned,
                end_reason: event.end_reason,
                backend_response_raw: event.backend_response_raw,
                backend_response_displayed: event.backend_response_displayed,
                backend_response_error: event.backend_response_error,
                success: event.success,
                protocol: "ssh",
                dest_backend: event.dest_backend,
                dest_ip: event.dest_ip,
                dest_port: event.dest_port,
            };

        if let Err(e) = self.write_log(&log_entry) {
            warn!("Failed to write command log: {}", e);
        }
    }

    pub(crate) fn log_session_close(&self, event: &SessionCloseLogEvent<'_>) {
        let log_entry = SessionCloseLogEntry {
            timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            event_type: "ReverSSH",
            eventid: "reverssh.session.close",
            session_id: event.session_id,
            src_ip: event.src_ip,
            src_port: event.src_port,
            username: event.username,
            duration: format!(
                "{}.{:02}s",
                event.duration_ms / 1000,
                (event.duration_ms % 1000) / 10
            ),
            duration_ms: event.duration_ms,
            message: event.message,
            close_reason: event.close_reason,
            exit_point: event.exit_point,
            active_sessions: event.active_sessions,
            protocol: "ssh",
        };

        if let Err(e) = self.write_log(&log_entry) {
            warn!("Failed to write session close log: {}", e);
        }
    }

    pub(crate) fn log_session_start(
        &self,
        session_id: &str,
        src_ip: &str,
        src_port: u16,
        username: &str,
        session_type: &str,
        active_sessions: usize,
    ) {
        let log_entry = SessionStartLogEntry {
            timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            event_type: "ReverSSH",
            eventid: "reverssh.session.start",
            session_id,
            src_ip,
            src_port,
            username,
            session_type,
            active_sessions,
            protocol: "ssh",
        };

        if let Err(e) = self.write_log(&log_entry) {
            warn!("Failed to write session start log: {}", e);
        }
    }

    fn write_log<T: Serialize>(&self, entry: &T) -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)?;

        let line = serde_json::to_string(entry).map_err(std::io::Error::other)?;
        writeln!(file, "{}", line)?;
        Ok(())
    }
}

pub(crate) type SharedLogger = Arc<Mutex<SessionLogger>>;

pub(crate) fn create_logger(log_path: &str) -> SharedLogger {
    Arc::new(Mutex::new(SessionLogger::new(log_path)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use uuid::Uuid;

    #[test]
    fn writes_command_and_session_lifecycle_fields() {
        let path = std::env::temp_dir().join(format!("reverssh-{}.jsonl", Uuid::new_v4()));
        let logger = SessionLogger::new(path.to_str().expect("temporary path is valid UTF-8"));
        let timestamp = Utc::now();

        logger.log_session_start("session-1", "127.0.0.1", 2222, "root", "shell", 1);
        logger.log_command_event(&CommandLogEvent {
            session_id: "session-1",
            command_id: "command-1",
            src_ip: "127.0.0.1",
            src_port: 2222,
            username: "root",
            command: "true",
            cwd: "/",
            input_timestamp: timestamp,
            command_started_at: Some(timestamp),
            backend_sent_at: Some(timestamp),
            first_output_byte_at: Some(timestamp),
            first_output_latency_ms: Some(10),
            prompt_detected_at: Some(timestamp),
            command_finished_at: Some(timestamp),
            execution_duration_ms: Some(15),
            response_timestamp: timestamp,
            response_latency_ms: 10,
            prompt_returned: true,
            end_reason: "prompt",
            backend_response_raw: None,
            backend_response_displayed: None,
            backend_response_error: None,
            success: true,
            dest_backend: Some("test"),
            dest_ip: Some("127.0.0.1"),
            dest_port: Some(22),
        });
        logger.log_session_close(&SessionCloseLogEvent {
            session_id: "session-1",
            src_ip: "127.0.0.1",
            src_port: 2222,
            username: "root",
            duration_ms: 1250,
            message: "SSH connection ended",
            close_reason: "transport_error",
            exit_point: "run_stream",
            active_sessions: 1,
        });

        let entries = fs::read_to_string(&path)
            .expect("lifecycle log should be written")
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        let _ = fs::remove_file(path);

        assert_eq!(entries[0]["eventid"], "reverssh.session.start");
        assert_eq!(entries[0]["active_sessions"], 1);
        assert!(entries[1]["backend_sent_at"].is_string());
        assert!(entries[1]["first_output_byte_at"].is_string());
        assert!(entries[1]["prompt_detected_at"].is_string());
        assert_eq!(entries[1]["execution_duration_ms"], 15);
        assert_eq!(entries[2]["close_reason"], "transport_error");
        assert_eq!(entries[2]["duration_ms"], 1250);
    }
}
