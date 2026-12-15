use chrono::Utc;
use log::{error, info, warn};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::client::handler::CommandEndReason;
use crate::proxy::context::ProxyContext;
use crate::proxy::server::ProxyServer;
use crate::session::logger::{CommandLogEvent, SessionCloseLogEvent};
use crate::session::manager::SessionId;

pub(crate) struct ConnectionLifecycle {
    context: Arc<ProxyContext>,
    peer_addr: Option<SocketAddr>,
    active_session_id: Mutex<Option<SessionId>>,
}

impl ConnectionLifecycle {
    pub(crate) fn new(context: Arc<ProxyContext>, peer_addr: Option<SocketAddr>) -> Self {
        Self {
            context,
            peer_addr,
            active_session_id: Mutex::new(None),
        }
    }

    pub(crate) async fn track_session(&self, session_id: SessionId) {
        *self.active_session_id.lock().await = Some(session_id);
    }

    async fn log_close(
        &self,
        expected_session_id: Option<&str>,
        message: &str,
        close_reason: &str,
        exit_point: &str,
    ) -> Option<SessionId> {
        let session_id = {
            let mut active_session_id = self.active_session_id.lock().await;
            if expected_session_id.is_some() && active_session_id.as_deref() != expected_session_id
            {
                warn!(
                    "Session close id mismatch: expected={:?} active={:?}",
                    expected_session_id,
                    active_session_id.as_deref()
                );
                return None;
            }
            active_session_id.take()?
        };

        let Some(session_lock) = self.context.session_manager.get_session(&session_id).await else {
            warn!("Session {} was missing during close logging", session_id);
            return Some(session_id);
        };

        let session_data = session_lock.read().await;
        let username = session_data.username.clone();
        let duration_ms = session_data.started_at.elapsed().as_millis();
        let backend = session_data.backend.clone();
        drop(session_data);

        let (src_ip, src_port) = self
            .peer_addr
            .map(|addr| (addr.ip().to_string(), addr.port()))
            .unwrap_or_else(|| ("unknown".to_string(), 0));
        let active_sessions = self.context.session_manager.active_session_count().await;
        let logger = self.context.session_manager.get_logger();
        let logger_guard = logger.lock().await;
        logger_guard.log_session_close(&SessionCloseLogEvent {
            session_id: &session_id,
            src_ip: &src_ip,
            src_port,
            username: &username,
            duration_ms,
            message,
            close_reason,
            exit_point,
            active_sessions,
        });
        drop(logger_guard);

        if let Some(backend) = backend
            && let Err(error) = backend.close().await
        {
            warn!(
                "Failed to close backend for session {}: {:?}",
                session_id, error
            );
        }

        info!(
            "[SESSION EXIT] session_id={} user={} exit_point={} close_reason={}",
            session_id, username, exit_point, close_reason
        );

        Some(session_id)
    }

    pub(crate) async fn close_session(
        &self,
        session_id: &str,
        message: &str,
        close_reason: &str,
        exit_point: &str,
    ) {
        self.log_close(Some(session_id), message, close_reason, exit_point)
            .await;
    }

    pub(crate) async fn finish_connection(&self, message: &str, close_reason: &str) {
        let Some(session_id) = self
            .log_close(None, message, close_reason, "run_stream")
            .await
        else {
            return;
        };

        if let Err(error) = self
            .context
            .session_manager
            .remove_session(&session_id)
            .await
        {
            error!(
                "Failed to remove session {} after connection end: {:?}",
                session_id, error
            );
        }
    }
}

pub(super) struct CommandExecutionAudit<'a> {
    pub(super) session_id: &'a str,
    pub(super) command: &'a str,
    pub(super) backend_response_raw: Option<&'a [u8]>,
    pub(super) backend_response_displayed: Option<&'a [u8]>,
    pub(super) backend_response_error: Option<&'a str>,
    pub(super) cwd_override: Option<&'a str>,
    pub(super) timing: Option<&'a crate::client::handler::CommandExecutionTiming>,
    pub(super) response_timestamp: chrono::DateTime<Utc>,
    pub(super) response_latency_ms: i64,
    pub(super) prompt_returned: bool,
    pub(super) end_reason: &'a CommandEndReason,
}

impl ProxyServer {
    pub(super) async fn log_command_execution(&self, audit: CommandExecutionAudit<'_>) {
        let Some(session_lock) = self
            .context
            .session_manager
            .get_session(audit.session_id)
            .await
        else {
            return;
        };
        let session_data = session_lock.read().await;
        let username = session_data.username.clone();
        let cwd = audit
            .cwd_override
            .map(str::to_string)
            .or_else(|| {
                session_data
                    .terminal_state
                    .cwd
                    .as_ref()
                    .map(|path| path.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| "/".to_string());
        let input_timestamp = session_data
            .terminal_state
            .last_cmd
            .as_ref()
            .map(|cmd| cmd.ts)
            .unwrap_or(audit.response_timestamp);
        let command_id = session_data
            .terminal_state
            .last_cmd
            .as_ref()
            .map(|cmd| cmd.command_id.clone())
            .unwrap_or_else(|| "unknown".to_string());

        drop(session_data);

        let destination = self
            .context
            .session_manager
            .get_backend(audit.session_id)
            .await
            .ok();
        let destination_name = destination.as_ref().map(|backend| backend.name.clone());
        let destination_config = match destination_name.as_deref() {
            Some(name) => self.context.client_pool.get_backend_config(name).await,
            None => None,
        };
        let raw_response = audit
            .backend_response_raw
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned());
        let displayed_response = audit
            .backend_response_displayed
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned());
        let (src_ip, src_port) = self.client_address();
        let logger = self.context.session_manager.get_logger();
        let logger_guard = logger.lock().await;

        logger_guard.log_command_event(&CommandLogEvent {
            session_id: audit.session_id,
            command_id: &command_id,
            src_ip: &src_ip,
            src_port,
            username: &username,
            command: audit.command,
            cwd: &cwd,
            input_timestamp,
            command_started_at: audit.timing.map(|timing| timing.command_started_at),
            backend_sent_at: audit.timing.map(|timing| timing.backend_sent_at),
            first_output_byte_at: audit.timing.and_then(|timing| timing.first_output_byte_at),
            first_output_latency_ms: audit
                .timing
                .and_then(|timing| timing.first_output_latency_ms),
            prompt_detected_at: audit.timing.and_then(|timing| timing.prompt_detected_at),
            command_finished_at: audit.timing.map(|timing| timing.command_finished_at),
            execution_duration_ms: audit.timing.map(|timing| timing.execution_duration_ms),
            response_timestamp: audit.response_timestamp,
            response_latency_ms: audit.response_latency_ms,
            prompt_returned: audit.prompt_returned,
            end_reason: match audit.end_reason {
                CommandEndReason::BackendError => "backend_error",
                CommandEndReason::Prompt => "prompt",
                CommandEndReason::ExitStatus => "exit_status",
                CommandEndReason::Eof => "eof",
                CommandEndReason::ChannelClosed => "channel_closed",
                CommandEndReason::Timeout => "timeout",
            },
            backend_response_raw: raw_response.as_deref(),
            backend_response_displayed: displayed_response.as_deref(),
            backend_response_error: audit.backend_response_error,
            success: audit.backend_response_error.is_none(),
            dest_backend: destination_name.as_deref(),
            dest_ip: destination_config
                .as_ref()
                .map(|config| config.hostname.as_str()),
            dest_port: destination_config.as_ref().map(|config| config.port),
        });
    }

    pub(super) async fn log_session_close(
        &self,
        session_id: &str,
        message: &str,
        exit_point: &str,
    ) {
        if !self.session_created {
            return;
        }

        self.lifecycle
            .close_session(session_id, message, exit_point, exit_point)
            .await;
    }
}
