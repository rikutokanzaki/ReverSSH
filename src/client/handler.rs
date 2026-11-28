use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use log::{info, warn};
use russh::client::{self as russh_client, AuthResult, Handle, Msg as ClientMsg};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg};
use russh::{Channel, ChannelMsg};
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio::time::{Duration, timeout};

use crate::config::{AuthType, BackendConfig};
use crate::terminal::parser::TerminalOutputParser;

struct ClientHandler;

impl russh_client::Handler for ClientHandler {
    type Error = anyhow::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

#[derive(Debug, Clone)]
pub(crate) enum CommandEndReason {
    Prompt,
    ExitStatus,
    Eof,
    Timeout,
}

pub(crate) struct CommandExecutionResult {
    pub(crate) raw_output: Vec<u8>,
    pub(crate) displayed_output: Vec<u8>,
    pub(crate) cwd: Option<String>,
    pub(crate) first_response_timestamp: chrono::DateTime<Utc>,
    pub(crate) first_response_latency_ms: i64,
    pub(crate) end_reason: CommandEndReason,
    pub(crate) prompt_returned: bool,
}

pub struct Client {
    pub name: String,
    handle: Arc<Mutex<Handle<ClientHandler>>>,
    pub channel: Arc<Mutex<Option<Channel<ClientMsg>>>>,
}

fn is_cd_command(command: &str) -> bool {
    command.trim_start().split_whitespace().next() == Some("cd")
}

impl Client {
    pub async fn connect(config: BackendConfig, username: &str, password: &str) -> Result<Self> {
        let ssh_config = russh_client::Config::default();

        let handler = ClientHandler;

        let mut session = russh_client::connect(
            Arc::new(ssh_config),
            (config.hostname.as_str(), config.port),
            handler,
        )
        .await
        .context("Failed to connect to backend")?;

        let auth_result = match config.auth_type {
            AuthType::Password => session
                .authenticate_password(username, password)
                .await
                .context("Password authentication failed")?,
            AuthType::Key => {
                if let Some(ref key_path) = config.key_pair {
                    let private_key = russh::keys::load_secret_key(key_path, None)
                        .context("Failed to load private key")?;
                    let key =
                        PrivateKeyWithHashAlg::new(Arc::new(private_key), Some(HashAlg::Sha256));
                    session
                        .authenticate_publickey(username, key)
                        .await
                        .context("Key authentication failed")?
                } else {
                    return Err(anyhow::anyhow!("Key auth requires key_pair path"));
                }
            }
        };

        if !matches!(auth_result, AuthResult::Success) {
            return Err(anyhow::anyhow!("Backend authentication failed"));
        }

        info!("Successfully connected to backend: {}", config.name);

        Ok(Self {
            name: config.name.clone(),
            handle: Arc::new(Mutex::new(session)),
            channel: Arc::new(Mutex::new(None)),
        })
    }

    pub(crate) async fn open_channel(&self) -> Result<Option<String>> {
        let handle = self.handle.lock().await;
        let mut channel = handle
            .channel_open_session()
            .await
            .context("Failed to open channel")?;

        channel
            .request_pty(false, "xterm", 80, 24, 0, 0, &[])
            .await
            .context("Failed to request PTY")?;

        channel
            .request_shell(false)
            .await
            .context("Failed to request shell")?;

        drop(handle);

        let prompt_cwd = self.wait_for_initial_prompt(&mut channel).await?;
        let initial_cwd = match Self::query_cwd_on_channel(&mut channel).await {
            Ok(Some(cwd)) => Some(cwd),
            Ok(None) => {
                warn!(
                    "Backend returned no initial CWD for {}; using prompt CWD",
                    self.name
                );
                prompt_cwd
            }
            Err(error) => {
                warn!(
                    "Failed to query initial CWD for {}: {:?}; using prompt CWD",
                    self.name, error
                );
                prompt_cwd
            }
        };

        let mut channel_lock = self.channel.lock().await;
        *channel_lock = Some(channel);

        Ok(initial_cwd)
    }

    async fn wait_for_initial_prompt(
        &self,
        channel: &mut Channel<ClientMsg>,
    ) -> Result<Option<String>> {
        let mut buffer = Vec::new();
        let timeout_duration = Duration::from_secs(10);

        loop {
            match timeout(timeout_duration, channel.wait()).await {
                Ok(Some(msg)) => match msg {
                    ChannelMsg::Data { ref data } => {
                        buffer.extend_from_slice(data);

                        if TerminalOutputParser::is_prompt(&buffer) {
                            info!("Initial prompt received from backend: {}", self.name);
                            return Ok(TerminalOutputParser::extract_cwd_from_prompt(&buffer));
                        }
                    }
                    ChannelMsg::Eof => {
                        return Err(anyhow::anyhow!(
                            "Channel closed while waiting for initial prompt"
                        ));
                    }
                    _ => {}
                },
                Ok(None) => {
                    return Err(anyhow::anyhow!(
                        "Channel closed while waiting for initial prompt"
                    ));
                }
                Err(_) => {
                    return Err(anyhow::anyhow!("Timeout waiting for initial prompt"));
                }
            }
        }
    }

    async fn query_cwd_on_channel(channel: &mut Channel<ClientMsg>) -> Result<Option<String>> {
        let query = format!("{}\n", TerminalOutputParser::cwd_query());
        channel
            .data(query.as_bytes())
            .await
            .context("Failed to query backend CWD")?;

        let mut output = Vec::new();
        let timeout_duration = Duration::from_secs(10);

        loop {
            match timeout(timeout_duration, channel.wait()).await {
                Ok(Some(ChannelMsg::Data { ref data })) => {
                    output.extend_from_slice(data);

                    if TerminalOutputParser::extract_cwd_from_output(&output).is_some()
                        && TerminalOutputParser::is_prompt(&output)
                    {
                        return Ok(TerminalOutputParser::extract_cwd_from_output(&output));
                    }
                }
                Ok(Some(ChannelMsg::Eof)) => return Ok(None),
                Ok(Some(_)) => {}
                Ok(None) => return Ok(None),
                Err(_) => return Ok(None),
            }
        }
    }

    pub(crate) async fn query_cwd(&self) -> Result<Option<String>> {
        let mut channel_lock = self.channel.lock().await;
        let channel = channel_lock.as_mut().context("Channel not opened")?;
        Self::query_cwd_on_channel(channel).await
    }

    pub(crate) async fn execute_command(&self, cmd: &str) -> Result<CommandExecutionResult> {
        let mut channel_lock = self.channel.lock().await;
        let channel = channel_lock.as_mut().context("Channel not opened")?;

        let cmd_with_newline = format!("{}\n", cmd.trim_end());

        let start = std::time::Instant::now();

        channel
            .data(cmd_with_newline.as_bytes())
            .await
            .context("Failed to send command")?;

        let mut output = Vec::new();
        let read_timeout = Duration::from_secs(300);

        let mut first_response_latency: Option<i64> = None;
        let mut first_response_timestamp: Option<DateTime<Utc>> = None;

        let mut end_reason = CommandEndReason::Timeout;

        loop {
            match timeout(read_timeout, channel.wait()).await {
                Ok(Some(msg)) => match msg {
                    ChannelMsg::Data { ref data } => {
                        output.extend_from_slice(data);

                        if first_response_latency.is_none() {
                            let displayed = TerminalOutputParser::clean_output(&output, cmd);

                            if !displayed.is_empty() {
                                first_response_latency = Some(start.elapsed().as_millis() as i64);
                                first_response_timestamp = Some(Utc::now());
                            }
                        }

                        if TerminalOutputParser::is_prompt(&output) {
                            end_reason = CommandEndReason::Prompt;
                            break;
                        }
                    }
                    ChannelMsg::Eof => {
                        end_reason = CommandEndReason::Eof;
                        break;
                    }
                    ChannelMsg::ExitStatus { exit_status } => {
                        warn!("Exit status: {}", exit_status);
                        end_reason = CommandEndReason::ExitStatus;
                        break;
                    }
                    _ => {}
                },
                Ok(None) => {
                    break;
                }
                Err(_) => {
                    warn!("Timeout");
                    end_reason = CommandEndReason::Timeout;
                    break;
                }
            }
        }

        let raw_output = output;
        let displayed_output = TerminalOutputParser::clean_output(&raw_output, cmd);
        let prompt_cwd = TerminalOutputParser::extract_cwd_from_prompt(&raw_output);
        let cwd = if is_cd_command(cmd) {
            match Self::query_cwd_on_channel(channel).await {
                Ok(Some(cwd)) => Some(cwd),
                Ok(None) => {
                    warn!(
                        "Backend returned no CWD after command {:?}; using prompt CWD",
                        cmd
                    );
                    prompt_cwd
                }
                Err(error) => {
                    warn!(
                        "Failed to query CWD after command {:?}: {:?}; using prompt CWD",
                        cmd, error
                    );
                    prompt_cwd
                }
            }
        } else {
            prompt_cwd
        };

        drop(channel_lock);

        Ok(CommandExecutionResult {
            raw_output,
            displayed_output,
            cwd,
            first_response_timestamp: first_response_timestamp.unwrap_or(Utc::now()),
            first_response_latency_ms: first_response_latency
                .unwrap_or(start.elapsed().as_millis() as i64),
            prompt_returned: matches!(end_reason, CommandEndReason::Prompt),
            end_reason,
        })
    }

    pub(crate) async fn close(&self) -> Result<()> {
        if let Some(channel) = self.channel.lock().await.take()
            && let Err(e) = channel.eof().await
        {
            warn!("Failed to send EOF to backend channel: {:?}", e);
        }

        let handle = self.handle.lock().await;
        handle
            .disconnect(russh::Disconnect::ByApplication, "", "")
            .await?;

        Ok(())
    }

    pub(crate) async fn send_tab_completion(&self, current_buffer: &str) -> Result<Vec<u8>> {
        let mut channel_lock = self.channel.lock().await;
        let channel = channel_lock.as_mut().context("Channel not opened")?;

        let clear_line = format!("\x15{}\t", current_buffer);
        channel
            .data(clear_line.as_bytes())
            .await
            .context("Failed to send buffer and tab")?;

        let mut output = Vec::new();

        loop {
            let wait_timeout = if output.is_empty() {
                Duration::from_secs(1)
            } else {
                Duration::from_millis(150)
            };

            match timeout(wait_timeout, channel.wait()).await {
                Ok(Some(msg)) => match msg {
                    ChannelMsg::Data { ref data } => {
                        output.extend_from_slice(data);
                    }
                    ChannelMsg::Eof => {
                        warn!("Channel EOF during tab completion");
                        break;
                    }
                    _ => {}
                },
                Ok(None) => break,
                Err(_) => {
                    break;
                }
            }
        }

        channel
            .data(&b"\x15"[..])
            .await
            .context("Failed to clear line after completion")?;

        let clear_timeout = Duration::from_millis(100);
        if let Ok(Some(ChannelMsg::Data { .. })) = timeout(clear_timeout, channel.wait()).await {}

        drop(channel_lock);
        Ok(output)
    }
}
