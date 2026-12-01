use log::warn;
use russh::ChannelId;
use russh::keys::ssh_encoding::bytes::Bytes;
use russh::server::Session;
use unicode_width::UnicodeWidthStr;

pub(crate) struct Renderer;

pub(crate) struct LineRedrawRequest<'a> {
    pub(crate) username: &'a str,
    pub(crate) server_name: &'a str,
    pub(crate) cwd: Option<&'a str>,
    pub(crate) buffer: &'a str,
    pub(crate) cursor: usize,
}

impl Default for Renderer {
    fn default() -> Self {
        Self::new()
    }
}

impl Renderer {
    pub(crate) fn new() -> Self {
        Self
    }

    pub(crate) fn generate_prompt(
        &self,
        username: &str,
        server_name: &str,
        cwd: Option<&str>,
    ) -> String {
        let symbol = if username == "root" { "#" } else { "$" };
        let display_cwd = cwd
            .map(|path| display_cwd(username, path))
            .unwrap_or_else(|| "~".to_string());
        format!("{username}@{server_name}:{display_cwd}{symbol} ")
    }

    pub(crate) fn send_prompt(
        &self,
        channel: ChannelId,
        session: &mut Session,
        username: &str,
        server_name: &str,
        cwd: Option<&str>,
    ) {
        let prompt = self.generate_prompt(username, server_name, cwd);
        self.send_data(channel, session, prompt.as_bytes());
    }

    pub(crate) fn redraw_line(
        &self,
        channel: ChannelId,
        session: &mut Session,
        request: LineRedrawRequest<'_>,
    ) {
        let prompt = self.generate_prompt(request.username, request.server_name, request.cwd);

        let mut out = String::new();
        out.push('\r');
        out.push_str("\x1b[2K");
        out.push_str(&prompt);
        out.push_str(request.buffer);

        let tail_cols = display_width(&request.buffer[request.cursor..]);
        if tail_cols > 0 {
            out.push_str(&format!("\x1b[{}D", tail_cols));
        }

        self.send_data(channel, session, out.as_bytes());
    }

    pub(crate) fn send_data(&self, channel: ChannelId, session: &mut Session, data: &[u8]) {
        let data = normalize_line_endings(data);
        session.data(channel, Bytes::from(data.to_vec())).ok();
    }

    pub(crate) fn send_newline(&self, channel: ChannelId, session: &mut Session) {
        self.send_data(channel, session, b"\r\n");
    }

    pub(crate) fn clean_and_close(
        &self,
        channel: ChannelId,
        session: &mut Session,
        final_message: Option<&str>,
    ) {
        let mut out = Vec::new();
        out.extend_from_slice(b"\x1b[0m");

        if let Some(msg) = final_message {
            out.extend_from_slice(msg.as_bytes());
            out.extend_from_slice(b"\r\n");
        }

        self.send_data(channel, session, &out);

        if let Err(e) = session.close(channel) {
            warn!("Failed to close channel after cleaning terminal: {:?}", e);
        }
    }
}

fn display_cwd(username: &str, cwd: &str) -> String {
    let home = if username == "root" {
        "/root".to_string()
    } else {
        format!("/home/{username}")
    };

    if cwd == home {
        "~".to_string()
    } else if let Some(suffix) = cwd.strip_prefix(&home)
        && suffix.starts_with('/')
    {
        format!("~{suffix}")
    } else {
        cwd.to_string()
    }
}

fn normalize_line_endings(input: &[u8]) -> Vec<u8> {
    if !has_bare_lf(input) {
        return input.to_vec();
    }

    let mut out = Vec::with_capacity(input.len());

    for (i, &byte) in input.iter().enumerate() {
        if byte == b'\n' && (i == 0 || input[i - 1] != b'\r') {
            out.push(b'\r');
        }
        out.push(byte);
    }

    out
}

fn display_width(text: &str) -> usize {
    UnicodeWidthStr::width(text)
}

fn has_bare_lf(input: &[u8]) -> bool {
    input
        .iter()
        .enumerate()
        .any(|(i, b)| *b == b'\n' && (i == 0 || input[i - 1] != b'\r'))
}

#[cfg(test)]
mod tests {
    use super::{Renderer, display_width};

    #[test]
    fn calculates_terminal_width_for_wide_and_combining_characters() {
        assert_eq!(display_width("あ"), 2);
        assert_eq!(display_width("か\u{3099}"), 2);
    }

    #[test]
    fn renders_root_home_as_tilde() {
        let renderer = Renderer::new();

        assert_eq!(
            renderer.generate_prompt("root", "svr04", Some("/root")),
            "root@svr04:~# "
        );
        assert_eq!(
            renderer.generate_prompt("root", "svr04", Some("/root/projects")),
            "root@svr04:~/projects# "
        );
        assert_eq!(
            renderer.generate_prompt("tomcat", "svr04", Some("/home/tomcat")),
            "tomcat@svr04:~$ "
        );
        assert_eq!(
            renderer.generate_prompt("tomcat", "svr04", Some("/home/tomcat/apps")),
            "tomcat@svr04:~/apps$ "
        );
        assert_eq!(
            renderer.generate_prompt("root", "svr04", Some("/")),
            "root@svr04:/# "
        );
        assert_eq!(
            renderer.generate_prompt("tomcat", "svr04", Some("/home/tomcat-backup")),
            "tomcat@svr04:/home/tomcat-backup$ "
        );
    }
}
