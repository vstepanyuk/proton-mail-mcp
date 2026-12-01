//! Provides access to Proton Mail Bridge over MCP stdio or a one-shot CLI.
mod attachment;
mod bridge;
mod mcp;

use std::io::{self, IsTerminal, Write};

use anyhow::{Context, Result, ensure};

const USAGE: &str = r#"Usage
  proton-mail-mcp <config.toml>             Start MCP over stdio
  proton-mail-mcp <config.toml> <tool>      Run one tool with JSON arguments from stdin

Register MCP with Codex
  codex mcp add proton-mail -- /path/to/proton-mail-mcp /path/to/bridge.toml

Run directly
  proton-mail-mcp bridge.toml list_mailboxes
  printf '%s\n' '{"unread_only":true,"limit":5}' | proton-mail-mcp bridge.toml search_mail

Tools
  list_mailboxes           List available folders
  search_mail              Check or search mail by mailbox, from, subject, text, or unread_only
  read_mail                Read a message by mailbox, uid, and uid_validity
  list_attachments         List attachments by mailbox, uid, and uid_validity
  download_attachment      Return an attachment by its attachment_id
  extract_attachment_text  Extract text from a PDF or plain-text attachment
  send_mail                Send using to (an array), subject, body and/or html, and optional from_name"#;

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let path = args.next().context(USAGE)?;
    if matches!(path.to_str(), Some("--help" | "-h")) {
        println!("{USAGE}");
        return Ok(());
    }
    let tool = args.next();
    ensure!(args.next().is_none(), "{USAGE}");

    let server = mcp::MailServer::new(bridge::Bridge::from_file(path.as_ref())?);
    if let Some(tool) = tool {
        return run_cli(
            &server,
            tool.into_string().ok().context("tool name must be UTF-8")?,
        )
        .await;
    }

    eprintln!("Proton Mail Bridge MCP is ready for a client on stdio.\n\n{USAGE}");
    server.serve_stdio().await
}

async fn run_cli(server: &mcp::MailServer, tool: String) -> Result<()> {
    let stdin = io::stdin();
    let input = if stdin.is_terminal() {
        String::new()
    } else {
        io::read_to_string(stdin.lock()).context("could not read JSON arguments from stdin")?
    };
    let arguments = if input.trim().is_empty() {
        serde_json::Map::new()
    } else {
        serde_json::from_str(&input).map_err(|error| {
            anyhow::anyhow!(
                "expected a JSON object on stdin at line {}, column {}",
                error.line(),
                error.column()
            )
        })?
    };
    let output = server
        .call(&tool, serde_json::Value::Object(arguments))
        .await?;
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &output)?;
    writeln!(stdout)?;
    Ok(())
}
