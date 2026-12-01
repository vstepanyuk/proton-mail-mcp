//! Authenticates to Bridge over verified loopback TLS and performs mail operations.

use std::{
    io::{BufRead, BufReader, Read as _, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    num::{NonZeroU16, NonZeroU32},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use imap::{Client, Session, types::Flag};
use imap_proto::NameAttribute;
use lettre::transport::smtp::{
    authentication::Credentials,
    client::{Certificate, CertificateStore, Tls, TlsParameters},
};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, MultiPart, SinglePart},
};
use mail_parser::{AddressList, MessageParser};
use native_tls::{TlsConnector, TlsStream};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

use crate::attachment::{self, AttachmentList, Download, ExtractedText};

const HOST: &str = "127.0.0.1";
/// Bounds each operation so a stalled Bridge cannot leave a tool call hanging.
pub(crate) const MAIL_TIMEOUT: Duration = Duration::from_secs(30);
/// Bounds downloads of raw messages that may contain attachments.
const MAX_MESSAGE_BYTES: usize = 10 * 1024 * 1024;
/// Keeps one message body within a practical MCP response size.
const MAX_BODY_CHARS: usize = 20_000;
/// Caps configured message fetch limits to bound memory used by IMAP and MIME parsing.
const MAX_CONFIGURED_ATTACHMENT_BYTES: usize = 128 * 1024 * 1024;

type ImapSession = Session<TlsStream<TcpStream>>;

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Security {
    #[default]
    Starttls,
    Tls,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    username: String,
    password: String,
    from: Option<String>,
    certificate: PathBuf,
    #[serde(default = "imap_port")]
    imap_port: NonZeroU16,
    #[serde(default = "smtp_port")]
    smtp_port: NonZeroU16,
    #[serde(default)]
    imap_security: Security,
    #[serde(default)]
    smtp_security: Security,
    #[serde(default = "attachment_limit")]
    max_attachment_bytes: usize,
    #[serde(default = "attachment_message_limit")]
    max_attachment_message_bytes: usize,
}

fn imap_port() -> NonZeroU16 {
    NonZeroU16::new(1143).expect("default IMAP port is nonzero")
}
fn smtp_port() -> NonZeroU16 {
    NonZeroU16::new(1025).expect("default SMTP port is nonzero")
}
fn attachment_limit() -> usize {
    5 * 1024 * 1024
}
fn attachment_message_limit() -> usize {
    32 * 1024 * 1024
}

/// Holds one account's credentials and verified TLS clients.
pub(crate) struct Bridge {
    config: Config,
    from: Mailbox,
    imap_tls: TlsConnector,
    smtp: AsyncSmtpTransport<Tokio1Executor>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Search {
    /// Mailbox name from list_mailboxes. Defaults to INBOX.
    mailbox: Option<String>,
    /// Printable ASCII substring of the sender.
    from: Option<String>,
    /// Printable ASCII substring of the subject.
    subject: Option<String>,
    /// Printable ASCII substring to match in headers or body.
    text: Option<String>,
    /// Restrict results to unread messages.
    #[serde(default)]
    unread_only: bool,
    /// Maximum results, in descending UID order. Defaults to 20.
    #[schemars(range(min = 1, max = 100))]
    limit: Option<u16>,
    /// Return only UIDs smaller than this search pagination cursor.
    before_uid: Option<NonZeroU32>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Read {
    /// Exact mailbox name returned by search_mail.
    mailbox: String,
    /// UID returned by search_mail.
    uid: NonZeroU32,
    /// Mailbox UID validity value returned by search_mail.
    uid_validity: NonZeroU32,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct AttachmentRequest {
    /// Exact mailbox name returned by search_mail.
    mailbox: String,
    /// Message UID returned by search_mail.
    uid: NonZeroU32,
    /// Mailbox UID validity returned by search_mail.
    uid_validity: NonZeroU32,
    /// Attachment ID returned by list_attachments for this message.
    attachment_id: NonZeroU32,
}

impl AttachmentRequest {
    fn into_parts(self) -> (Read, NonZeroU32) {
        (
            Read {
                mailbox: self.mailbox,
                uid: self.uid,
                uid_validity: self.uid_validity,
            },
            self.attachment_id,
        )
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("anyOf" = [
    {"required": ["body"], "properties": {"body": {"type": "string"}}},
    {"required": ["html"], "properties": {"html": {"type": "string"}}}
]))]
pub(crate) struct Send {
    /// Recipient email addresses.
    #[schemars(length(min = 1, max = 50))]
    to: Vec<String>,
    /// Single-line message subject.
    subject: String,
    /// Optional display name for the configured sender address.
    from_name: Option<String>,
    /// Plain-text message body or fallback for the HTML version.
    body: Option<String>,
    /// HTML message body. Supply body as well to include a plain-text alternative.
    html: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct Mailboxes {
    mailboxes: Vec<Folder>,
}

#[derive(Serialize)]
struct Folder {
    name: String,
    selectable: bool,
}

#[derive(Serialize)]
pub(crate) struct SearchResults {
    mailbox: String,
    uid_validity: NonZeroU32,
    messages: Vec<Summary>,
    next_before_uid: Option<u32>,
}

#[derive(Serialize)]
struct Summary {
    uid: u32,
    seen: bool,
    from: Vec<String>,
    subject: Option<String>,
    date: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct ReadResult {
    mailbox: String,
    uid_validity: NonZeroU32,
    #[serde(flatten)]
    summary: Summary,
    to: Vec<String>,
    body: String,
    body_truncated: bool,
}

#[derive(Serialize)]
pub(crate) struct SendResult {
    accepted: bool,
    message_id: String,
}

impl Bridge {
    /// Loads one account and trusts its exported Bridge certificate.
    ///
    /// # Errors
    ///
    /// Returns an error for unreadable files, invalid configuration, or unusable TLS settings.
    pub(crate) fn from_file(path: &Path) -> Result<Self> {
        let config_text =
            std::fs::read_to_string(path).context("could not read Bridge configuration")?;
        // A TOML parse error can quote the source line containing the password.
        let config: Config = toml::from_str(&config_text).map_err(|error| {
            anyhow::anyhow!("invalid Bridge configuration at bytes {:?}", error.span())
        })?;
        ensure!(
            !config.username.is_empty() && !config.password.is_empty(),
            "Bridge username and password are required"
        );
        for (setting, value) in [
            ("max_attachment_bytes", config.max_attachment_bytes),
            (
                "max_attachment_message_bytes",
                config.max_attachment_message_bytes,
            ),
        ] {
            ensure!(
                (1..=MAX_CONFIGURED_ATTACHMENT_BYTES).contains(&value),
                "{setting} must be between 1 and {MAX_CONFIGURED_ATTACHMENT_BYTES} bytes"
            );
        }
        let from = config
            .from
            .as_deref()
            .unwrap_or(&config.username)
            .parse::<Mailbox>()
            .context("invalid configured sender address")?;

        let certificate_path = path
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .join(&config.certificate);
        let pem = std::fs::read(certificate_path).context("could not read Bridge certificate")?;
        let root =
            native_tls::Certificate::from_pem(&pem).context("invalid Bridge PEM certificate")?;
        let imap_tls = native_tls::TlsConnector::builder()
            .disable_built_in_roots(true)
            .add_root_certificate(root)
            .build()
            .context("could not configure IMAP TLS")?;
        let smtp_parameters = TlsParameters::builder(HOST.to_owned())
            .certificate_store(CertificateStore::None)
            .add_root_certificate(
                Certificate::from_pem(&pem).context("invalid SMTP PEM certificate")?,
            )
            .build_native()
            .context("could not configure SMTP TLS")?;
        let smtp_tls = match config.smtp_security {
            Security::Starttls => Tls::Required(smtp_parameters),
            Security::Tls => Tls::Wrapper(smtp_parameters),
        };
        let smtp = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(HOST)
            .port(config.smtp_port.get())
            .tls(smtp_tls)
            .credentials(Credentials::new(
                config.username.clone(),
                config.password.clone(),
            ))
            .timeout(Some(MAIL_TIMEOUT))
            .build();
        Ok(Self {
            config,
            from,
            imap_tls,
            smtp,
        })
    }

    fn imap(&self) -> Result<ImapSession> {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, self.config.imap_port.get()));
        let tcp = TcpStream::connect_timeout(&address, MAIL_TIMEOUT).context(
            "could not connect to Bridge IMAP; check the port and that Bridge is running",
        )?;
        tcp.set_read_timeout(Some(MAIL_TIMEOUT))?;
        tcp.set_write_timeout(Some(MAIL_TIMEOUT))?;
        let tcp = match self.config.imap_security {
            Security::Starttls => upgrade_imap(tcp)
                .context("Bridge IMAP STARTTLS failed; check the configured connection mode")?,
            Security::Tls => tcp,
        };
        let tls = self
            .imap_tls
            .connect(HOST, tcp)
            .context("Bridge IMAP TLS failed; check the certificate and connection mode")?;
        let mut client = Client::new(tls);
        if matches!(self.config.imap_security, Security::Tls) {
            client
                .read_greeting()
                .context("could not read Bridge IMAP greeting")?;
        }
        client
            .login(&self.config.username, &self.config.password)
            .map_err(|_| {
                anyhow::anyhow!(
                    "Bridge IMAP login failed; check the Bridge username and generated password"
                )
            })
    }

    /// Lists the account's IMAP mailbox identifiers.
    ///
    /// # Errors
    ///
    /// Returns an error if Bridge cannot be reached, authenticated, or queried.
    pub(crate) fn list(&self) -> Result<Mailboxes> {
        let mut session = self.imap()?;
        let names = session
            .list(None, Some("\"*\""))
            .context("could not list Bridge mailboxes")?;
        let mut mailboxes = names
            .iter()
            .map(|name| Folder {
                name: name.name().to_owned(),
                selectable: !name.attributes().contains(&NameAttribute::NoSelect),
            })
            .collect::<Vec<_>>();
        mailboxes.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        Ok(Mailboxes { mailboxes })
    }

    /// Searches one mailbox and returns a page of message summaries and its UID validity.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid filters, an unavailable mailbox, or Bridge failures.
    pub(crate) fn search(&self, args: Search) -> Result<SearchResults> {
        let limit = usize::from(args.limit.unwrap_or(20));
        ensure!(
            (1..=100).contains(&limit),
            "limit must be between 1 and 100"
        );
        let query = search_query(&args)?;
        let mailbox = args.mailbox.as_deref().unwrap_or("INBOX");
        let mut session = self.imap()?;
        let uid_validity = examine(&mut session, mailbox)?;
        let mut uids: Vec<_> = session
            .uid_search(query)
            .context("Bridge IMAP search failed")?
            .into_iter()
            .filter(|&uid| uid != 0 && args.before_uid.is_none_or(|before| uid < before.get()))
            .collect();
        uids.sort_unstable_by(|a, b| b.cmp(a));
        let next_before_uid = (uids.len() > limit).then(|| uids[limit - 1]);
        uids.truncate(limit);

        let mut messages = Vec::with_capacity(uids.len());
        if !uids.is_empty() {
            let uid_set = uids
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let fetched = session
                .uid_fetch(uid_set, "(UID FLAGS BODY.PEEK[HEADER]<0.16384>)")
                .context("could not fetch message summaries")?;
            let parser = MessageParser::default();
            for item in fetched.iter() {
                if let Some(uid) = item.uid.filter(|uid| uids.contains(uid))
                    && let Some(headers) = item.header()
                {
                    messages.push(summary(
                        uid,
                        item.flags().contains(&Flag::Seen),
                        parser.parse_headers(headers).as_ref(),
                    ));
                }
            }
            messages.sort_unstable_by_key(|item| std::cmp::Reverse(item.uid));
        }
        Ok(SearchResults {
            mailbox: mailbox.to_owned(),
            uid_validity,
            messages,
            next_before_uid,
        })
    }

    /// Reads one message with a matching UID validity and preserves its read status.
    ///
    /// # Errors
    ///
    /// Returns an error if the message is missing, stale, oversized, or unavailable.
    pub(crate) fn read(&self, args: Read) -> Result<ReadResult> {
        let (summary, to, body, body_truncated) =
            self.with_message(&args, MAX_MESSAGE_BYTES, |raw, seen| {
                let parsed = MessageParser::default()
                    .parse(raw)
                    .context("could not parse message")?;
                let body = parsed.body_text(0).unwrap_or_default();
                let cutoff = body
                    .char_indices()
                    .nth(MAX_BODY_CHARS)
                    .map(|(index, _)| index);
                Ok((
                    summary(args.uid.get(), seen, Some(&parsed)),
                    addresses(parsed.to()),
                    body[..cutoff.unwrap_or(body.len())].to_owned(),
                    cutoff.is_some(),
                ))
            })?;
        Ok(ReadResult {
            mailbox: args.mailbox,
            uid_validity: args.uid_validity,
            summary,
            to,
            body,
            body_truncated,
        })
    }

    /// Lists attachments without changing the message's read status.
    ///
    /// # Errors
    ///
    /// Returns an error if the message is unavailable, oversized, or unparseable.
    pub(crate) fn list_attachments(&self, args: Read) -> Result<AttachmentList> {
        self.with_message(&args, self.config.max_attachment_message_bytes, |raw, _| {
            attachment::list(raw, self.config.max_attachment_bytes)
        })
    }

    /// Returns one attachment's metadata and transfer-decoded bytes as Base64.
    ///
    /// # Errors
    ///
    /// Returns an error for stale message references, unknown attachments, invalid MIME, or size limits.
    pub(crate) fn download_attachment(&self, args: AttachmentRequest) -> Result<Download> {
        let (message, id) = args.into_parts();
        self.with_message(
            &message,
            self.config.max_attachment_message_bytes,
            |raw, _| attachment::download(raw, id, self.config.max_attachment_bytes),
        )
    }

    /// Extracts readable text from a PDF or plain-text attachment.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid references, decoding failures, unsupported types, or size limits.
    pub(crate) fn extract_attachment_text(&self, args: AttachmentRequest) -> Result<ExtractedText> {
        let (message, id) = args.into_parts();
        self.with_message(
            &message,
            self.config.max_attachment_message_bytes,
            |raw, _| attachment::extract_text(raw, id, self.config.max_attachment_bytes),
        )
    }

    fn with_message<T>(
        &self,
        args: &Read,
        max_bytes: usize,
        handle: impl FnOnce(&[u8], bool) -> Result<T>,
    ) -> Result<T> {
        let mut session = self.imap()?;
        let uid_validity = examine(&mut session, &args.mailbox)?;
        ensure!(
            uid_validity == args.uid_validity,
            "mailbox IDs changed; run search_mail again"
        );
        let fetch_query = format!("(UID FLAGS RFC822.SIZE BODY.PEEK[]<0.{max_bytes}>)");
        let fetched = session
            .uid_fetch(args.uid.to_string(), fetch_query)
            .context("could not fetch message")?;
        let item = fetched
            .iter()
            .find(|item| item.uid == Some(args.uid.get()) && item.body().is_some())
            .context("message was not found in this mailbox")?;
        let raw = item.body().context("Bridge omitted the message body")?;
        let size = usize::try_from(item.size.context("Bridge omitted the message size")?)?;
        ensure!(
            size <= max_bytes,
            "message exceeds the raw fetch limit of {max_bytes} bytes"
        );
        ensure!(raw.len() == size, "Bridge returned an incomplete message");

        let seen = item.flags().contains(&Flag::Seen);
        drop(session);
        handle(raw, seen)
    }

    /// Submits an email and returns the Message-ID on SMTP acceptance.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid input or SMTP failure. A transport failure can leave acceptance unknown.
    pub(crate) async fn send(&self, args: Send) -> Result<SendResult> {
        let message = args.into_message(&self.from)?;
        let message_id = message
            .headers()
            .get_raw("Message-ID")
            .context("message is missing its Message-ID")?
            .to_owned();
        let result = timeout(MAIL_TIMEOUT, self.smtp.send(message))
            .await
            .context("SMTP timed out; acceptance is unknown. Check Sent before retrying")?;
        match result {
            Ok(_) => Ok(SendResult {
                accepted: true,
                message_id,
            }),
            Err(error) if error.is_permanent() || error.is_transient() => {
                anyhow::bail!(
                    "Bridge SMTP rejected the submission; check account settings and recipients"
                )
            }
            Err(_) => anyhow::bail!(
                "Bridge SMTP connection or submission failed; check Bridge settings and check Sent before retrying"
            ),
        }
    }
}

impl Send {
    fn into_message(self, from: &Mailbox) -> Result<Message> {
        ensure!(
            (1..=50).contains(&self.to.len()),
            "to must contain 1 to 50 recipient addresses"
        );
        ensure!(
            !self.subject.chars().any(char::is_control),
            "subject must be a single line without control characters"
        );
        let mut from = from.clone();
        if let Some(name) = self.from_name {
            ensure!(
                !name.trim().is_empty() && !name.chars().any(char::is_control),
                "from_name must be nonempty and contain no control characters"
            );
            from.name = Some(name);
        }
        let mut draft = Message::builder()
            .from(from)
            .subject(self.subject)
            .message_id(None);
        for recipient in self.to {
            let address = recipient
                .parse()
                .context("invalid recipient email address")?;
            draft = draft.to(Mailbox::new(None, address));
        }
        match (self.body, self.html) {
            (Some(body), Some(html)) => {
                draft.multipart(MultiPart::alternative_plain_html(body, html))
            }
            (Some(body), None) => draft.singlepart(SinglePart::plain(body)),
            (None, Some(html)) => draft.singlepart(SinglePart::html(html)),
            (None, None) => anyhow::bail!("provide body, html, or both"),
        }
        .context("could not build message")
    }
}

fn upgrade_imap(tcp: TcpStream) -> Result<TcpStream> {
    /// Bounds the greeting and STARTTLS response before authenticating the server.
    const MAX_PLAINTEXT_BYTES: u64 = 8192;
    let mut reader = BufReader::new(tcp).take(MAX_PLAINTEXT_BYTES);
    let mut line = Vec::new();
    reader.read_until(b'\n', &mut line)?;
    ensure!(
        matches!(line.split(|&byte| byte == b' ').nth(1), Some(status) if status.eq_ignore_ascii_case(b"OK"))
            && line.starts_with(b"* ")
            && line.ends_with(b"\r\n"),
        "Bridge IMAP did not greet the client"
    );
    reader.get_mut().get_mut().write_all(b"MCP0 STARTTLS\r\n")?;
    loop {
        line.clear();
        reader.read_until(b'\n', &mut line)?;
        ensure!(line.ends_with(b"\r\n"), "incomplete IMAP STARTTLS response");
        let mut fields = line
            .strip_suffix(b"\r\n")
            .unwrap_or_default()
            .split(|&byte| byte == b' ');
        match (fields.next(), fields.next()) {
            (Some(b"MCP0"), Some(status)) if status.eq_ignore_ascii_case(b"OK") => {
                return Ok(reader.into_inner().into_inner());
            }
            (Some(b"*"), Some(status)) if !status.eq_ignore_ascii_case(b"BYE") => {}
            _ => anyhow::bail!("Bridge IMAP did not accept STARTTLS"),
        }
    }
}

fn examine(session: &mut ImapSession, mailbox: &str) -> Result<NonZeroU32> {
    ensure!(
        !mailbox.is_empty() && mailbox.is_ascii() && !mailbox.chars().any(char::is_control),
        "use an exact IMAP mailbox name from list_mailboxes"
    );
    let status = session
        .examine(mailbox)
        .context("could not open mailbox read-only; check its name")?;
    status
        .uid_validity
        .and_then(NonZeroU32::new)
        .context("Bridge did not provide mailbox UID validity")
}

fn search_query(args: &Search) -> Result<String> {
    let mut query = if args.unread_only {
        String::from("UNSEEN")
    } else {
        String::from("ALL")
    };
    for (field, value) in [
        ("FROM", &args.from),
        ("SUBJECT", &args.subject),
        ("TEXT", &args.text),
    ] {
        if let Some(value) = value {
            ensure!(
                !value.is_empty()
                    && value.len() <= 512
                    && value.bytes().all(|byte| (32..=126).contains(&byte)),
                "search terms must contain 1 to 512 printable ASCII characters"
            );
            let quoted = value.replace('\\', "\\\\").replace('"', "\\\"");
            query.push_str(&format!(" {field} \"{quoted}\""));
        }
    }
    Ok(query)
}

fn summary(uid: u32, seen: bool, message: Option<&mail_parser::Message<'_>>) -> Summary {
    Summary {
        uid,
        seen,
        from: addresses(message.and_then(mail_parser::Message::from)),
        subject: message
            .and_then(mail_parser::Message::subject)
            .map(str::to_owned),
        date: message
            .and_then(mail_parser::Message::date)
            .map(|date| date.to_rfc3339()),
    }
}

fn addresses(list: Option<AddressList<'_>>) -> Vec<String> {
    list.into_iter()
        .flat_map(|list| list.mailboxes())
        .filter_map(|addr| addr.address().map(str::to_owned))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_terms_escape_quotes_and_backslashes() -> Result<()> {
        let args = serde_json::from_value(serde_json::json!({
            "unread_only": true,
            "from": "alice@example.test",
            "subject": r#"rail "tickets" \ booking"#,
        }))?;

        assert_eq!(
            search_query(&args)?,
            r#"UNSEEN FROM "alice@example.test" SUBJECT "rail \"tickets\" \\ booking""#
        );
        Ok(())
    }

    #[test]
    fn search_terms_reject_imap_command_boundaries() -> Result<()> {
        let args = serde_json::from_value(serde_json::json!({"text": "first\r\nsecond"}))?;
        assert!(search_query(&args).is_err());
        Ok(())
    }
}
