use std::{
    fs,
    io::{BufRead, BufReader, ErrorKind, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rig::tool::rmcp::rmcp::{
    RoleClient, ServiceExt,
    model::{CallToolRequestParams, CallToolResult},
    service::RunningService,
};
use rustls::{ServerConfig, ServerConnection, StreamOwned, pki_types::PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::{
    process::{Child, Command},
    time::timeout,
};

const MESSAGE: &[u8] = include_bytes!("fixtures/invoice.eml");
const FETCH: &str = "UID FETCH 7 (UID FLAGS RFC822.SIZE BODY.PEEK[]<0.";
const TIMEOUT: Duration = Duration::from_secs(8);

#[tokio::test]
async fn lists_downloads_and_extracts_nested_attachments_without_marking_seen() -> Result<()> {
    let fixture = ImapFixture::start()?;
    let mcp = fixture.connect("").await?;
    let tools = timeout(TIMEOUT, mcp.client.list_all_tools()).await??;
    for (name, needs_attachment_id) in [
        ("list_attachments", false),
        ("download_attachment", true),
        ("extract_attachment_text", true),
    ] {
        let tool = tools
            .iter()
            .find(|tool| tool.name == name)
            .context("attachment tool missing")?;
        assert_eq!(
            tool.annotations
                .as_ref()
                .and_then(|value| value.read_only_hint),
            Some(true)
        );
        let mut expected = vec![json!("mailbox"), json!("uid"), json!("uid_validity")];
        if needs_attachment_id {
            expected.push(json!("attachment_id"));
        }
        let required = tool.input_schema["required"]
            .as_array()
            .context("missing required fields")?;
        assert_eq!(required.len(), expected.len());
        assert!(expected.iter().all(|field| required.contains(field)));
    }

    let listed = mcp.call("list_attachments", message_args()).await?;
    let attachments = output(&listed)["attachments"]
        .as_array()
        .context("missing attachments")?;
    assert_eq!(attachments.len(), 3);
    let invoice_base64: String = str::from_utf8(MESSAGE)?
        .split_once("filename=\"invoice.pdf\"\r\n")
        .context("fixture has no invoice")?
        .1
        .split_once("\r\n\r\n")
        .context("fixture has no invoice body")?
        .1
        .split("\r\n\r\n--fixture-nested")
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect();
    let invoice = STANDARD.decode(invoice_base64)?;
    for (index, filename, mime, bytes, expected_text) in [
        (
            1,
            json!("invoice.pdf"),
            "application/pdf",
            invoice.as_slice(),
            Some("Total due: EUR 123.45"),
        ),
        (
            2,
            json!("notes.txt"),
            "text/plain",
            b"Caf\xe9 billing notes\r\n".as_slice(),
            Some("Café billing notes"),
        ),
        (
            3,
            Value::Null,
            "application/octet-stream",
            b"\x00\x01\xff".as_slice(),
            None,
        ),
    ] {
        let metadata = json!({"attachment_id": index, "filename": filename, "mime_type": mime, "size_bytes": bytes.len()});
        assert!(attachments.contains(&metadata));
        let download = mcp
            .call("download_attachment", attachment_args(index))
            .await?;
        assert_eq!(output(&download)["attachment"], metadata);
        let encoded = output(&download)["content_base64"]
            .as_str()
            .context("missing attachment content")?;
        assert_eq!(STANDARD.decode(encoded)?, bytes);

        let extracted = mcp
            .call("extract_attachment_text", attachment_args(index))
            .await?;
        if let Some(expected_text) = expected_text {
            let result = output(&extracted);
            assert_eq!(result["attachment"], metadata);
            assert_eq!(result["truncated"], false);
            assert!(
                result["text"]
                    .as_str()
                    .unwrap_or_default()
                    .contains(expected_text)
            );
        } else {
            assert_error(&extracted, "supports application/pdf and text/plain");
        }
    }

    let unknown = mcp
        .call("download_attachment", attachment_args(999))
        .await?;
    assert_error(&unknown, "attachment_id was not found");
    let mut stale = message_args();
    stale["uid_validity"] = json!(43);
    assert_error(
        &mcp.call("list_attachments", stale).await?,
        "mailbox IDs changed",
    );
    mcp.finish().await?;

    let mut fetch_limits = vec![Some(32 * 1024 * 1024); 8];
    fetch_limits.push(None);
    assert_eq!(fixture.finish()?, fetch_limits);
    Ok(())
}

#[tokio::test]
async fn enforces_attachment_and_message_limits() -> Result<()> {
    let fixture = ImapFixture::start()?;
    let mcp = fixture.connect("max_attachment_bytes = 8").await?;
    let listed = mcp.call("list_attachments", message_args()).await?;
    assert_eq!(output(&listed)["max_attachment_bytes"], 8);
    assert_eq!(output(&listed)["attachments"][0]["filename"], "invoice.pdf");
    for name in ["download_attachment", "extract_attachment_text"] {
        assert_error(
            &mcp.call(name, attachment_args(1)).await?,
            "decoded size limit of 8 bytes",
        );
    }
    mcp.finish().await?;

    let mcp = fixture
        .connect("max_attachment_message_bytes = 100")
        .await?;
    assert_error(
        &mcp.call("list_attachments", message_args()).await?,
        "raw fetch limit of 100 bytes",
    );
    mcp.finish().await?;
    let default_limit = Some(32 * 1024 * 1024);
    assert_eq!(
        fixture.finish()?,
        [default_limit, default_limit, default_limit, Some(100)]
    );
    Ok(())
}

fn message_args() -> Value {
    json!({"mailbox": "INBOX", "uid": 7, "uid_validity": 42})
}

fn attachment_args(id: u32) -> Value {
    let mut args = message_args();
    args["attachment_id"] = json!(id);
    args
}

fn output(result: &CallToolResult) -> &Value {
    assert_eq!(result.is_error, Some(false), "{result:?}");
    result
        .structured_content
        .as_ref()
        .expect("missing structured content")
}

fn assert_error(result: &CallToolResult, message: &str) {
    assert_eq!(result.is_error, Some(true), "{result:?}");
    let text = result
        .content
        .first()
        .and_then(|block| block.as_text())
        .expect("missing error text");
    assert!(text.text.contains(message), "{}", text.text);
}

struct ImapFixture {
    directory: tempfile::TempDir,
    address: SocketAddr,
    stopped: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<Vec<Option<usize>>>>>,
}

impl ImapFixture {
    fn start() -> Result<Self> {
        let directory = tempfile::tempdir()?;
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![Ipv4Addr::LOCALHOST.to_string()])?;
        params
            .distinguished_name
            .push(DnType::CommonName, "127.0.0.1");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let certificate = params.self_signed(&key)?;
        fs::write(directory.path().join("cert.pem"), certificate.pem())?;
        let tls = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![certificate.der().clone()],
                    PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                )?,
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = listener.local_addr()?;
        let stopped = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stopped);
        let worker = thread::spawn(move || {
            let mut fetch_limits = Vec::new();
            for socket in listener.incoming() {
                if stopping.load(Ordering::Acquire) {
                    break;
                }
                fetch_limits.push(serve_imap(socket?, Arc::clone(&tls))?);
            }
            Ok(fetch_limits)
        });
        Ok(Self {
            directory,
            address,
            stopped,
            worker: Some(worker),
        })
    }

    async fn connect(&self, limits: &str) -> Result<Mcp> {
        let path = self.directory.path().join("bridge.toml");
        fs::write(
            &path,
            format!(
                "username = \"fixture@example.test\"\npassword = \"fixture\"\ncertificate = \"cert.pem\"\nimap_security = \"tls\"\nimap_port = {}\n{limits}\n",
                self.address.port()
            ),
        )?;
        let mut child = Command::new(env!("CARGO_BIN_EXE_proton-mail-mcp"))
            .arg(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let input = child.stdin.take().context("missing MCP stdin")?;
        let output = child.stdout.take().context("missing MCP stdout")?;
        let client = timeout(TIMEOUT, ().serve((output, input))).await??;
        Ok(Mcp { child, client })
    }

    fn finish(mut self) -> Result<Vec<Option<usize>>> {
        self.stop()
    }

    fn stop(&mut self) -> Result<Vec<Option<usize>>> {
        let Some(worker) = self.worker.take() else {
            return Ok(Vec::new());
        };
        self.stopped.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.address, TIMEOUT);
        worker
            .join()
            .map_err(|_| anyhow::anyhow!("IMAP fixture panicked"))?
    }
}

impl Drop for ImapFixture {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn serve_imap(socket: TcpStream, tls: Arc<ServerConfig>) -> Result<Option<usize>> {
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    let mut stream = BufReader::new(StreamOwned::new(ServerConnection::new(tls)?, socket));
    stream.get_mut().write_all(b"* OK IMAP fixture ready\r\n")?;
    let mut line = String::new();
    let mut fetched = None;
    loop {
        line.clear();
        match stream.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(error.into()),
        }
        let (tag, command) = line
            .trim_end()
            .split_once(' ')
            .context("invalid IMAP command")?;
        let reply = stream.get_mut();
        match command {
            "LOGIN \"fixture@example.test\" \"fixture\"" => {}
            "EXAMINE \"INBOX\"" => {
                reply.write_all(b"* 1 EXISTS\r\n* OK [UIDVALIDITY 42] UIDs valid\r\n")?
            }
            "LOGOUT" => {
                write!(reply, "* BYE\r\n{tag} OK logout\r\n")?;
                break;
            }
            command => {
                let limit: usize = command
                    .strip_prefix(FETCH)
                    .and_then(|part| part.strip_suffix(">)"))
                    .context("fixture expected a read-only UID FETCH with BODY.PEEK")?
                    .parse()?;
                let body = &MESSAGE[..MESSAGE.len().min(limit)];
                write!(
                    reply,
                    "* 1 FETCH (UID 7 FLAGS () RFC822.SIZE {} BODY[]<0> {{{}}}\r\n",
                    MESSAGE.len(),
                    body.len()
                )?;
                reply.write_all(body)?;
                reply.write_all(b")\r\n")?;
                ensure!(
                    fetched.replace(limit).is_none(),
                    "unexpected second fetch in IMAP session"
                );
            }
        }
        write!(reply, "{tag} OK [READ-ONLY] done\r\n")?;
    }
    Ok(fetched)
}

struct Mcp {
    child: Child,
    client: RunningService<RoleClient, ()>,
}

impl Mcp {
    async fn call(&self, name: &'static str, arguments: Value) -> Result<CallToolResult> {
        let params =
            CallToolRequestParams::new(name).with_arguments(serde_json::from_value(arguments)?);
        Ok(timeout(TIMEOUT, self.client.call_tool(params)).await??)
    }

    async fn finish(mut self) -> Result<()> {
        timeout(TIMEOUT, self.client.cancel()).await??;
        let status = timeout(TIMEOUT, self.child.wait()).await??;
        ensure!(status.success(), "MCP process exited with {status}");
        Ok(())
    }
}
