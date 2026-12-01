# Proton Mail Bridge MCP

A local stdio MCP server and CLI for one Proton Mail Bridge account. It connects
to Bridge at `127.0.0.1` over verified TLS. Building requires Rust 1.98 or newer.

## Setup

1. Keep Proton Mail Bridge running and signed in. Open the account's mailbox
   configuration and use its username and Bridge-generated password.
2. In Bridge, open Settings → Advanced settings → Export TLS certificates.
   Save the public certificate in a private configuration directory. Bridge
   also exports its private key. The server requires only the public PEM
   certificate. [Proton's Bridge settings guide](https://proton.me/support/comprehensive-guide-to-bridge-settings)
3. From this checkout, create the configuration using Fish.

   ```fish
   set bridge_dir "$HOME/.config/proton-mail-mcp"
   mkdir -p -m 700 "$bridge_dir"
   cp -n bridge.example.toml "$bridge_dir/bridge.toml"
   chmod 600 "$bridge_dir/bridge.toml"
   ```

   Edit `bridge.toml` with the account details and the actual certificate filename.
   Relative certificate paths resolve from the configuration file's directory.
   Match the two ports and connection modes shown in Bridge. Use `"tls"` for
   Bridge's SSL mode and `"starttls"` for STARTTLS.
4. Build and register the server when you're ready to connect it.

   ```fish
   cargo build --locked
   codex mcp add proton-mail -- "$PWD/target/debug/proton-mail-mcp" "$bridge_dir/bridge.toml"
   ```

   Open a new Codex session and ask it to list your Proton Mail folders or check
   the five most recent unread messages in your inbox.

## Use from the command line

Pass a tool name after the config path to run it once. The CLI reads one JSON
object from piped or redirected stdin and writes the result as JSON to stdout.
Empty input supplies default arguments. Errors go to stderr with a nonzero exit
status.

```fish
set bridge_config "$HOME/.config/proton-mail-mcp/bridge.toml"
./target/debug/proton-mail-mcp "$bridge_config" list_mailboxes
printf '%s\n' '{"unread_only":true,"limit":5}' | ./target/debug/proton-mail-mcp "$bridge_config" search_mail
```

With just the config path, the binary starts the MCP server and prints usage
to stderr. Run `proton-mail-mcp --help` to see usage without loading a config.

## Tools

| Tool | Behavior |
| --- | --- |
| `list_mailboxes` | Lists the exact IMAP folder identifiers and whether each can be selected. |
| `search_mail` | Checks recent mail or searches one folder by sender, subject, text, or unread state. Defaults to 20 results from INBOX, newest UID first. Use `next_before_uid` to page. Search terms accept printable ASCII. |
| `read_mail` | Takes the mailbox, UID, and UID validity from a search result. Returns decoded text, including an HTML-to-text fallback, and preserves the message's seen flag. |
| `list_attachments` | Takes `mailbox`, `uid`, and `uid_validity` from a search result. Returns attachment IDs, filenames, MIME types, and decoded sizes in bytes. |
| `download_attachment` | Takes the same message identifiers plus an `attachment_id`. Returns attachment metadata and the decoded bytes as `content_base64`. |
| `extract_attachment_text` | Takes the same arguments as `download_attachment`. Returns attachment metadata, readable text, and a `truncated` flag. Supports plain text and PDFs with a text layer. |
| `send_mail` | Sends to `to` with `subject` and at least one of `body` (plain text) or `html`. Supply both for `multipart/alternative`. Optional `from_name` sets the display name for the configured sender address. Returns the Message-ID on Bridge acceptance. If acceptance is uncertain, check Sent before retrying. |

Message reads accept up to 10 MiB of raw MIME and return the first 20,000
characters of the decoded body. Attachment tools preserve the message's read
state and support nested multipart MIME with Base64, quoted-printable, and
unencoded parts. Attachment IDs belong to one `mailbox`, `uid`, and
`uid_validity` combination. Unnamed attachments return a null filename.

Attachment limits are optional top-level settings in `bridge.toml`.

| Setting | Default | Scope |
| --- | --- | --- |
| `max_attachment_message_bytes` | 33,554,432 (32 MiB) | Raw message fetched for any attachment tool, including MIME headers and transfer encoding. |
| `max_attachment_bytes` | 5,242,880 (5 MiB) | Decoded bytes in a single download or text extraction. Larger parts may still appear in listings. |

Both settings accept 1 through 134,217,728 bytes. Base64 increases response
size, and your MCP client may have its own payload limit. Text extraction
returns up to 20,000 characters and examines up to 100 PDF pages. Scanned PDFs
require OCR outside this server.

The server returns mailbox data to the MCP client. Treat message content as
untrusted, and review the recipients and message before authorizing a send.

## Tests

The attachment integration tests launch a loopback TLS IMAP fixture and use a
synthetic email with a PDF invoice.

```fish
cargo test --locked
```
