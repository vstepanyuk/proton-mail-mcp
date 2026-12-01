//! Identifies, decodes, and extracts text from attachments in a bounded MIME message.

use std::{borrow::Cow, num::NonZeroU32};

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use mail_parser::{Message, MessageParser, MessagePart, decoders::charsets::Charset};
use serde::Serialize;

/// Bounds the amount of extracted text returned to the caller.
const MAX_TEXT_CHARS: usize = 20_000;
/// Bounds PDF work even if many pages have little or no readable text.
const MAX_PDF_PAGES: usize = 100;
/// Limits decompressed page content and font maps during text extraction.
const MAX_PDF_PAGE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Serialize)]
pub(crate) struct AttachmentList {
    attachments: Vec<Metadata>,
    max_attachment_bytes: usize,
}

#[derive(Serialize)]
struct Metadata {
    attachment_id: usize,
    filename: Option<String>,
    mime_type: String,
    size_bytes: usize,
}

#[derive(Serialize)]
pub(crate) struct Download {
    attachment: Metadata,
    content_base64: String,
}

#[derive(Serialize)]
pub(crate) struct ExtractedText {
    attachment: Metadata,
    text: String,
    truncated: bool,
}

pub(crate) fn list(raw: &[u8], max_bytes: usize) -> Result<AttachmentList> {
    let message = parse(raw)?;
    let attachments = parts(&message)
        .enumerate()
        .map(|(index, part)| metadata(index + 1, &part, part.decoded_len()))
        .collect();
    Ok(AttachmentList {
        attachments,
        max_attachment_bytes: max_bytes,
    })
}

pub(crate) fn download(raw: &[u8], id: NonZeroU32, max_bytes: usize) -> Result<Download> {
    let message = parse(raw)?;
    let (index, part) = select(&message, id)?;
    let bytes = decode(&part, max_bytes)?;
    Ok(Download {
        attachment: metadata(index, &part, bytes.len()),
        content_base64: STANDARD.encode(bytes),
    })
}

pub(crate) fn extract_text(raw: &[u8], id: NonZeroU32, max_bytes: usize) -> Result<ExtractedText> {
    let message = parse(raw)?;
    let (index, part) = select(&message, id)?;
    let bytes = decode(&part, max_bytes)?;
    let attachment = metadata(index, &part, bytes.len());
    let (text, truncated) = match attachment.mime_type.as_str() {
        "application/pdf" => pdf_text(&bytes)?,
        "text/plain" => plain_text(&part, &bytes)?,
        _ => anyhow::bail!("text extraction supports application/pdf and text/plain attachments"),
    };
    ensure!(!text.trim().is_empty(), "attachment has no readable text");
    Ok(ExtractedText {
        attachment,
        text,
        truncated,
    })
}

fn parse(raw: &[u8]) -> Result<Message<'_>> {
    MessageParser::default()
        .parse(raw)
        .context("could not parse message MIME")
}

fn parts<'a>(message: &'a Message<'_>) -> impl Iterator<Item = MessagePart<'a>> {
    message.parts().filter(|part| {
        !part.is_multipart()
            && (part.is_attachment()
                || part.attachment_name().is_some()
                || part
                    .content_disposition()
                    .is_some_and(|disposition| disposition.is_attachment()))
    })
}

fn select<'a>(message: &'a Message<'_>, id: NonZeroU32) -> Result<(usize, MessagePart<'a>)> {
    let index = usize::try_from(id.get()).context("attachment_id is out of range")?;
    let part = parts(message)
        .nth(index - 1)
        .context("attachment_id was not found in this message; run list_attachments again")?;
    Ok((index, part))
}

fn metadata(id: usize, part: &MessagePart<'_>, size_bytes: usize) -> Metadata {
    let mime_type = part
        .content_type()
        .and_then(|kind| Some(format!("{}/{}", kind.ctype(), kind.subtype()?)))
        .unwrap_or_else(|| {
            if part.is_text() {
                "text/plain".into()
            } else {
                "application/octet-stream".into()
            }
        });
    Metadata {
        attachment_id: id,
        filename: part.attachment_name().map(str::to_owned),
        mime_type: mime_type.to_ascii_lowercase(),
        size_bytes,
    }
}

fn decode<'a>(part: &MessagePart<'a>, max_bytes: usize) -> Result<Cow<'a, [u8]>> {
    ensure!(
        part.decoded_len() <= max_bytes,
        "attachment exceeds the decoded size limit of {max_bytes} bytes"
    );
    let (bytes, problems) = part.decoded_checked();
    ensure!(
        problems.is_empty(),
        "attachment has malformed or unsupported MIME transfer encoding"
    );
    ensure!(
        bytes.len() <= max_bytes,
        "attachment exceeds the decoded size limit of {max_bytes} bytes"
    );
    Ok(bytes)
}

fn plain_text(part: &MessagePart<'_>, bytes: &[u8]) -> Result<(String, bool)> {
    ensure!(part.is_text(), "could not decode plain-text attachment");
    let charset = match part
        .content_type()
        .and_then(|kind| kind.attribute("charset"))
    {
        Some(label) => Charset::from_label(label.as_bytes())
            .context("plain-text attachment has an unsupported or invalid character encoding")?,
        None => Charset::default(),
    };
    // Transfer decoding already validated the bytes and provided their exact size.
    let (text, malformed) = charset.decode_checked(bytes);
    ensure!(
        !malformed,
        "plain-text attachment has an unsupported or invalid character encoding"
    );
    if let Some((cutoff, _)) = text.char_indices().nth(MAX_TEXT_CHARS) {
        Ok((text[..cutoff].to_owned(), true))
    } else {
        Ok((text.into_owned(), false))
    }
}

fn pdf_text(bytes: &[u8]) -> Result<(String, bool)> {
    let document = lopdf::Document::load_mem(bytes).map_err(|_| {
        anyhow::anyhow!("could not open PDF attachment; it may be damaged or password-protected")
    })?;
    ensure!(
        !document.is_encrypted(),
        "text extraction does not support encrypted PDFs"
    );
    let pages = document.get_pages();
    let mut text = String::new();
    for &page in pages.keys().take(MAX_PDF_PAGES) {
        let page_text = document.extract_text_with_limit(&[page], MAX_PDF_PAGE_BYTES)
            .map_err(|_| anyhow::anyhow!("could not extract PDF text on page {page}; PDF content may be invalid or exceed the page limit"))?;
        text.push_str(&page_text);
        if truncate_text(&mut text) {
            return Ok((text, true));
        }
    }
    ensure!(
        !text.trim().is_empty(),
        "PDF has no readable text layer in the pages examined; scanned PDFs require OCR"
    );
    Ok((text, pages.len() > MAX_PDF_PAGES))
}

fn truncate_text(text: &mut String) -> bool {
    if let Some((cutoff, _)) = text.char_indices().nth(MAX_TEXT_CHARS) {
        text.truncate(cutoff);
        true
    } else {
        false
    }
}
