//! Minimal streaming XML tokenizer for RPM repository metadata (`repomd.xml` and `primary.xml`).

use anyhow::{bail, Result};

/// An XML event emitted by [`parse_xml_events`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum XmlEvent {
    /// Opening tag (or self-closing tag when `self_closing` is true).
    Start {
        /// Local element name (with any namespace prefix stripped).
        name: String,
        /// Parsed attribute `(local_name, decoded_value)` pairs.
        attrs: Vec<(String, String)>,
        /// Whether the tag ended with `/>`.
        self_closing: bool,
    },
    /// Closing tag `</name>`.
    End {
        /// Local element name (with any namespace prefix stripped).
        name: String,
    },
    /// Character data between tags (with XML entities decoded).
    Text(String),
}

fn local_name(raw: &str) -> String {
    raw.rsplit_once(':')
        .map_or(raw, |(_, local)| local)
        .to_string()
}

fn decode_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp + 1..];
        let Some(semi) = rest.find(';') else {
            out.push('&');
            break;
        };
        let entity = &rest[..semi];
        rest = &rest[semi + 1..];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                if let Ok(code) = u32::from_str_radix(&entity[2..], 16) {
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                        continue;
                    }
                }
                out.push('&');
                out.push_str(entity);
                out.push(';');
            }
            _ if entity.starts_with('#') => {
                if let Ok(code) = entity[1..].parse::<u32>() {
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                        continue;
                    }
                }
                out.push('&');
                out.push_str(entity);
                out.push(';');
            }
            _ => {
                out.push('&');
                out.push_str(entity);
                out.push(';');
            }
        }
    }
    out.push_str(rest);
    out
}

fn parse_start_tag(tag_body: &str) -> Result<XmlEvent> {
    let trimmed = tag_body.trim();
    let (body, self_closing) = match trimmed.strip_suffix('/') {
        Some(b) => (b.trim_end(), true),
        None => (trimmed, false),
    };

    let bytes = body.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos == 0 {
        bail!("XML start tag missing element name");
    }
    let name = local_name(&body[..pos]);
    let mut attrs = Vec::new();

    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let key_start = pos;
        while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() && bytes[pos] != b'=' {
            pos += 1;
        }
        let attr_name = local_name(&body[key_start..pos]);
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] != b'=' {
            bail!("malformed XML attribute `{attr_name}` in `<{name}>`");
        }
        pos += 1; // '='
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() || (bytes[pos] != b'"' && bytes[pos] != b'\'') {
            bail!("unquoted XML attribute `{attr_name}` in `<{name}>`");
        }
        let quote = bytes[pos];
        pos += 1;
        let val_start = pos;
        while pos < bytes.len() && bytes[pos] != quote {
            pos += 1;
        }
        if pos >= bytes.len() {
            bail!("unterminated XML attribute `{attr_name}` in `<{name}>`");
        }
        let attr_val = decode_entities(&body[val_start..pos]);
        pos += 1; // closing quote
        attrs.push((attr_name, attr_val));
    }

    Ok(XmlEvent::Start {
        name,
        attrs,
        self_closing,
    })
}

/// Scans an XML document and invokes `on_event` for each start tag, end tag, and text node.
pub(crate) fn parse_xml_events<F>(input: &str, mut on_event: F) -> Result<()>
where
    F: FnMut(XmlEvent) -> Result<()>,
{
    let mut rest = input;
    while !rest.is_empty() {
        let Some(lt) = rest.find('<') else {
            on_event(XmlEvent::Text(decode_entities(rest)))?;
            break;
        };
        if lt > 0 {
            on_event(XmlEvent::Text(decode_entities(&rest[..lt])))?;
        }
        rest = &rest[lt + 1..];

        if let Some(after) = rest.strip_prefix("!--") {
            let Some(end) = after.find("-->") else {
                bail!("unterminated XML comment");
            };
            rest = &after[end + 3..];
        } else if let Some(after) = rest.strip_prefix("![CDATA[") {
            let Some(end) = after.find("]]>") else {
                bail!("unterminated XML CDATA section");
            };
            on_event(XmlEvent::Text(after[..end].to_string()))?;
            rest = &after[end + 3..];
        } else if let Some(after) = rest.strip_prefix('?') {
            let Some(end) = after.find("?>") else {
                bail!("unterminated XML processing instruction");
            };
            rest = &after[end + 2..];
        } else if let Some(after) = rest.strip_prefix('!') {
            let Some(end) = after.find('>') else {
                bail!("unterminated XML declaration");
            };
            rest = &after[end + 1..];
        } else if let Some(after) = rest.strip_prefix('/') {
            let Some(end) = after.find('>') else {
                bail!("unterminated XML closing tag");
            };
            let name = local_name(after[..end].trim());
            on_event(XmlEvent::End { name })?;
            rest = &after[end + 1..];
        } else {
            // Find the closing `>` outside attribute quotes.
            let bytes = rest.as_bytes();
            let mut quote: Option<u8> = None;
            let mut end = None;
            for (idx, &b) in bytes.iter().enumerate() {
                match quote {
                    Some(q) if b == q => quote = None,
                    None if b == b'"' || b == b'\'' => quote = Some(b),
                    None if b == b'>' => {
                        end = Some(idx);
                        break;
                    }
                    Some(_) | None => {}
                }
            }
            let Some(end_idx) = end else {
                bail!("unterminated XML opening tag");
            };
            let event = parse_start_tag(&rest[..end_idx])?;
            on_event(event)?;
            rest = &rest[end_idx + 1..];
        }
    }
    Ok(())
}

/// Returns the first attribute value with the given local name.
pub(crate) fn attr<'a>(attrs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_namespaced_elements_attributes_and_entities() {
        let xml = r#"<?xml version="1.0"?>
<!-- comment -->
<r:repomd xmlns:r="http://linux.duke.edu/metadata/repo">
  <r:data type="primary">
    <r:location href="repodata/foo&amp;bar.xml.gz"/>
    <r:checksum type="sha256">deadbeef</r:checksum>
  </r:data>
</r:repomd>"#;

        let mut events = Vec::new();
        parse_xml_events(xml, |ev| {
            if !matches!(&ev, XmlEvent::Text(t) if t.trim().is_empty()) {
                events.push(ev);
            }
            Ok(())
        })
        .expect("parse xml");

        assert!(events.iter().any(|ev| matches!(
            ev,
            XmlEvent::Start { name, attrs, self_closing: true }
                if name == "location" && attr(attrs, "href") == Some("repodata/foo&bar.xml.gz")
        )));
        assert!(events
            .iter()
            .any(|ev| matches!(ev, XmlEvent::Text(t) if t == "deadbeef")));
    }
}
