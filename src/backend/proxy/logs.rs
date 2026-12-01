use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Upper bound on buffered partial-line data. A pathological child that emits
/// endless data without newlines must not grow the buffer without limit; once
/// the cap is hit we keep only the tail (an unterminated multi-hundred-KB
/// "line" is not a prompt anyway).
const MAX_PENDING_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectedPrompt {
    Sms,
    Callback,
    Captcha,
}

/// Whether a line handed to `on_line` is new content or the tail of a partial
/// line that was already reported through `on_partial`.
///
/// A prompt is printed once and then sits in the buffer while the child waits for
/// input; those bytes are reported through `on_partial` first and again through
/// `on_line` once the line is terminated. Prompt detection already ran on them, so
/// re-running it after the user answered would immediately re-prompt — the caller
/// needs to tell the two cases apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineOrigin {
    /// Never reported before.
    New,
    /// Byte-identical to the last [`on_partial`] report.
    PartialContinuation,
}

pub fn classify_prompt(line: &str) -> Option<DetectedPrompt> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_lowercase();
    if lower.contains("sms verification code")
        || lower.contains("sms code")
        || lower.contains("sms check code")
        || trimmed.contains("短信验证码")
    {
        return Some(DetectedPrompt::Sms);
    }
    if lower.contains("callback url") {
        return Some(DetectedPrompt::Callback);
    }
    if (lower.contains("graph check code")
        || lower.contains("graph code json")
        || lower.contains("rand code")
        || (lower.contains("captcha") && !lower.contains("sms"))
        || trimmed.contains("图形验证码"))
        && !lower.contains("verified")
        && !lower.contains("success")
        && !lower.contains("passed")
    {
        return Some(DetectedPrompt::Captcha);
    }
    None
}

pub fn is_vpn_started(line: &str) -> bool {
    line.trim().contains("VPN client started")
}

pub fn is_route_added(line: &str) -> bool {
    line.trim().contains("Add route to ")
}

pub async fn consume_stream<R, F, P>(
    mut reader: R,
    mut on_line: F,
    mut on_partial: P,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    F: FnMut(&str, LineOrigin),
    P: FnMut(&str),
{
    let mut buf = vec![0u8; 32 * 1024];
    let mut pending: Vec<u8> = Vec::new();
    // The prompt bytes that were last reported through `on_partial`. A prompt is
    // printed once and then just sits in the buffer while the child waits for
    // input, so the same bytes are reported after every read and — once the line
    // is terminated — once more through `on_line`. Only a *changed* partial is
    // reported, and a line equal to the last report is flagged as a
    // continuation so prompt detection does not run on it twice.
    let mut reported_partial: Option<String> = None;
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => {
                let pending_str = String::from_utf8_lossy(&pending);
                if !pending_str.trim().is_empty() {
                    let origin = if reported_partial
                        .take()
                        .is_some_and(|reported| pending_str.starts_with(&reported))
                    {
                        LineOrigin::PartialContinuation
                    } else {
                        LineOrigin::New
                    };
                    on_line(&pending_str, origin);
                }
                return Ok(());
            }
            Ok(n) => {
                pending.extend_from_slice(&buf[..n]);
                loop {
                    let pos = pending.iter().position(|&b| b == b'\r' || b == b'\n');
                    let Some(idx) = pos else { break };
                    let line_bytes = &pending[..idx];
                    let line = String::from_utf8_lossy(line_bytes).into_owned();
                    let mut consume = idx + 1;
                    while consume < pending.len()
                        && (pending[consume] == b'\r' || pending[consume] == b'\n')
                    {
                        consume += 1;
                    }
                    pending.drain(..consume);
                    let origin = if reported_partial
                        .take()
                        .is_some_and(|reported| line.starts_with(&reported))
                    {
                        LineOrigin::PartialContinuation
                    } else {
                        LineOrigin::New
                    };
                    on_line(&line, origin);
                }
                if pending.len() > MAX_PENDING_BYTES {
                    let mut excess = pending.len() - MAX_PENDING_BYTES;
                    while excess < pending.len() && (pending[excess] & 0xC0) == 0x80 {
                        excess += 1;
                    }
                    pending.drain(..excess);
                    reported_partial = None;
                }
                let prefix_bytes = strip_incomplete_utf8_tail(&pending);
                let valid_prefix = String::from_utf8_lossy(prefix_bytes).into_owned();
                if !valid_prefix.trim().is_empty()
                    && reported_partial.as_deref() != Some(valid_prefix.as_str())
                {
                    reported_partial = Some(valid_prefix.clone());
                    on_partial(&valid_prefix);
                }
            }
            Err(err) => return Err(err),
        }
    }
}

/// Trim a trailing incomplete multi-byte UTF-8 sequence (1–3 bytes) even when
/// earlier bytes in `buf` are invalid UTF-8 (e.g. legacy GBK console output),
/// so `reported_partial` never ends with a transient `\u{FFFD}`.
fn strip_incomplete_utf8_tail(buf: &[u8]) -> &[u8] {
    let check_start = buf.len().saturating_sub(4);
    match std::str::from_utf8(&buf[check_start..]) {
        Ok(_) => buf,
        Err(err) if err.error_len().is_none() => &buf[..check_start + err.valid_up_to()],
        Err(_) => {
            // Walk back at most 3 bytes to see if the very tail starts an
            // incomplete UTF-8 sequence after an earlier invalid byte.
            for back in 1..=3.min(buf.len()) {
                let start = buf.len() - back;
                if let Err(err) = std::str::from_utf8(&buf[start..]) {
                    if err.valid_up_to() == 0 && err.error_len().is_none() {
                        return &buf[..start];
                    }
                }
            }
            buf
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader that hands out one chunk per `read`, so a test can model a child
    /// that prints a prompt, blocks for input, and only then gets the newline.
    struct ChunkedReader {
        chunks: Vec<Vec<u8>>,
        pos: usize,
    }

    impl ChunkedReader {
        fn new(chunks: &[&[u8]]) -> Self {
            Self {
                chunks: chunks.iter().map(|c| c.to_vec()).collect(),
                pos: 0,
            }
        }
    }

    impl AsyncRead for ChunkedReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            if self.pos >= self.chunks.len() {
                return std::task::Poll::Ready(Ok(()));
            }
            let chunk = &self.chunks[self.pos];
            let n = chunk.len().min(buf.remaining());
            buf.put_slice(&chunk[..n]);
            self.pos += 1;
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn classify_sms_prompts() {
        assert_eq!(
            classify_prompt("Please enter SMS verification code"),
            Some(DetectedPrompt::Sms)
        );
        assert_eq!(
            classify_prompt("Enter sms code:"),
            Some(DetectedPrompt::Sms)
        );
        assert_eq!(
            classify_prompt("请输入短信验证码"),
            Some(DetectedPrompt::Sms)
        );
    }

    #[test]
    fn classify_callback_prompt() {
        assert_eq!(
            classify_prompt("please paste the callback URL"),
            Some(DetectedPrompt::Callback)
        );
    }

    #[test]
    fn classify_captcha_prompts() {
        assert_eq!(
            classify_prompt("graph check code please"),
            Some(DetectedPrompt::Captcha)
        );
        assert_eq!(
            classify_prompt("captcha required"),
            Some(DetectedPrompt::Captcha)
        );
        assert_eq!(
            classify_prompt("请输入图形验证码"),
            Some(DetectedPrompt::Captcha)
        );
    }

    #[test]
    fn classify_ignores_post_submission_captcha_status() {
        assert_eq!(classify_prompt("captcha verified"), None);
        assert_eq!(classify_prompt("captcha check success"), None);
        assert_eq!(classify_prompt("graph check code passed"), None);
    }

    #[test]
    fn classify_returns_none_for_irrelevant_lines() {
        assert_eq!(classify_prompt("VPN client started"), None);
        assert_eq!(classify_prompt(""), None);
    }

    #[test]
    fn is_vpn_started_matches_substring() {
        assert!(is_vpn_started("[INFO] VPN client started successfully"));
        assert!(!is_vpn_started("starting VPN"));
    }

    #[test]
    fn is_route_added_matches_substring() {
        assert!(is_route_added("[INFO] Add route to 10.0.0.0/8"));
        assert!(!is_route_added("removing route"));
    }

    #[tokio::test]
    async fn consume_stream_splits_lines_and_flushes_tail() {
        let input = b"first\nsecond\r\nthird".to_vec();
        let mut lines = Vec::new();
        consume_stream(
            input.as_slice(),
            |line, _origin| lines.push(line.to_string()),
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(lines, vec!["first", "second", "third"]);
    }

    #[tokio::test]
    async fn consume_stream_emits_partial_line_for_prompts() {
        let mut partial_seen = Vec::new();
        let mut lines = Vec::new();
        // a single chunk without newline triggers on_partial but not on_line
        consume_stream(
            &b"please enter sms code: "[..],
            |line, _origin| lines.push(line.to_string()),
            |partial| partial_seen.push(partial.to_string()),
        )
        .await
        .unwrap();
        // No newline → only on_partial fires after the read; on EOF it flushes via on_line
        assert_eq!(lines, vec!["please enter sms code: "]);
        assert!(!partial_seen.is_empty());
    }

    #[tokio::test]
    async fn consume_stream_caps_unbounded_partial_buffer() {
        // A 256 KiB chunk with no newlines must not grow the pending buffer
        // without bound; the tail is capped at MAX_PENDING_BYTES.
        let input = vec![b'x'; MAX_PENDING_BYTES * 4];
        let mut line_lengths = Vec::new();
        consume_stream(
            input.as_slice(),
            |line, _origin| line_lengths.push(line.len()),
            |_| {},
        )
        .await
        .unwrap();
        // Complete lines: none. EOF flush: exactly one capped line.
        assert_eq!(line_lengths, vec![MAX_PENDING_BYTES]);
    }

    #[tokio::test]
    async fn consume_stream_preserves_utf8_boundary_when_capping() {
        let input = "测".repeat(MAX_PENDING_BYTES);
        let mut lines = Vec::new();
        consume_stream(
            input.as_bytes(),
            |line, _origin| lines.push(line.to_string()),
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(lines.len(), 1);
        assert!(!lines[0].contains('\u{FFFD}'));
        assert!(lines[0].len() <= MAX_PENDING_BYTES);
    }

    #[tokio::test]
    async fn consume_stream_reports_a_prompt_twice_but_flags_the_repeat() {
        // A prompt is printed without a newline and the child then waits for
        // input: those bytes come through `on_partial` first, and through
        // `on_line` only when the answer is echoed. The second report must be
        // flagged, otherwise prompt detection re-prompts the user straight after
        // they answered.
        let reader = ChunkedReader::new(&[b"please enter sms code: ", b"\n"]);
        let mut partials = Vec::new();
        let mut lines: Vec<(String, LineOrigin)> = Vec::new();
        consume_stream(
            reader,
            |line, origin| lines.push((line.to_string(), origin)),
            |partial| partials.push(partial.to_string()),
        )
        .await
        .unwrap();
        assert_eq!(partials, vec!["please enter sms code: "]);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].1, LineOrigin::PartialContinuation);
    }

    #[tokio::test]
    async fn consume_stream_flags_only_the_continuation_not_later_lines() {
        // A full line is new content even though a partial was reported before
        // it: after a line is consumed the buffer is empty, so nothing was
        // already reported for the next one.
        let input = b"first line\nsecond line\n".to_vec();
        let mut lines: Vec<(String, LineOrigin)> = Vec::new();
        consume_stream(
            input.as_slice(),
            |line, origin| lines.push((line.to_string(), origin)),
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(lines.len(), 2);
        // The first read consumes both lines before any partial is reported for
        // the (empty) remainder, so neither is a continuation.
        assert_eq!(lines[0].1, LineOrigin::New);
        assert_eq!(lines[1].1, LineOrigin::New);
    }

    #[tokio::test]
    async fn consume_stream_flags_a_line_that_extends_the_reported_partial() {
        // The child prints the prompt, waits, and then the terminated line
        // arrives with the answer appended to the very same line
        // ("please enter sms code: 123456"). The line no longer *equals* the
        // reported partial, but it still starts with it and is therefore the
        // continuation of a prompt the user already saw — not new content that
        // should re-open the dialog.
        let reader = ChunkedReader::new(&[b"please enter sms code: ", b"123456\n"]);
        let mut partials = Vec::new();
        let mut lines: Vec<(String, LineOrigin)> = Vec::new();
        consume_stream(
            reader,
            |line, origin| lines.push((line.to_string(), origin)),
            |partial| partials.push(partial.to_string()),
        )
        .await
        .unwrap();
        assert_eq!(partials, vec!["please enter sms code: "]);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].0, "please enter sms code: 123456");
        assert_eq!(lines[0].1, LineOrigin::PartialContinuation);
    }

    #[tokio::test]
    async fn consume_stream_flags_only_the_first_line_when_a_chunk_holds_two() {
        // The "already reported" marker is consumed by the first line it
        // explains. A second line in the same read must not be compared against
        // it — otherwise unrelated output that happens to start with the same
        // prefix would be misclassified and its prompt detection suppressed.
        let reader =
            ChunkedReader::new(&[b"enter code: ", b"enter code: first\nenter code: second\n"]);
        let mut lines: Vec<(String, LineOrigin)> = Vec::new();
        consume_stream(
            reader,
            |line, origin| lines.push((line.to_string(), origin)),
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].1, LineOrigin::PartialContinuation);
        assert_eq!(lines[1].1, LineOrigin::New);
    }

    #[tokio::test]
    async fn consume_stream_does_not_repeat_an_unchanged_partial() {
        // The buffer is reported again only when its content grows; a child that
        // prints a prompt and then blocks must not re-log it on every read.
        let mut partials = Vec::new();
        consume_stream(
            &b"enter code: "[..],
            |_, _| {},
            |partial| partials.push(partial.to_string()),
        )
        .await
        .unwrap();
        assert_eq!(partials, vec!["enter code: "]);
    }

    #[test]
    fn strip_incomplete_utf8_tail_keeps_complete_sequences() {
        assert_eq!(strip_incomplete_utf8_tail(b"plain ascii"), b"plain ascii");
        assert_eq!(
            strip_incomplete_utf8_tail("校验码".as_bytes()),
            "校验码".as_bytes()
        );
        assert_eq!(strip_incomplete_utf8_tail(b""), b"");
    }

    #[test]
    fn strip_incomplete_utf8_tail_drops_a_split_multibyte_sequence() {
        // "校" is E6 A0 A1; a read that stops after the first two bytes must not
        // become U+FFFD, or the prompt prefix check would see a different string
        // and re-open the modal.
        let full = "校".as_bytes();
        assert_eq!(strip_incomplete_utf8_tail(&full[..1]), b"");
        assert_eq!(strip_incomplete_utf8_tail(&full[..2]), b"");
        assert_eq!(strip_incomplete_utf8_tail(&full[..3]), full);
        // The truncated tail is dropped, the valid prefix before it survives.
        let mut mixed = b"code: ".to_vec();
        mixed.extend_from_slice(&full[..2]);
        assert_eq!(strip_incomplete_utf8_tail(&mixed), b"code: ");
    }

    #[test]
    fn strip_incomplete_utf8_tail_trims_after_an_invalid_byte() {
        // GBK output leaves an invalid byte in the middle; a multibyte sequence
        // split at the very end must still be trimmed rather than lossily
        // converted, so the reported partial stays byte-stable across reads.
        let mut buf = Vec::from(&b"\xd0\xd1 abc "[..]);
        buf.extend_from_slice(&"验".as_bytes()[..2]);
        assert_eq!(strip_incomplete_utf8_tail(&buf), b"\xd0\xd1 abc ");
    }
}
