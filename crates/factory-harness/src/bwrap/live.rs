//! Redacts output while the step is still writing it. A secret can be split
//! across reads, so a trailing piece that could be the start of one is held
//! back until the next read settles it.

use factory_core::model::{OutputChunk, OutputSink, ProcessStream};

use super::live_omp::OmpText;
use crate::proxy::redact_secrets;

/// Matches the shortest secret [`redact_secrets`] replaces.
const MIN_SECRET_BYTES: usize = 4;

/// Feeds one process stream into an [`OutputSink`].
pub(super) struct LiveTap {
    sink: OutputSink,
    stream: ProcessStream,
    secrets: Vec<String>,
    pending: Vec<u8>,
    /// Set for a stream of agent events rather than plain text.
    decoder: Option<OmpText>,
}

impl LiveTap {
    pub(super) fn new(sink: &OutputSink, stream: ProcessStream, secrets: &[String]) -> Self {
        Self {
            sink: sink.clone(),
            stream,
            secrets: secrets
                .iter()
                .filter(|s| s.len() >= MIN_SECRET_BYTES)
                .cloned()
                .collect(),
            pending: Vec::new(),
            decoder: None,
        }
    }

    /// Reads the stream as `omp --mode=json` events. Redaction applies to the
    /// decoded text, where a secret sent in several deltas is whole again.
    pub(super) fn decoding_omp(mut self) -> Self {
        self.decoder = Some(OmpText::new(&self.secrets));
        self
    }

    pub(super) fn push(&mut self, bytes: &[u8]) {
        if self.sink.is_discarding() {
            return;
        }
        match &mut self.decoder {
            Some(decoder) => self.pending.extend(decoder.push(bytes)),
            None => self.pending.extend_from_slice(bytes),
        }
        let cut = self.safe_cut();
        self.emit(cut);
    }

    /// Sends what was held back: the stream has ended.
    pub(super) fn finish(mut self) {
        if let Some(decoder) = &mut self.decoder {
            self.pending.extend(decoder.finish());
        }
        let len = self.pending.len();
        self.emit(len);
    }

    /// The length of the prefix of `pending` that later reads cannot change.
    fn safe_cut(&self) -> usize {
        let pending = self.pending.as_slice();
        // The longest ending that begins some secret.
        let held = self
            .secrets
            .iter()
            .filter_map(|secret| {
                let secret = secret.as_bytes();
                let longest = pending.len().min(secret.len() - 1);
                (1..=longest).rev().find(|&n| {
                    secret
                        .get(..n)
                        .is_some_and(|start| pending.ends_with(start))
                })
            })
            .max()
            .unwrap_or(0);
        let mut cut = complete_utf8_len(pending.get(..pending.len() - held).unwrap_or_default());
        // A whole secret must not be split by the cut.
        while let Some(end) = self.straddling_match_end(cut) {
            cut = end;
        }
        cut
    }

    /// Where a secret that starts before `cut` and ends after it ends.
    fn straddling_match_end(&self, cut: usize) -> Option<usize> {
        self.secrets.iter().find_map(|secret| {
            let secret = secret.as_bytes();
            let first = cut.saturating_sub(secret.len() - 1);
            (first..cut)
                .find(|&at| {
                    self.pending
                        .get(at..)
                        .is_some_and(|rest| rest.starts_with(secret))
                })
                .map(|at| at + secret.len())
        })
    }

    fn emit(&mut self, cut: usize) {
        if cut == 0 {
            return;
        }
        let ready: Vec<u8> = self.pending.drain(..cut).collect();
        let content = redact_secrets(&String::from_utf8_lossy(&ready), &self.secrets)
            .replace('\0', "\u{fffd}");
        self.sink.emit(OutputChunk {
            stream: self.stream,
            content,
        });
    }
}

/// `bytes.len()` without a multi-byte character still missing its end.
fn complete_utf8_len(bytes: &[u8]) -> usize {
    let len = bytes.len();
    for back in 1..=len.min(3) {
        let Some(&byte) = bytes.get(len - back) else {
            break;
        };
        // Continuation bytes: the lead byte is further back.
        if byte & 0b1100_0000 == 0b1000_0000 {
            continue;
        }
        let needed = match byte.leading_ones() {
            2 => 2,
            3 => 3,
            4 => 4,
            _ => 1,
        };
        return if needed > back { len - back } else { len };
    }
    len
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "sk-secret-value";

    fn run(reads: &[&[u8]], secrets: &[&str]) -> Vec<String> {
        let (sink, mut rx) = OutputSink::channel(64);
        let secrets: Vec<String> = secrets.iter().map(ToString::to_string).collect();
        let mut tap = LiveTap::new(&sink, ProcessStream::Stdout, &secrets);
        for read in reads {
            tap.push(read);
        }
        tap.finish();
        std::iter::from_fn(|| rx.try_recv().ok())
            .map(|c| c.content)
            .collect()
    }

    #[test]
    fn a_secret_split_across_reads_never_appears() {
        let text = format!("key={SECRET};done");
        for at in 1..text.len() {
            let (first, second) = text.as_bytes().split_at(at);
            let out = run(&[first, second], &[SECRET]).concat();
            assert_eq!(out, "key=[REDACTED];done", "split at {at}");
        }
        let bytes: Vec<&[u8]> = text.as_bytes().chunks(1).collect();
        assert_eq!(run(&bytes, &[SECRET]).concat(), "key=[REDACTED];done");
    }

    #[test]
    fn output_without_secret_prefixes_is_not_delayed() {
        assert_eq!(
            run(&[b"building\n", b"ok\n"], &[SECRET]),
            ["building\n", "ok\n"]
        );
    }

    #[test]
    fn overlapping_secret_prefixes_do_not_split_a_whole_secret() {
        let out = run(&[b"abcdef", b"gh"], &["abcdef", "efgh"]);
        assert_eq!(out.first().map(String::as_str), Some("[REDACTED]"));
    }

    #[test]
    fn a_secret_split_across_agent_deltas_never_appears() {
        let (sink, mut rx) = OutputSink::channel(64);
        let secrets = vec![SECRET.to_owned()];
        let mut tap = LiveTap::new(&sink, ProcessStream::Stdout, &secrets).decoding_omp();
        let (first, second) = SECRET.split_at(6);
        for delta in [first, second] {
            tap.push(
                format!(
                    "{{\"type\":\"message_update\",\"assistantMessageEvent\":\
                     {{\"type\":\"text_delta\",\"delta\":\"{delta}\"}}}}\n"
                )
                .as_bytes(),
            );
        }
        tap.finish();
        let out: String = std::iter::from_fn(|| rx.try_recv().ok())
            .map(|c| c.content)
            .collect();
        assert_eq!(out, "[REDACTED]");
    }

    #[test]
    fn a_character_split_across_reads_stays_whole() {
        let bytes = "é€🦀".as_bytes();
        for at in 1..bytes.len() {
            let (first, second) = bytes.split_at(at);
            assert_eq!(run(&[first, second], &[]).concat(), "é€🦀", "split at {at}");
        }
    }
}
