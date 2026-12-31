// SPDX-License-Identifier: AGPL-3.0-or-later
//! An answer that is read while it is sent, so that a large file does not have to fit into memory.

use std::{
    io::{self, Read},
    pin::Pin,
    task::{Context, Poll},
};

use axum::body::Body;
use futures_core::Stream;
use tokio::sync::mpsc;

const PIECE: usize = 256 << 10;
/// How many pieces wait at most for a slow browser.
const WAITING: usize = 3;

struct Pieces(mpsc::Receiver<io::Result<Vec<u8>>>);

impl Stream for Pieces {
    type Item = io::Result<Vec<u8>>;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(context)
    }
}

/// The `size` bytes that `reader` gives. The last piece is held back until the reader has said that all were right: if they
/// turn out to be damaged, or are more or fewer than `size`, the answer breaks off, and the browser says that it is not
/// whole.
pub(crate) fn of(mut reader: Box<dyn Read + Send>, size: u64) -> Body {
    let (send, pieces) = mpsc::channel(WAITING);
    tokio::task::spawn_blocking(move || {
        let (mut held, mut left) = (Vec::new(), size);
        loop {
            let mut piece = Vec::with_capacity(PIECE);
            let read = (&mut reader).take(PIECE as u64).read_to_end(&mut piece);
            let next = match read.map(|read| left.checked_sub(read as u64).map(|left| (read, left))) {
                Ok(Some((0, 0))) => Ok(held),
                Ok(Some((1.., now))) => {
                    left = now;
                    let before = std::mem::replace(&mut held, piece);
                    if !before.is_empty() && send.blocking_send(Ok(before)).is_err() {
                        // Nobody waits for it any more.
                        return;
                    }
                    continue;
                }
                Ok(_) => Err(io::Error::new(io::ErrorKind::InvalidData, "not as long as it should be")),
                Err(e) => Err(e),
            };
            let _ = send.blocking_send(next);
            return;
        }
    });
    Body::from_stream(Pieces(pieces))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All that comes, and whether it comes to a good end.
    fn sent(bytes: usize, size: u64, fails: bool) -> (usize, bool) {
        struct Fails;
        impl Read for Fails {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::InvalidData.into())
            }
        }
        let whole = io::repeat(1).take(bytes as u64);
        let reader: Box<dyn Read + Send> = if fails { Box::new(whole.chain(Fails)) } else { Box::new(whole) };
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        runtime.block_on(async {
            let mut pieces = of(reader, size).into_data_stream();
            let mut came = 0;
            while let Some(piece) = std::future::poll_fn(|context| Pin::new(&mut pieces).poll_next(context)).await {
                match piece {
                    Ok(piece) => came += piece.len(),
                    Err(_) => return (came, false),
                }
            }
            (came, true)
        })
    }

    #[test]
    fn only_what_is_right_is_sent_whole() {
        for size in [0, 1, PIECE - 1, PIECE, PIECE + 1, 5 * PIECE] {
            let said = size as u64;
            assert_eq!(sent(size, said, false), (size, true));
            // Damaged, too long and too short.
            for (bytes, fails) in [(size, true), (size + 1, false), (size + 2 * PIECE, false), (size.max(1) - 1, false)]
            {
                if (bytes, fails) != (size, false) {
                    let (came, whole) = sent(bytes, said, fails);
                    assert!(!whole && (came < size || size == 0), "{size}: {came} of {bytes}");
                }
            }
        }
    }
}
