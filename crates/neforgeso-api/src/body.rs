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

/// What `reader` gives. If it fails, as when a file turns out to be damaged at its end, the answer breaks off, and the
/// browser says that it is not whole.
pub(crate) fn of(mut reader: Box<dyn Read + Send>) -> Body {
    let (send, pieces) = mpsc::channel(WAITING);
    tokio::task::spawn_blocking(move || {
        loop {
            let mut piece = Vec::with_capacity(PIECE);
            let read = (&mut reader).take(PIECE as u64).read_to_end(&mut piece);
            let last = !matches!(read, Ok(1..));
            let piece = match read {
                Ok(0) => return,
                Ok(_) => Ok(piece),
                Err(e) => Err(e),
            };
            // Nobody waits for it any more.
            if send.blocking_send(piece).is_err() || last {
                return;
            }
        }
    });
    Body::from_stream(Pieces(pieces))
}
