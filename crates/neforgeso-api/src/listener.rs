// SPDX-License-Identifier: AGPL-3.0-or-later
//! Connections, so many at a time and none that says nothing for long. Each takes one of the few files a program may have
//! open (256 on macOS): without an end to them, some that are only held open would keep everybody else out for good.

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use axum::serve::Listener;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, Sleep, sleep},
};

/// The most connections at a time; more wait for one to end.
const MOST: usize = 128;
/// How long a connection may do nothing before its first request, and after an answer. Browsers open a new one when they
/// need it.
const IDLE: Duration = Duration::from_secs(10);
/// How many times as long it may take from the last that came to the answer: a large book is opened meanwhile.
const ANSWER: u32 = 12;

pub(crate) struct Limited {
    listener: TcpListener,
    free: Arc<Semaphore>,
    idle: Duration,
}

impl Limited {
    pub(crate) fn new(listener: TcpListener) -> Self {
        Limited { listener, free: Arc::new(Semaphore::new(MOST)), idle: IDLE }
    }
}

impl Listener for Limited {
    type Io = Connection;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Connection, SocketAddr) {
        let permit = self.free.clone().acquire_owned().await.expect("never closed");
        let (stream, address) = Listener::accept(&mut self.listener).await;
        let idle = Box::pin(sleep(self.idle));
        (Connection { stream, idle, most: self.idle, sending: false, _permit: permit }, address)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
}

/// A connection that fails when nothing has come for too long and nothing is being sent.
pub(crate) struct Connection {
    stream: TcpStream,
    idle: Pin<Box<Sleep>>,
    most: Duration,
    /// Something waits for the browser to take it, which may stop a long download for as long as it likes.
    sending: bool,
    _permit: OwnedSemaphorePermit,
}

impl Connection {
    fn moved(&mut self, times: u32) {
        let until = Instant::now() + self.most * times;
        self.idle.as_mut().reset(until);
    }

    fn wrote<T>(&mut self, done: Poll<T>) -> Poll<T> {
        self.sending = done.is_pending();
        if !self.sending {
            self.moved(1);
        }
        done
    }
}

impl AsyncRead for Connection {
    fn poll_read(mut self: Pin<&mut Self>, context: &mut Context<'_>, into: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if let Poll::Ready(read) = Pin::new(&mut self.stream).poll_read(context, into) {
            self.moved(ANSWER);
            return Poll::Ready(read);
        }
        loop {
            ready!(self.idle.as_mut().poll(context));
            if !self.sending {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            self.moved(1);
        }
    }
}

impl AsyncWrite for Connection {
    fn poll_write(mut self: Pin<&mut Self>, context: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        let done = Pin::new(&mut self.stream).poll_write(context, bytes);
        self.wrote(done)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        parts: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let done = Pin::new(&mut self.stream).poll_write_vectored(context, parts);
        self.wrote(done)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use axum::{Router, routing::get};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const ASK: &[u8] = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    const SIZE: usize = 20 << 20;

    /// More silent connections than there may be: the next one still gets its answer, once they are ended.
    #[tokio::test]
    async fn silent_connections_keep_nobody_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let idle = Duration::from_millis(100);
        let limited = Limited { listener, free: Arc::new(Semaphore::new(2)), idle };
        let app = Router::new().route("/", get(|| async { vec![1_u8; SIZE] }));
        tokio::spawn(async move { axum::serve(limited, app).await });

        let mut held = Vec::new();
        for said in [&b""[..], b"GET / HT", b"", b"GET / HT"] {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.write_all(said).await.unwrap();
            held.push(stream);
        }
        let mut asked = TcpStream::connect(address).await.unwrap();
        asked.write_all(ASK).await.unwrap();
        // Taken slowly, with longer breaks than a silent connection gets.
        let mut first = [0; 1000];
        tokio::time::timeout(Duration::from_secs(10), asked.read_exact(&mut first)).await.unwrap().unwrap();
        sleep(idle * ANSWER * 2).await;
        let mut rest = Vec::new();
        asked.read_to_end(&mut rest).await.unwrap();
        assert!(first.starts_with(b"HTTP/1.1 200") && rest.len() + first.len() > SIZE, "{}", rest.len());
    }
}
