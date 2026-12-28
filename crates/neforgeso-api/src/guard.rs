// SPDX-License-Identifier: AGPL-3.0-or-later
//! Who may ask, and what every answer says. The server listens on this device only, but any page in its browser can send it
//! requests: to find out which books are here, or, under a name that suddenly leads to this device, to read them.

use std::{net::SocketAddr, sync::Arc};

use axum::{
    extract::{Request, State},
    http::{HeaderName, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};

/// The names under which the server may be asked.
#[derive(Debug, Clone)]
pub(crate) struct Hosts(Arc<[String; 2]>);

impl Hosts {
    pub(crate) fn of(address: SocketAddr) -> Self {
        Hosts(Arc::new([address.to_string(), format!("localhost:{}", address.port())]))
    }
}

/// Answers only requests for this server's own address that come from its own pages or from the user, and keeps what is
/// read out of the browser's memory on the disk.
pub(crate) async fn layer(State(hosts): State<Hosts>, request: Request, next: Next) -> Response {
    let headers = request.headers();
    let mut host = headers.get_all(header::HOST).iter();
    let known = matches!((host.next(), host.next()), (Some(host), None)
        if hosts.0.iter().any(|known| host.as_bytes().eq_ignore_ascii_case(known.as_bytes())));
    // `none`: typed in, or opened by a program. Without the header it is no browser of today.
    let site = headers.get("sec-fetch-site").map(HeaderValue::as_bytes);
    let own = matches!(site, None | Some(b"same-origin" | b"none"));
    let mut response = if known && own {
        next.run(request).await
    } else {
        (StatusCode::FORBIDDEN, "neforgeso answers only its own pages. Open its address yourself.").into_response()
    };
    let headers = response.headers_mut();
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    for (name, value) in [
        ("cross-origin-resource-policy", "same-origin"),
        ("cross-origin-opener-policy", "same-origin"),
        // Browsers look up the names of links before anybody follows them.
        ("x-dns-prefetch-control", "off"),
    ] {
        headers.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
    }
    response
}
