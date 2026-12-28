// SPDX-License-Identifier: AGPL-3.0-or-later
//! The web app (`web/` in the repository), built and embedded into the program.

use axum::{
    http::{HeaderMap, Uri},
    response::Response,
};
use kernoid_embed::{Folder, Web};

static WEB: Folder = kernoid_embed::folder!("web");

/// What the app may load: itself only. Frames are for the pages of books, which come from the same place; so a link in a
/// book cannot lead its frame out of the library.
const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; \
    connect-src 'self'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// Shown where the web app is not built into the program.
const NOT_BUILT: &str = "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>neforgeso</title>\
    <body><h1>neforgeso</h1><p>This program was built without its web app: run <code>pnpm build</code> in \
    <code>web/</code>, then build the program again.</p>";

/// Answers a request for a file of the web app, or for the app itself.
pub async fn web_app(uri: Uri, headers: HeaderMap) -> Response {
    Web::new(&WEB, POLICY).not_built(NOT_BUILT).answer(uri.path(), &headers)
}
