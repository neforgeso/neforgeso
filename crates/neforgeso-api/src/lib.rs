// SPDX-License-Identifier: AGPL-3.0-or-later
//! The library in the browser, on this device only: the catalogues and works as JSON under `/api/v1`, described in OpenAPI
//! (`api/openapi.json`), the pages of books under `/read`, files under `/files`, and the web app around them. It only
//! reads, and works through `neforgeso-service`, like every interface.
//!
//! Books are written by strangers. Only those that keep the profile are shown, and even their pages may run nothing and
//! load nothing from elsewhere ([`BOOK_POLICY`]).

mod body;
mod guard;
mod listener;

use std::{
    io::{self, Read},
    net::SocketAddr,
    sync::{Arc, Mutex, PoisonError},
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, State},
    http::{StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
};
use kernoid_codec::percent;
use kernoid_core::Sha256Hash;
use kernoid_markup::{html, markdown};
use neforgeso_service::{EXIT, Entry, Listed, OpenBook, Shelf, Unreadable, WorkFile, way_out};
use serde::Serialize;
use tokio::net::TcpListener;
use utoipa::{OpenApi, ToSchema};

/// Where the web app expects the library in development, and where it is unless another port is asked for.
pub const PORT: u16 = 18742;

/// What the pages of a book, and files shown as text, may do: be laid out as they like, with pictures, sounds and fonts of
/// the book. No scripts, no forms, no frames in them, nothing from elsewhere. Links that lead out open in a window of their
/// own. `allow-same-origin` gives the page nothing, as nothing runs in it; it lets the web app set the size of the text, and
/// the book load its fonts.
const BOOK_POLICY: &str = "default-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
    media-src 'self' data:; font-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; \
    sandbox allow-same-origin allow-popups allow-popups-to-escape-sandbox";

/// The longest text in Markdown that is shown as a page; a longer one is shown as it is written. The page is made in
/// memory, and a text made for it takes more than 400 times its size there.
const MAX_MARKDOWN: u64 = 1 << 20;
/// Held while a page is made from Markdown: a book could ask for many at once.
static MAKING: Mutex<()> = Mutex::new(());

/// The description of the interface in OpenAPI.
#[derive(Debug, OpenApi)]
#[openapi(
    info(
        title = "neforgeso",
        description = "The library on this device, to be read: catalogues, works, and what is in their books.",
        license(name = "MIT", identifier = "MIT")
    ),
    paths(catalogues, files, book),
    components(schemas(Problem))
)]
pub struct ApiDoc;

/// The description as pretty JSON – what `api/openapi.json` holds.
pub fn openapi() -> String {
    let mut json = ApiDoc::openapi().to_pretty_json().expect("the description in JSON");
    json.push('\n');
    json
}

/// A catalogue.
#[derive(Debug, Serialize, ToSchema)]
struct Catalogue {
    /// `sha256:…`
    id: String,
    name: String,
    /// Whether it is kept on this device.
    own: bool,
    /// The number of its newest state; none if there is none yet.
    state: Option<u64>,
    /// When that was signed, in milliseconds since 1970.
    signed: Option<u64>,
    /// What is not as usual about it.
    notices: Vec<Notice>,
    /// Why it cannot be read.
    wrong: Option<String>,
    works: Vec<Work>,
}

/// Something about a catalogue that whoever reads it should know.
#[derive(Debug, Serialize, ToSchema)]
struct Notice {
    /// What is the matter and what can be done, in English.
    text: String,
    /// Whether nothing newer is taken over while this lasts.
    stands_still: bool,
}

/// What a catalogue says about a work.
#[derive(Debug, Serialize, ToSchema)]
struct Work {
    /// `sha256:…`
    id: String,
    title: String,
    /// Its authors.
    by: Vec<String>,
    /// Its languages, as `de`.
    lang: Vec<String>,
    /// When it was made, as `1808`.
    made: Option<String>,
    /// `text` or `scan`.
    kind: String,
    /// How far a text is: `machine`, `corrected` or `checked`.
    stage: Option<String>,
    /// All its files together, in bytes.
    size: u64,
    rights: Vec<Right>,
    /// Whether the catalogue has marked it as removed.
    removed: bool,
    /// Whether another version of the catalogue does not have this work, as far as can be told.
    disputed: bool,
}

/// What a catalogue has recorded about the rights in a work.
#[derive(Debug, Serialize, ToSchema)]
struct Right {
    /// A country (ISO 3166-1), or `*` for all others.
    place: String,
    /// `public-domain`, `licence`, `consent` or `unknown`.
    status: String,
    /// The licence by its SPDX name.
    licence: Option<String>,
}

/// How a file can be read here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
enum Reading {
    /// Chapter by chapter, under `/read`.
    Book,
    /// As a page made from Markdown, under `/pages`; as it is written, under `/files`.
    Markdown,
    /// As plain text, under `/files`.
    Text,
    /// Only in another program: `/files` hands it out.
    Other,
}

/// A file of a work.
#[derive(Debug, Serialize, ToSchema)]
struct File {
    /// Its name in the work.
    path: String,
    /// Its media type, as `application/epub+zip`.
    media: String,
    /// In bytes.
    size: u64,
    reading: Reading,
}

/// What a reader needs to know of a book.
#[derive(Debug, Serialize, ToSchema)]
struct Book {
    /// The files of its chapters, in the order of reading.
    order: Vec<String>,
    /// Its table of contents.
    contents: Vec<Place>,
}

/// An entry of a table of contents.
#[derive(Debug, Serialize, ToSchema)]
struct Place {
    title: String,
    /// The file in the book it leads to; none for a mere heading.
    file: Option<String>,
    /// The place in that file, as it stands after `#`.
    fragment: Option<String>,
    /// How deep it lies below others, from 0.
    depth: usize,
}

/// What went wrong.
#[derive(Debug, Serialize, ToSchema)]
struct Problem {
    /// What happened, in English.
    error: String,
}

/// An answer that something went wrong.
#[derive(Debug)]
struct Wrong(StatusCode, String);

/// The library cannot be read. The reason may name its folder, and with it the user, which is for the terminal alone.
fn unreadable() -> Wrong {
    Wrong(StatusCode::INTERNAL_SERVER_ERROR, "the library cannot be read: `nefo check` says why".into())
}

impl From<Unreadable> for Wrong {
    fn from(why: Unreadable) -> Self {
        let status = match why {
            Unreadable::Missing => StatusCode::NOT_FOUND,
            Unreadable::Broken(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Unreadable::Damaged | Unreadable::Failed(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        match why {
            Unreadable::Failed(_) => unreadable(),
            why => Wrong(status, why.to_string()),
        }
    }
}

impl IntoResponse for Wrong {
    fn into_response(self) -> Response {
        (self.0, Json(Problem { error: self.1 })).into_response()
    }
}

/// The same in a frame, as text to be read.
fn in_words(wrong: Wrong) -> Response {
    (wrong.0, [(header::CONTENT_SECURITY_POLICY, BOOK_POLICY)], wrong.1).into_response()
}

fn work_id(text: &str) -> Result<Sha256Hash, Wrong> {
    text.parse().map_err(|_| Wrong(StatusCode::NOT_FOUND, "this is no id of a work".into()))
}

/// Does what takes a while – reading and unpacking – beside the threads that answer.
async fn beside<T: Send + 'static>(
    shelf: &Arc<Shelf>,
    work: impl FnOnce(&Shelf) -> Result<T, Wrong> + Send + 'static,
) -> Result<T, Wrong> {
    let shelf = shelf.clone();
    let done = tokio::task::spawn_blocking(move || work(&shelf)).await;
    done.unwrap_or_else(|e| Err(Wrong(StatusCode::INTERNAL_SERVER_ERROR, format!("this went wrong: {e}"))))
}

fn catalogue(listed: Listed) -> Catalogue {
    let notices = listed
        .notices
        .iter()
        .map(|notice| Notice { text: notice.words(listed.own), stands_still: notice.stands_still() });
    let notices = notices.collect();
    let works = listed.entries.into_iter().map(|entry| {
        let Entry { work, title, by, lang, made, kind, stage, size, rights, more, .. } = entry;
        let rights = rights.into_iter().map(|one| Right {
            licence: one.more.get("licence").and_then(|name| name.as_str()).map(str::to_owned),
            place: one.place,
            status: one.status,
        });
        let (removed, disputed) = (more.contains_key("removed"), listed.disputed.contains(&work));
        Work {
            id: work.to_string(),
            title,
            by,
            lang,
            made,
            kind,
            stage,
            size,
            rights: rights.collect(),
            removed,
            disputed,
        }
    });
    Catalogue {
        id: listed.list.to_string(),
        name: listed.name,
        own: listed.own,
        state: listed.state.map(|(number, _)| number),
        signed: listed.state.map(|(_, time)| time),
        notices,
        wrong: listed.wrong.map(|_| "`nefo list` says why".into()),
        works: works.collect(),
    }
}

/// The catalogues and their works.
#[utoipa::path(get, path = "/api/v1/catalogues", responses((status = 200, body = Vec<Catalogue>),
    (status = 500, body = Problem)))]
async fn catalogues(State(shelf): State<Arc<Shelf>>) -> Result<Json<Vec<Catalogue>>, Wrong> {
    let listed = beside(&shelf, |shelf| shelf.list().map_err(|_| unreadable()));
    Ok(Json(listed.await?.into_iter().map(catalogue).collect()))
}

fn reading(file: &WorkFile) -> Reading {
    match file.media.as_str() {
        "application/epub+zip" => Reading::Book,
        "text/markdown" if file.size <= MAX_MARKDOWN => Reading::Markdown,
        "application/json" | "application/xml" => Reading::Text,
        media if media.starts_with("text/") => Reading::Text,
        _ => Reading::Other,
    }
}

/// The files of a work.
#[utoipa::path(get, path = "/api/v1/works/{work}/files", params(("work" = String, Path, description = "its id")),
    responses((status = 200, body = Vec<File>), (status = 404, body = Problem), (status = 500, body = Problem)))]
async fn files(State(shelf): State<Arc<Shelf>>, Path(work): Path<String>) -> Result<Json<Vec<File>>, Wrong> {
    let work = work_id(&work)?;
    let files = beside(&shelf, move |shelf| Ok(shelf.files(&work)?)).await?;
    let view = |file: WorkFile| File { reading: reading(&file), path: file.path, media: file.media, size: file.size };
    Ok(Json(files.into_iter().map(view).collect()))
}

async fn open(shelf: &Arc<Shelf>, work: &str, number: usize) -> Result<Arc<OpenBook>, Wrong> {
    let work = work_id(work)?;
    beside(shelf, move |shelf| Ok(shelf.book(&work, number)?)).await
}

/// The chapters and the table of contents of a book.
#[utoipa::path(get, path = "/api/v1/works/{work}/files/{number}/book", params(
    ("work" = String, Path, description = "its id"), ("number" = usize, Path, description = "the file in it, from 0")),
    responses((status = 200, body = Book), (status = 404, body = Problem), (status = 422, body = Problem),
    (status = 500, body = Problem)))]
async fn book(
    State(shelf): State<Arc<Shelf>>,
    Path((work, number)): Path<(String, usize)>,
) -> Result<Json<Book>, Wrong> {
    let book = open(&shelf, &work, number).await?;
    let contents = book.contents().iter().cloned();
    let contents =
        contents.map(|one| Place { title: one.title, file: one.file, fragment: one.fragment, depth: one.depth });
    Ok(Json(Book { order: book.order().to_vec(), contents: contents.collect() }))
}

/// A file in an open book. The bytes stay where they are, however many answers wait to be read: a small book may unpack to
/// a very large file, and ask for it many times.
fn shared(book: &Arc<OpenBook>, path: &str) -> Bytes {
    struct Part(Arc<OpenBook>, String);
    impl AsRef<[u8]> for Part {
        fn as_ref(&self) -> &[u8] {
            self.0.file(&self.1).map_or(&[], |(_, bytes)| bytes)
        }
    }
    Bytes::from_owner(Part(book.clone(), path.to_owned()))
}

/// A file in a book, as its pages ask for it.
async fn page(State(shelf): State<Arc<Shelf>>, Path((work, number, path)): Path<(String, usize, String)>) -> Response {
    let book = match open(&shelf, &work, number).await {
        Ok(book) => book,
        Err(wrong) => return in_words(wrong),
    };
    let Some((media, _)) = book.file(&path) else {
        return in_words(Wrong(StatusCode::NOT_FOUND, "this is not in the book".into()));
    };
    let text = matches!(media, "application/xhtml+xml" | "text/css");
    let media = if text { format!("{media}; charset=utf-8") } else { media.to_owned() };
    let headers = [(header::CONTENT_TYPE, media), (header::CONTENT_SECURITY_POLICY, BOOK_POLICY.into())];
    (headers, shared(&book, &path)).into_response()
}

/// A file of a work: text to be read as it is written, anything else to be kept.
async fn file(State(shelf): State<Arc<Shelf>>, Path((work, number)): Path<(String, usize)>) -> Response {
    let work = match work_id(&work) {
        Ok(work) => work,
        Err(wrong) => return in_words(wrong),
    };
    let (file, reader) = match beside(&shelf, move |shelf| Ok(shelf.read(&work, number)?)).await {
        Ok(found) => found,
        Err(wrong) => return in_words(wrong),
    };
    let (media, how) = match reading(&file) {
        // Never as HTML: its source is shown.
        Reading::Text | Reading::Markdown => ("text/plain; charset=utf-8", "inline"),
        _ => ("application/octet-stream", "attachment"),
    };
    let name = file.path.rsplit('/').next().unwrap_or_default();
    let headers = [
        (header::CONTENT_TYPE, media.to_owned()),
        (header::CONTENT_SECURITY_POLICY, BOOK_POLICY.into()),
        (
            header::CONTENT_DISPOSITION,
            format!("{how}; filename*=UTF-8''{}", percent::encode(name, &percent::NON_ALPHANUMERIC)),
        ),
        (header::CONTENT_LENGTH, file.size.to_string()),
    ];
    (headers, body::of(reader, file.size)).into_response()
}

/// The links of a page made from Markdown, led as those of a book are. In what it says, `<` and `"` are escaped, so this
/// finds links only.
fn lead_out(page: &str) -> String {
    const LINK: &str = "<a href=\"";
    let mut parts = page.split(LINK);
    let mut led = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        led.push_str(LINK);
        let (to, rest) = part.split_at(part.find('"').unwrap_or(part.len()));
        led.push_str(way_out(&html::decode(to), EXIT).as_deref().unwrap_or(to));
        led.push_str(rest);
    }
    led
}

/// A text in Markdown as a page. HTML in it is shown as it is written.
async fn markdown_page(State(shelf): State<Arc<Shelf>>, Path((work, number)): Path<(String, usize)>) -> Response {
    let work = match work_id(&work) {
        Ok(work) => work,
        Err(wrong) => return in_words(wrong),
    };
    let page = beside(&shelf, move |shelf| {
        let (file, reader) = shelf.read(&work, number)?;
        if reading(&file) != Reading::Markdown {
            return Err(Wrong(StatusCode::NOT_FOUND, "this is no text in Markdown that can be shown".into()));
        }
        let mut text = Vec::new();
        // Read to its end, where the hash is compared.
        reader.take(MAX_MARKDOWN + 1).read_to_end(&mut text).map_err(|_| Unreadable::Damaged)?;
        let _one = MAKING.lock().unwrap_or_else(PoisonError::into_inner);
        let body = lead_out(&markdown::to_html(&String::from_utf8_lossy(&text), markdown::Options::gfm()));
        Ok(format!(
            "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title></title></head><body dir=\"auto\">\n{body}</body></html>\n"
        ))
    });
    match page.await {
        Ok(page) => {
            let headers =
                [(header::CONTENT_TYPE, "text/html; charset=utf-8"), (header::CONTENT_SECURITY_POLICY, BOOK_POLICY)];
            (headers, page).into_response()
        }
        Err(wrong) => in_words(wrong),
    }
}

async fn description() -> Response {
    ([(header::CONTENT_TYPE, "application/json")], openapi()).into_response()
}

async fn no_route() -> Wrong {
    Wrong(StatusCode::NOT_FOUND, "there is no such thing here".into())
}

/// Everything the server answers, for requests to `address`.
fn router(shelf: Shelf, address: SocketAddr) -> Router {
    let api = Router::new()
        .route("/openapi.json", get(description))
        .route("/catalogues", get(catalogues))
        .route("/works/{work}/files", get(files))
        .route("/works/{work}/files/{number}/book", get(book))
        .fallback(no_route);
    Router::new()
        .nest("/api/v1", api)
        .nest("/read", Router::new().route("/{work}/{number}/{*path}", get(page)).fallback(no_route))
        .nest("/pages", Router::new().route("/{work}/{number}", get(markdown_page)).fallback(no_route))
        .nest("/files", Router::new().route("/{work}/{number}", get(file)).fallback(no_route))
        .fallback(get(neforgeso_web::web_app))
        .layer(middleware::from_fn_with_state(guard::Hosts::of(address), guard::layer))
        .with_state(Arc::new(shelf))
}

/// Shows the library to browsers on this device, at `port` (0: any that is free), until Ctrl-C. `ready` gets the address.
///
/// # Errors
///
/// When the port is taken.
pub fn serve(shelf: Shelf, port: u16, ready: impl FnOnce(SocketAddr)) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let served = runtime.block_on(async {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).await?;
        let address = listener.local_addr()?;
        ready(address);
        tokio::select! {
            served = axum::serve(listener::Limited::new(listener), router(shelf, address)) => served,
            // Nothing is written, so nothing has to come to an end; a browser may keep its connections open for long.
            Ok(()) = tokio::signal::ctrl_c() => Ok(()),
        }
    });
    runtime.shutdown_background();
    served
}

#[cfg(test)]
mod tests {
    use kernoid_codec::zip::ZipWriter;

    use super::*;

    #[test]
    fn answers_share_the_bytes_of_a_book() {
        let mut zip = ZipWriter::new(Vec::new(), "2026-01-01T00:00:00Z".parse().unwrap());
        for (name, content) in [
            ("mimetype", "application/epub+zip"),
            (
                "META-INF/container.xml",
                r#"<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="book.opf" media-type="application/oebps-package+xml"/></rootfiles></container>"#,
            ),
            (
                "book.opf",
                r#"<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="id"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="id">urn:x:1</dc:identifier><dc:title>x</dc:title><dc:language>en</dc:language><meta property="dcterms:modified">2026-01-01T00:00:00Z</meta></metadata><manifest><item id="n" href="n.xhtml" media-type="application/xhtml+xml" properties="nav"/></manifest><spine><itemref idref="n"/></spine></package>"#,
            ),
            (
                "n.xhtml",
                r#"<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops"><head><title>x</title></head><body><nav epub:type="toc"><ol><li><a href="n.xhtml">x</a></li></ol></nav></body></html>"#,
            ),
        ] {
            zip.add(name, content.as_bytes()).unwrap();
        }
        let book = Arc::new(OpenBook::open(&zip.finish().unwrap(), EXIT).unwrap());
        let kept = book.file("n.xhtml").unwrap().1.as_ptr();
        let answers = [shared(&book, "n.xhtml"), shared(&book, "n.xhtml")];
        assert!(answers.iter().all(|one| one.as_ptr() == kept && !one.is_empty()));
    }
}
