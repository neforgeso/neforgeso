// SPDX-License-Identifier: AGPL-3.0-or-later
//! The server as a browser sees it, asked over a real connection.

use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    sync::mpsc,
    time::Duration,
};

use kernoid_codec::zip::ZipWriter;
use neforgeso_core::{
    VERSION,
    work::{File, Fingerprinter, Manifest},
};
use neforgeso_service::Shelf;
use neforgeso_store::Folder;
use serde_json::Value;

#[path = "../../neforgeso-service/tests/common/mod.rs"]
mod common;
use common::*;

struct Answer {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl Answer {
    fn text(&self) -> String {
        String::from_utf8(self.body.clone()).unwrap()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

struct Server(SocketAddr);

impl Server {
    /// Shows a library until the tests end.
    fn of(home: &Path) -> Self {
        let shelf = Shelf::open(home).unwrap();
        let (send, address) = mpsc::channel();
        std::thread::spawn(move || neforgeso_api::serve(shelf, 0, |address| send.send(address).unwrap()));
        Server(address.recv().unwrap())
    }

    fn raw(&self, request: &str) -> Answer {
        let mut stream = TcpStream::connect(self.0).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut all = Vec::new();
        // An answer that breaks off may end in an error.
        let _ = stream.read_to_end(&mut all);
        let end = all.windows(4).position(|four| four == b"\r\n\r\n").expect("the end of the headers");
        let head = String::from_utf8(all[..end].to_vec()).unwrap();
        let mut lines = head.lines();
        let status = lines.next().unwrap().split(' ').nth(1).unwrap().parse().unwrap();
        let headers = lines.map(|line| line.split_once(": ").unwrap());
        let headers = headers.map(|(name, value)| (name.to_lowercase(), value.to_owned())).collect();
        Answer { status, headers, body: all.split_off(end + 4) }
    }

    fn with(&self, path: &str, more: &str) -> Answer {
        self.raw(&format!("GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n{more}\r\n", self.0))
    }

    fn get(&self, path: &str) -> Answer {
        self.with(path, "")
    }
}

/// Puts a file into a library as a work, without any check, as a copy from somebody else could.
fn smuggle(home: &Path, name: &str, media: &str, bytes: &[u8]) -> String {
    let folder = Folder::open(home).unwrap();
    let mut found = Fingerprinter::default();
    found.update(bytes);
    let found = found.finish();
    folder.put_bytes(bytes).unwrap();
    let file =
        File { path: name.into(), media: media.into(), size: found.size, sha256: found.sha256, tree: found.tree };
    let manifest = Manifest { v: VERSION, files: vec![file], previous: None };
    folder.put_bytes(&manifest.to_bytes().unwrap()).unwrap().to_string()
}

const EVIL: &str = r#"<html xmlns="http://www.w3.org/1999/xhtml"><head><title>x</title><script>top.stolen = 1</script></head>
<body onload="top.stolen = 1"><img src="http://example.org/x.png"/></body></html>"#;

const CONTAINER: &str = r#"<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="o/book.opf" media-type="application/oebps-package+xml"/></rootfiles></container>"#;

fn packed(files: &[(&str, &str)]) -> Vec<u8> {
    let mut zip = ZipWriter::new(Vec::new(), "2026-01-01T00:00:00Z".parse().unwrap());
    files.iter().for_each(|(name, content)| zip.add(name, content.as_bytes()).unwrap());
    zip.finish().unwrap()
}

/// A book that breaks the profile in every way that matters here.
fn evil_book() -> Vec<u8> {
    let package = r#"<package xmlns="http://www.idpf.org/2007/opf" version="2.0"><manifest>
        <item id="a" href="a%20b.xhtml" media-type="application/xhtml+xml"/>
        <item id="h" href="page.html" media-type="text/html"/>
        <item id="s" href="s.svg" media-type="image/svg+xml"/>
        </manifest><spine><itemref idref="a"/></spine></package>"#;
    packed(&[
        ("mimetype", "application/epub+zip"),
        ("META-INF/container.xml", CONTAINER),
        ("o/book.opf", package),
        ("o/a b.xhtml", EVIL),
        ("o/page.html", EVIL),
        ("o/s.svg", "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>1</script></svg>"),
    ])
}

/// A book that keeps it, with `head` and `body` in its one chapter.
fn book_with(head: &str, body: &str) -> Vec<u8> {
    let package = r#"<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="id">
        <metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="id">urn:x:1</dc:identifier>
        <dc:title>x</dc:title><dc:language>en</dc:language>
        <meta property="dcterms:modified">2026-01-01T00:00:00Z</meta></metadata><manifest>
        <item id="n" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>
        <item id="a" href="a%20b.xhtml" media-type="application/xhtml+xml"/>
        <item id="s" href="s.svg" media-type="image/svg+xml"/>
        </manifest><spine><itemref idref="a"/></spine></package>"#;
    let nav = r#"<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops"><head><title>x</title></head><body><nav epub:type="toc"><ol><li><a href="a%20b.xhtml">x</a></li></ol></nav></body></html>"#;
    let chapter = format!(
        r#"<html xmlns="http://www.w3.org/1999/xhtml"><head><title>x</title>{head}</head><body>{body}</body></html>"#
    );
    packed(&[
        ("mimetype", "application/epub+zip"),
        ("META-INF/container.xml", CONTAINER),
        ("o/book.opf", package),
        ("o/nav.xhtml", nav),
        ("o/a b.xhtml", &chapter),
        ("o/s.svg", "<svg xmlns=\"http://www.w3.org/2000/svg\"/>"),
    ])
}

#[test]
fn a_library_can_be_read() {
    let place = Place::new();
    let (keeper, _) = place.kept("home", &["Faust"]);
    let book = place.file("Buch ü; '1'.epub", &epub("<p>Hello</p>"));
    let work = taken(keeper.add(&[book], &details("A book")).unwrap()).id;
    keeper.publish().unwrap();
    // The library stays open in another program: reading needs no lock.
    let server = Server::of(&place.0.join("home"));

    let catalogues = server.get("/api/v1/catalogues").json();
    assert_eq!(
        (&catalogues[0]["name"], &catalogues[0]["state"], &catalogues[0]["own"]),
        (&"Test".into(), &2.into(), &true.into())
    );
    assert_eq!(catalogues[0]["notices"], serde_json::json!([]));
    let works = catalogues[0]["works"].as_array().unwrap();
    assert_eq!(works.len(), 2);
    let entry = works.iter().find(|one| one["id"] == work.to_string()).unwrap();
    assert_eq!((&entry["title"], &entry["removed"]), (&"A book".into(), &false.into()));
    assert_eq!(entry["rights"][0]["status"], "public-domain");

    let files = server.get(&format!("/api/v1/works/{work}/files")).json();
    assert_eq!((&files[0]["path"], &files[0]["reading"]), (&"Buch ü; '1'.epub".into(), &"book".into()));
    let opened = server.get(&format!("/api/v1/works/{work}/files/0/book")).json();
    assert_eq!(opened["order"], serde_json::json!(["a.xhtml"]));
    assert_eq!(
        opened["contents"][0],
        serde_json::json!({"title": "x", "file": "a.xhtml", "fragment": null, "depth": 0})
    );
    let page = server.get(&format!("/read/{work}/0/a.xhtml"));
    assert_eq!((page.status, page.headers["content-type"].as_str()), (200, "application/xhtml+xml; charset=utf-8"));
    assert!(page.text().contains("<p>Hello</p>"));

    let kept = server.get(&format!("/files/{work}/0"));
    assert_eq!(kept.body, epub("<p>Hello</p>"));
    assert_eq!(kept.headers["content-type"], "application/octet-stream");
    assert_eq!(kept.headers["content-disposition"], "attachment; filename*=UTF-8''Buch%20%C3%BC%3B%20%271%27%2Eepub");

    // What is published meanwhile is there without starting again.
    place.add(&keeper, "Emma");
    keeper.publish().unwrap();
    assert_eq!(server.get("/api/v1/catalogues").json()[0]["works"].as_array().unwrap().len(), 3);
}

/// Nothing a book holds runs or reaches out, whatever it is: the server says so with every page.
#[test]
fn strangers_pages_may_do_nothing() {
    let place = Place::new();
    place.kept("home", &["Faust"]);
    let home = place.0.join("home");
    let book = smuggle(&home, "evil.epub", "application/epub+zip", &book_with("", "<p>x</p>"));
    let html = smuggle(&home, "evil.html", "text/html", EVIL.as_bytes());
    let strange = smuggle(&home, "x\"; filename=evil.html; a=\".svg", "image/svg+xml", EVIL.as_bytes());
    let server = Server::of(&home);

    let policy = |answer: &Answer| {
        let policy = &answer.headers["content-security-policy"];
        let rules: Vec<_> = policy.split(';').map(str::trim).collect();
        assert!(rules.contains(&"default-src 'none'"), "{policy}");
        assert!(rules.iter().any(|rule| rule.starts_with("sandbox") && !rule.contains("allow-scripts")), "{policy}");
        assert!(!policy.contains("script-src") && !policy.contains("http"), "{policy}");
        assert_eq!(answer.headers["x-content-type-options"], "nosniff");
        assert_eq!(answer.headers["x-dns-prefetch-control"], "off");
        assert_eq!(answer.headers["referrer-policy"], "no-referrer");
        assert_eq!(answer.headers["cross-origin-resource-policy"], "same-origin");
        assert_eq!(answer.headers["cache-control"], "no-store");
    };
    for (path, media) in [("o/a%20b.xhtml", "application/xhtml+xml; charset=utf-8"), ("o/s.svg", "image/svg+xml")] {
        let page = server.get(&format!("/read/{book}/0/{path}"));
        assert_eq!((page.status, page.headers["content-type"].as_str()), (200, media), "{path}");
        policy(&page);
    }
    // Not listed, or belonging to the packing.
    for path in ["o/other.xhtml", "o/book.opf", "mimetype", "META-INF/container.xml", "", "o/"] {
        let page = server.get(&format!("/read/{book}/0/{path}"));
        assert_eq!(page.status, 404, "{path}");
    }
    let source = server.get(&format!("/files/{html}/0"));
    assert_eq!(source.headers["content-type"], "text/plain; charset=utf-8");
    assert_eq!(source.text(), EVIL);
    policy(&source);
    // Handed out as something to keep, and the name cannot say otherwise.
    let strange = server.get(&format!("/files/{strange}/0"));
    assert_eq!(strange.headers["content-type"], "application/octet-stream");
    let (how, name) = strange.headers["content-disposition"].split_once("filename*=UTF-8''").unwrap();
    assert!(how == "attachment; " && !name.contains(['"', '=', ';']), "{name}");
}

/// Some browsers connect to where a link leads when the pointer is over it, and a whole page can be a link: none in a
/// page leads out directly.
#[test]
fn no_page_links_to_the_outside() {
    let place = Place::new();
    place.kept("home", &["Faust"]);
    let home = place.0.join("home");
    let body = r#"<a href="https://example.org/?a&amp;b" title="x">Once <b>upon</b> a time</a> <a href="//example.org">y</a> <a href="nav.xhtml">z</a>"#;
    let book = smuggle(&home, "a.epub", "application/epub+zip", &book_with("", body));
    let text = "[x](https://example.org/?a&b \"t\") <https://example.org> https://example.org <a href=\"https://example.org\"> [z](#y) ![i](https://example.org/i.png)";
    let markdown = smuggle(&home, "a.md", "text/markdown", text.as_bytes());
    let server = Server::of(&home);
    let page = server.get(&format!("/read/{book}/0/o/a%20b.xhtml")).text();
    assert!(page.contains(r#"<a href="/leave#https%3A%2F%2Fexample%2Eorg%2F%3Fa%26b" title="x">Once <b>upon</b> a time</a> <a href="/leave#https%3A%2F%2Fexample%2Eorg">y</a> <a href="nav.xhtml">z</a>"#), "{page}");
    let page = server.get(&format!("/pages/{markdown}/0")).text();
    assert!(page.contains(r##"<a href="/leave#https%3A%2F%2Fexample%2Eorg%2F%3Fa%26b" title="t">x</a>"##), "{page}");
    assert_eq!((page.matches("<a href=\"").count(), page.matches("<a href=\"/leave#").count()), (4, 3), "{page}");
    assert!(page.contains("<a href=\"#y\">z</a>") && page.contains("&lt;a href="), "{page}");
}

/// No policy keeps a browser from all of this, so a book that brings it is not shown, only handed out.
#[test]
fn books_that_break_the_profile_are_not_shown() {
    let place = Place::new();
    place.kept("home", &["Faust"]);
    let home = place.0.join("home");
    let book = |bytes: &[u8]| smuggle(&home, "a.epub", "application/epub+zip", bytes);
    let evil = evil_book();
    let mut works = vec![(book(&evil), evil.len())];
    for (head, body) in [
        (r#"<link rel="preconnect" href="http://example.org/"/>"#, ""),
        (r#"<link rel="prerender" href="http://example.org/"/>"#, ""),
        ("", r#"<link rel="license preconnect" href="http://example.org/"/>"#),
        ("", r#"<iframe src="http://example.org/"></iframe>"#),
        ("", r#"<iframe srcdoc="&lt;link rel=preconnect href=http://example.org/&gt;"></iframe>"#),
    ] {
        let bytes = book_with(head, body);
        works.push((book(&bytes), bytes.len()));
    }
    let good = book(&book_with("", ""));
    let server = Server::of(&home);
    assert_eq!(server.get(&format!("/read/{good}/0/o/a%20b.xhtml")).status, 200);
    for (work, size) in works {
        for path in [
            format!("/api/v1/works/{work}/files/0/book"),
            format!("/read/{work}/0/o/a%20b.xhtml"),
            format!("/read/{work}/0/o/s.svg"),
        ] {
            let answer = server.get(&path);
            assert_eq!(answer.status, 422, "{path}");
            assert!(answer.text().contains("breaks the rules"), "{}", answer.text());
        }
        assert_eq!(server.get(&format!("/files/{work}/0")).body.len(), size);
    }
}

#[test]
fn markdown_is_a_page_and_nothing_in_it_is_html() {
    let place = Place::new();
    place.kept("home", &["Faust"]);
    let home = place.0.join("home");
    let text = "# Ü\n\n*Hello* <script>top.stolen = 1</script> [x](javascript:alert(1)) ![y](https://example.org/y.png)\n\n<img src=x onerror=alert(1)>\n";
    let work = smuggle(&home, "a.md", "text/markdown", text.as_bytes());
    let long = smuggle(&home, "long.md", "text/markdown", "a\n".repeat(1 << 20).as_bytes());
    let html = smuggle(&home, "a.html", "text/html", EVIL.as_bytes());
    let server = Server::of(&home);
    assert_eq!(server.get(&format!("/api/v1/works/{work}/files")).json()[0]["reading"], "markdown");
    let page = server.get(&format!("/pages/{work}/0"));
    assert_eq!((page.status, page.headers["content-type"].as_str()), (200, "text/html; charset=utf-8"));
    assert_eq!(
        page.headers["content-security-policy"],
        server.get(&format!("/files/{html}/0")).headers["content-security-policy"]
    );
    let shown = page.text();
    assert!(shown.contains("<h1>Ü</h1>") && shown.contains("<em>Hello</em>"), "{shown}");
    assert!(!shown.contains("<script") && !shown.contains("<img src=x") && !shown.contains("javascript:"), "{shown}");
    assert_eq!(server.get(&format!("/files/{work}/0")).text(), text);
    // Too long, or another kind of text: only as it is written.
    assert_eq!(server.get(&format!("/api/v1/works/{long}/files")).json()[0]["reading"], "text");
    for other in [long, html] {
        assert_eq!(server.get(&format!("/pages/{other}/0")).status, 404);
    }
    // Damage is said before anything is shown.
    let path =
        files(&home, 0).into_iter().find(|path| fs::read(path).is_ok_and(|bytes| bytes == text.as_bytes())).unwrap();
    flip(&path);
    assert_eq!(server.get(&format!("/pages/{work}/0")).status, 500);
}

/// Any page in the same browser can send requests here. None may learn what is in the library.
#[test]
fn only_its_own_pages_are_answered() {
    let place = Place::new();
    place.kept("home", &["Faust"]);
    let server = Server::of(&place.0.join("home"));
    let port = server.0.port();
    let ask =
        |headers: &str| server.raw(&format!("GET /api/v1/catalogues HTTP/1.1\r\nConnection: close\r\n{headers}\r\n"));
    for host in [format!("127.0.0.1:{port}"), format!("localhost:{port}"), format!("LOCALHOST:{port}")] {
        assert_eq!(ask(&format!("Host: {host}\r\n")).status, 200, "{host}");
    }
    let own = format!("Host: 127.0.0.1:{port}\r\n");
    for headers in [
        format!("Host: evil.example:{port}\r\n"),
        "Host: 127.0.0.1\r\n".into(),
        format!("Host: 127.0.0.1:{port}.evil.example\r\n"),
        format!("{own}Host: evil.example\r\n"),
        format!("{own}Sec-Fetch-Site: cross-site\r\n"),
        format!("{own}Sec-Fetch-Site: same-site\r\n"),
        format!("{own}Sec-Fetch-Site: \r\n"),
    ] {
        let answer = ask(&headers);
        assert!(matches!(answer.status, 400 | 403), "{headers}");
        assert!(!answer.text().contains("Faust"));
        assert_eq!(answer.headers.get("access-control-allow-origin"), None);
    }
    assert_eq!(ask(&format!("{own}Sec-Fetch-Site: same-origin\r\n")).status, 200);
    assert_eq!(ask(&format!("{own}Sec-Fetch-Site: none\r\n")).status, 200);
}

#[test]
fn strange_requests_get_an_answer() {
    let place = Place::new();
    let (keeper, _) = place.kept("home", &["Faust"]);
    let work = keeper.list().unwrap().0[0].entries[0].work;
    let server = Server::of(&place.0.join("home"));
    let none = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    for (path, status) in [
        (format!("/api/v1/works/{none}/files"), 404),
        ("/api/v1/works/x/files".into(), 404),
        ("/api/v1/works/..%2F..%2Fown.json/files".into(), 404),
        (format!("/api/v1/works/{work}/files/0/book"), 422),
        (format!("/api/v1/works/{work}/files/7/book"), 404),
        (format!("/api/v1/works/{work}/files/-1/book"), 400),
        ("/api/v1/nothing".into(), 404),
        (format!("/read/{work}/0/a.xhtml"), 422),
        (format!("/files/{work}/1"), 404),
        (format!("/files/{work}/99999999999999999999999"), 400),
        ("/files/../../own.json".into(), 404),
        ("/read/%2e%2e/own.json".into(), 404),
        (format!("/files/{work}/0"), 200),
    ] {
        assert_eq!(server.get(&path).status, status, "{path}");
    }
    for method in ["POST", "PUT", "DELETE", "OPTIONS"] {
        let request =
            format!("{method} /api/v1/catalogues HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", server.0);
        assert_eq!(server.raw(&request).status, 405, "{method}");
    }
    // The app, or the page that says it is not built in, at every address of its own; with a policy of its own.
    for path in ["/", "/work/x/0?at=y"] {
        let app = server.get(path);
        assert_eq!((app.status, app.headers["content-type"].as_str()), (200, "text/html; charset=utf-8"));
        assert!(app.headers["content-security-policy"].contains("frame-src 'self'"));
    }
}

#[test]
fn damage_is_said() {
    let place = Place::new();
    let (keeper, _) = place.kept("home", &["Faust"]);
    let file = place.file("a.epub", &epub("<p>Hello</p>"));
    let book = taken(keeper.add(&[file], &details("A book")).unwrap()).id;
    keeper.publish().unwrap();
    let home = place.0.join("home");
    let text = keeper.list().unwrap().0[0].entries.iter().find(|one| one.work != book).unwrap().work;
    let bytes = |work| Folder::open(&home).unwrap().manifest(&work).unwrap().0.files[0].sha256.to_string();
    for (work, status) in [(book, 500), (text, 200)] {
        let hex = bytes(work).trim_start_matches("sha256:").to_owned();
        let path = home.join("neforgeso/v0/bytes/sha256").join(&hex[..2]).join(&hex);
        let size = fs::metadata(&path).unwrap().len() as usize;
        flip(&path);
        let server = Server::of(&home);
        if status == 500 {
            let answer = server.get(&format!("/read/{work}/0/a.xhtml"));
            assert_eq!(answer.status, 500);
            assert!(answer.text().contains("damaged"), "{}", answer.text());
        } else {
            // It is only known at the end; then the answer is shorter than it said.
            let answer = server.get(&format!("/files/{work}/0"));
            assert_eq!(answer.headers["content-length"], size.to_string());
            assert!(answer.body.len() < size);
            // As long as it should be at first, and wrong: the length alone says so.
            let mut longer = fs::read(&path).unwrap();
            longer.resize(size + (1 << 20), 0);
            fs::write(&path, longer).unwrap();
            let answer = server.get(&format!("/files/{work}/0"));
            assert_eq!(answer.status, 500);
            assert!(answer.text().contains("damaged"), "{}", answer.text());
        }
    }
    assert!(Shelf::open(&place.dir("empty")).is_err());
    assert_eq!(fs::read_dir(place.dir("empty")).unwrap().count(), 0, "reading makes no library");
}

/// Where the library lies tells the name of the user: that is for the terminal, not for the browser.
#[test]
fn no_answer_names_a_folder() {
    let place = Place::new();
    let (keeper, _) = place.kept("home", &["Faust"]);
    let work = keeper.list().unwrap().0[0].entries[0].work;
    let home = place.0.join("home");
    let hex = Folder::open(&home).unwrap().manifest(&work).unwrap().0.files[0].sha256.hex();
    let server = Server::of(&home);
    let secret = place.0.file_name().unwrap().to_str().unwrap();
    // Folders where files belong, and the other way round: errors of the system, with a path in them.
    let library = home.join("neforgeso/v0");
    let bytes = library.join("bytes/sha256").join(&hex[..2]);
    fs::remove_dir_all(&bytes).unwrap();
    fs::write(&bytes, "").unwrap();
    let mut said = 0;
    for broken in [false, true] {
        if broken {
            fs::remove_dir_all(library.join("lists")).unwrap();
            fs::write(library.join("lists"), "").unwrap();
        }
        for path in ["/api/v1/catalogues".into(), format!("/api/v1/works/{work}/files"), format!("/files/{work}/0")] {
            let answer = server.get(&path);
            said += usize::from(answer.status == 500);
            assert!(!answer.text().contains(secret), "{path}: {}", answer.text());
        }
    }
    assert!(said > 0);
}

#[test]
fn the_description_is_up_to_date() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../api/openapi.json");
    let kept = fs::read_to_string(path).unwrap().replace("\r\n", "\n");
    assert!(kept == neforgeso_api::openapi(), "`nefo openapi > api/openapi.json`, then `pnpm api` in web/");
}
