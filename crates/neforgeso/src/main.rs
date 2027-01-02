// SPDX-License-Identifier: AGPL-3.0-or-later
//! `nefo`: a library on this device, and its copies in folders. It opens no connection.

use std::{
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::{ExitCode, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use kernoid_core::Sha256Hash;
use kernoid_runtime::{
    bail, cli, commands,
    error::{Context, Result},
    system,
};
use neforgeso_service::{
    Added, Became, Book, Condition, Details, Library, NewKey, Report, STATES_MOST, Secrets, Shelf, Works,
};

commands! {
    /// The library that does not forget. An early version: later ones may not read its catalogues any more.
    struct Nefo {
        /// The folder of the library; else one of your own in the system's place for data.
        #[arg(long, env = "NEFO_LIBRARY", global)]
        library: Option<PathBuf>,
        /// Keep the catalogue's key in this folder, not in the system's key store.
        #[arg(long, env = "NEFO_KEYS", global)]
        keys: Option<PathBuf>,
        #[arg(command)]
        command: Command,
    }
}

commands! {
    enum Command {
        /// Make a catalogue; shows its recovery code once.
        Init {
            /// What the catalogue is called.
            name: String,
        },
        /// Take in a work: one file, or several that belong together. Books in EPUB are checked first. The same files again correct what is said about them.
        Add {
            #[arg(required)]
            files: Vec<PathBuf>,
            #[arg(long)]
            title: String,
            /// An author; may be given several times.
            #[arg(long)]
            by: Vec<String>,
            /// A language, as `de`; may be given several times.
            #[arg(long)]
            lang: Vec<String>,
            /// When it was made, as `1808`.
            #[arg(long)]
            made: Option<String>,
            /// What is known of the rights: `public-domain`, `consent`, `unknown`, or a licence as `CC-BY-4.0`.
            #[arg(long)]
            rights: String,
            /// The country the rights are for, as `PT`; `*` for all.
            #[arg(long = "in", default = "*")]
            place: String,
            #[arg(long, default = "text", values = &["text", "scan"])]
            kind: String,
            /// How far a text is.
            #[arg(long, values = &["machine", "corrected", "checked"])]
            stage: Option<String>,
        },
        /// Sign a new state of the catalogue with everything added.
        Publish {
            /// Join two versions of the catalogue that are both yours, as after a restored backup: the new state has the works of both. If somebody else has the key, change it instead.
            #[arg(long)]
            resolve: bool,
        },
        /// Show the catalogues and their works.
        List,
        /// Read everything and compare every hash.
        Check {
            /// A copy to check instead of the library.
            folder: Option<PathBuf>,
        },
        /// Write the whole library to a folder, such as a stick, or bring the copy there up to date.
        Copy {
            folder: PathBuf,
        },
        /// Take over what is new in a copy, and replace damaged works from it.
        Follow {
            folder: PathBuf,
            /// The id of a catalogue to take in that is not in the library yet.
            #[arg(long)]
            catalogue: Option<Sha256Hash>,
        },
        /// Read the library in the browser, on this device only. Ends with Ctrl-C.
        Serve {
            /// Where the browser finds it; 0 for any port that is free.
            #[arg(long, default = "18742")]
            port: u16,
            /// Only say the address, and open no browser.
            #[arg(long)]
            no_browser: bool,
        },
        /// Print the description of the interface that `serve` offers to programs (OpenAPI).
        Openapi,
        /// The key of the catalogue.
        Key {
            #[arg(command)]
            command: Key,
        },
    }
}

commands! {
    enum Key {
        /// Change the key and the recovery code. Asks for the recovery code, or reads it from a pipe.
        Change {
            /// The key is lost or stolen from here: change it with the recovery code alone.
            #[arg(long)]
            emergency: bool,
            /// The number of the last state that is right, if a thief has signed states with the key; else the newest one.
            #[arg(long)]
            last: Option<u64>,
            /// The id of the catalogue; else the one kept here.
            #[arg(long)]
            catalogue: Option<Sha256Hash>,
        },
        /// Shorten a catalogue that has many states: it goes on from its first one, with a new key and all its works. Asks for the recovery code, or reads it from a pipe.
        Shorten,
    }
}

/// From how many states on the keeper is told that a catalogue has to be shortened.
const ALMOST_FULL: usize = STATES_MOST / 10 * 9;

fn main() -> ExitCode {
    let mut arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if arguments.is_empty() {
        arguments.push("--help".into());
    }
    let nefo: Nefo = match cli::read("nefo", env!("CARGO_PKG_VERSION"), arguments, |name| std::env::var_os(name)) {
        Ok(nefo) => nefo,
        Err(stop) => return stop.print(),
    };
    match run(nefo) {
        Ok(true) => ExitCode::SUCCESS,
        // Done, but not everything is in order.
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("nefo: {}", plain(&format!("{e:#}")));
            ExitCode::from(2)
        }
    }
}

fn run(nefo: Nefo) -> Result<bool> {
    let home = match nefo.library {
        Some(folder) => folder,
        None => system::data_dir().context("there is no place for data; --library names one")?.join("neforgeso"),
    };
    match nefo.command {
        // Both write nothing, so they need no lock.
        Command::Serve { port, no_browser } => return serve(&home, port, !no_browser),
        Command::Openapi => {
            print!("{}", neforgeso_api::openapi());
            return Ok(true);
        }
        _ => {}
    }
    let library = Library::open(&home, nefo.keys.map_or(Secrets::System, Secrets::Folder))?;
    match nefo.command {
        Command::Init { name } => {
            let new = library.init(&name)?;
            let list = new.list;
            put_to_use(&library, new)?;
            println!("The catalogue {} is made: {list}", plain(&name));
            Ok(true)
        }
        Command::Add { files, title, by, lang, made, rights, place, kind, stage } => {
            let details = Details { title, by, lang, made, kind, stage, rights, place };
            let (work, books) = match library.add(&files, &details)? {
                Added::Taken(work, books) => (work, books),
                Added::Refused(books) => {
                    for (name, Book { refused, more, .. }) in &books {
                        eprintln!("{} does not keep the profile for books in EPUB:", plain(name));
                        refused.iter().for_each(|one| eprintln!("  {}", plain(&one.to_string())));
                        if *more > 0 {
                            eprintln!("  … and {more} more places");
                        }
                    }
                    bail!(
                        "nothing was taken in. The rules and what to do are in neforgeso's documentation, docs/epub.md"
                    );
                }
            };
            for (name, book) in &books {
                println!("{} could be better:", plain(name));
                hints(&book.hints.iter().map(ToString::to_string).collect::<Vec<_>>());
            }
            println!("{} is taken in: {}", plain(&work.title), work.id);
            println!("It is in the catalogue after `nefo publish`.");
            Ok(true)
        }
        Command::Publish { resolve: false } => {
            let (number, count) = library.publish()?;
            println!("State {number} is signed: {}.", works(count));
            let states = library.states()?;
            if states >= ALMOST_FULL {
                println!("The catalogue has {states} states, and it can have {STATES_MOST}. To make room,");
                println!("shorten it: `nefo key shorten`. It changes the key and needs the recovery code.");
            }
            Ok(true)
        }
        Command::Publish { resolve: true } => {
            let signed = library.resolve()?;
            println!("State {} is signed and joins the versions: {}.", signed.number, works(signed.works));
            if signed.missing > 0 {
                println!("The entries of {} of them are not here, so works may be missing.", signed.missing);
            }
            println!(
                "`nefo check` says whether all works are here; `nefo follow` with the other copy brings the rest."
            );
            Ok(signed.missing == 0)
        }
        Command::List => {
            let (catalogues, waiting) = library.list()?;
            let mut fine = true;
            for one in &catalogues {
                println!("{}{}", plain(&one.name), if one.own { " (kept here)" } else { "" });
                println!("  {}", one.list);
                if let Some(wrong) = &one.wrong {
                    fine = false;
                    println!("  The catalogue is not in order: {}", plain(wrong));
                    continue;
                }
                println!("  {}, {}", state(one.state), works(one.entries.len()));
                for notice in &one.notices {
                    fine = false;
                    println!("  {}", notice.words(one.own));
                }
                for entry in &one.entries {
                    let disputed = if one.disputed.contains(&entry.work) { " (disputed)" } else { "" };
                    println!("  - {}{disputed}", described(entry));
                }
            }
            if !waiting.is_empty() {
                println!("Not published yet:");
                waiting.iter().for_each(|entry| println!("  - {}", described(entry)));
            }
            if catalogues.is_empty() {
                println!("There is no catalogue yet. `nefo init` makes one, `nefo follow` takes one from a folder.");
            }
            Ok(fine)
        }
        Command::Check { folder } => {
            let (catalogues, waiting) = library.check(folder.as_deref())?;
            let mut fine = waiting.lacking.is_empty();
            for one in &catalogues {
                let name = if one.name.is_empty() { one.list.to_string() } else { plain(&one.name) };
                println!("{name}: {}, {} whole", state(one.state), works(one.works.whole));
                if let Some(wrong) = &one.wrong {
                    println!("  The catalogue is not in order: {}", plain(wrong));
                }
                lacking(&one.works);
                fine &= one.wrong.is_none() && one.works.lacking.is_empty();
            }
            if waiting.whole + waiting.lacking.len() > 0 {
                println!("Not published yet: {} whole", works(waiting.whole));
                lacking(&waiting);
            }
            if catalogues.is_empty() {
                println!("There is no catalogue here.");
                // A copy without one did not get far; a library may be new.
                if folder.is_some() {
                    fine = false;
                    println!("If this was to be a copy, writing it did not get to its end: `nefo copy` finishes it.");
                }
            }
            Ok(fine)
        }
        Command::Copy { folder } => {
            let reports = library.copy(&folder)?;
            let fine = reports.iter().map(|one| report(one, true)).fold(true, |a, b| a & b);
            if fine {
                println!("Before you rely on a stick, unplug it, plug it in again and run `nefo check` on it.");
            }
            Ok(fine)
        }
        Command::Follow { folder, catalogue } => {
            let (reports, unknown) = library.follow(&folder, catalogue)?;
            let fine = reports.iter().map(|one| report(one, false)).fold(true, |a, b| a & b);
            for (list, name) in &unknown {
                match name {
                    Ok(name) => {
                        println!(
                            "There is also a catalogue that calls itself {}. To take it in, compare its id",
                            plain(name)
                        );
                        println!("with one you got from somebody you trust, and add: --catalogue {list}");
                    }
                    Err(e) => println!("There is also a catalogue that cannot be read: {}", plain(&format!("{e:#}"))),
                }
            }
            if reports.is_empty() && unknown.is_empty() {
                println!("There is no catalogue in this folder.");
            }
            Ok(fine && !reports.is_empty())
        }
        Command::Serve { .. } | Command::Openapi => unreachable!("done above"),
        Command::Key { command: Key::Change { emergency, last, catalogue } } => {
            let code = code()?;
            let new = library.change_key(catalogue, &code, emergency, last)?;
            let (planned, shortens) = (new.planned, new.shortens());
            put_to_use(&library, new)
                .context("the key was NOT changed. Keep the old recovery code; the one shown here is void")?;
            println!(
                "The catalogue has a new key. The old recovery code is of no use to you any more: destroy it once"
            );
            println!("the change has reached your copies.");
            if !planned {
                println!("This is an emergency: if somebody still has the old key and the old code, theirs wins.");
            }
            if shortens {
                sign_shortened(&library)?;
            } else {
                println!("Now sign a state with it: `nefo publish`. Then bring it to the copies: `nefo copy`.");
            }
            Ok(true)
        }
        Command::Key { command: Key::Shorten } => {
            let new = library.shorten(&code()?)?;
            put_to_use(&library, new)
                .context("the catalogue was NOT shortened. Keep the old recovery code; the one shown here is void")?;
            sign_shortened(&library)?;
            Ok(true)
        }
    }
}

/// Signs the state that follows the shortening of a catalogue: nobody should see the change without all works.
fn sign_shortened(library: &Library) -> Result<()> {
    let (number, count) = library.publish().context(
        "the key was changed, but no state is signed yet. Do that before you copy the catalogue: `nefo publish`",
    )?;
    println!("The catalogue goes on from an early state, and has room again.");
    println!("State {number} is signed: {}. Bring it to the copies: `nefo copy`.", works(count));
    Ok(())
}

fn code() -> Result<String> {
    if io::stdin().is_terminal() {
        return ask_for_code();
    }
    let mut code = String::new();
    io::stdin().take(1000).read_to_string(&mut code).context("the recovery code cannot be read")?;
    Ok(code)
}

/// Names a few of the hints; a book can have hundreds of the same kind.
fn hints(hints: &[String]) {
    const SHOWN: usize = 10;
    hints.iter().take(SHOWN).for_each(|one| println!("  {}", plain(one)));
    if hints.len() > SHOWN {
        println!("  … and {} more", hints.len() - SHOWN);
    }
}

/// Shows the recovery code, and only then puts the key to use: a code nobody saw could never be shown again.
fn put_to_use(library: &Library, new: NewKey) -> Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "\nNew recovery code – write it down and keep it apart from this device. It is not shown again:\n")?;
    writeln!(out, "    {}\n", new.code)?;
    writeln!(out, "Only with it can the key be changed if this device is lost or stolen.")?;
    out.flush()?;
    library.commit(new)
}

/// Says what became of a catalogue; whether all is well.
fn report(one: &Report, copy: bool) -> bool {
    let there = if copy { "the copy" } else { "the library" };
    println!("{}: {}", plain(&one.name), state(one.state));
    if one.taken_back {
        println!("  A change of key made newer states void that {there} had.");
    }
    let mut fine = true;
    match &one.became {
        Became::Newer(None) => println!("  New in {there}."),
        Became::Newer(Some(from)) => println!("  Brought up to date from state {from}."),
        Became::Same => println!("  Already up to date."),
        Became::Behind if copy => {
            fine = false;
            println!("  The copy is newer than the library and was left as it is. `nefo follow` takes it over.");
        }
        Became::Behind => println!("  The folder has an older state; the library keeps its own."),
        Became::Contradiction { .. } => {
            fine = false;
            println!("  Contradiction: it has other signed versions. Nothing was taken over; `nefo list` says more.");
        }
        Became::Unfinished => {
            fine = false;
            println!("  The folder has no state of it: a copy that did not get to its end. Nothing was taken over.");
        }
        Became::Refused(why) => {
            fine = false;
            println!("  Refused: {}", plain(why));
        }
    }
    if one.works.whole + one.works.lacking.len() > 0 {
        println!("  {} whole, {} of them brought now", works(one.works.whole), one.works.brought);
    }
    for work in &one.works.repaired {
        println!("  Was damaged, replaced: {}", plain(&work.title));
    }
    lacking(&one.works);
    one.notes.iter().for_each(|note| println!("  Note: {}.", plain(note)));
    fine && one.works.lacking.is_empty() && one.notes.is_empty()
}

fn lacking(works: &Works) {
    for (work, condition) in &works.lacking {
        let how = if *condition == Condition::Damaged { "Damaged" } else { "Missing" };
        println!("  {how}: {} ({})", plain(&work.title), work.id);
    }
}

fn works(count: usize) -> String {
    if count == 1 { "1 work".into() } else { format!("{count} works") }
}

fn state(state: Option<(u64, u64)>) -> String {
    let Some((number, time)) = state else { return "no state yet".into() };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |now| now.as_millis() as u64);
    let age = match now.saturating_sub(time) / 86_400_000 {
        0 => "less than a day old".into(),
        1 => "1 day old".into(),
        days => format!("{days} days old"),
    };
    format!("state {number}, {age}")
}

/// How many characters of a title are shown in a list.
const TITLE_SHOWN: usize = 300;

fn described(entry: &neforgeso_service::Entry) -> String {
    let mut text = plain(&entry.title.chars().take(TITLE_SHOWN).collect::<String>());
    if entry.title.chars().nth(TITLE_SHOWN).is_some() {
        text.push('…');
    }
    if !entry.by.is_empty() {
        text += &format!(" – {}", plain(&entry.by.join(", ")));
    }
    if !entry.lang.is_empty() {
        text += &format!(" [{}]", plain(&entry.lang.join(", ")));
    }
    text
}

/// Shows the library in the browser.
fn serve(home: &Path, port: u16, browser: bool) -> Result<bool> {
    let shelf = Shelf::open(home).context("`nefo init` makes a library, `nefo follow` takes one from a folder")?;
    let ready = |address| {
        let address = format!("http://{address}/");
        println!("The library is open at {address} – on this device only. Ctrl-C closes it.");
        if browser && !open_browser(&address) {
            println!("The browser could not be opened: enter the address there yourself.");
        }
    };
    neforgeso_api::serve(shelf, port, ready)
        .with_context(|| format!("port {port} cannot be used; --port names another, or 0 for any that is free"))?;
    Ok(true)
}

/// Opens an address of our own in the browser the user has chosen.
fn open_browser(address: &str) -> bool {
    let program = if cfg!(target_os = "macos") {
        "open"
    } else if cfg!(windows) {
        "explorer"
    } else {
        "xdg-open"
    };
    let (none, no) = (Stdio::null(), Stdio::null());
    std::process::Command::new(program).arg(address).stdin(Stdio::null()).stdout(none).stderr(no).spawn().is_ok()
}

/// Asks for the recovery code without showing what is typed.
#[cfg(unix)]
fn ask_for_code() -> Result<String> {
    Ok(kernoid_runtime::terminal::read_hidden("Recovery code: ")?.to_string())
}

/// kernoid can hide what is typed on Unix only (a wish to kernoid), so this says that it is seen.
#[cfg(not(unix))]
fn ask_for_code() -> Result<String> {
    use io::BufRead;

    eprint!("Recovery code (what you type can be seen): ");
    let mut code = String::new();
    io::stdin().lock().take(1000).read_line(&mut code).context("the recovery code cannot be read")?;
    Ok(code)
}

/// Text from a catalogue for the terminal: what could move the cursor, change colours or turn the direction is shown as
/// `�`, so that a title cannot pass itself off as a message of the program.
fn plain(text: &str) -> String {
    let harmless = |c: char| {
        !c.is_control()
            && !matches!(c, '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    };
    text.chars().map(|c| if harmless(c) { c } else { '\u{fffd}' }).collect()
}

#[cfg(test)]
mod tests {
    use super::plain;

    #[test]
    fn a_title_cannot_draw_on_the_terminal() {
        assert_eq!(plain("Faust – für Gäste"), "Faust – für Gäste");
        assert_eq!(plain("a\u{1b}[2Jb\nc\u{202e}d\u{61c}"), "a\u{fffd}[2Jb\u{fffd}c\u{fffd}d\u{fffd}");
    }
}
