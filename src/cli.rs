use std::{
    env,
    ffi::OsString,
    fs::OpenOptions,
    io,
    io::{Read, Write},
    os::unix::{net::UnixStream, process::CommandExt as _},
    path::{Path, PathBuf},
    process::{Child, Command, ExitCode, Stdio},
    thread,
    time::{Duration, Instant},
};

use crate::{control, control::ControlError, daemon};

pub const SERVER_ARG: &str = "__server";

const USAGE: &str = "\
Share a directory with remote peers, or mount one they share.

Usage: lofuse [COMMAND] [ARGS]

  share   s   [DIR] [--read] [-p PORT] [-b ADDR] [--expire MINUTES]
              share a directory and print PORT:CODE for one peer
  invite  i   [DIR] [--read] [--expire MINUTES]
              print PORT:CODE for one more peer
  connect c   HOST:PORT:CODE [-o NAME] [--cache SECONDS]
              mount a shared directory under the current one
  list    ls  print all shares and mounts
  peers   p   [DIR]  print the peers of a share
  kick    k   NUMBER [DIR]  disconnect a peer for good
  revoke  r   [DIR]  cancel the unused codes of a share
  attach  a   [DIR]  follow what happens on a share or mount
  stop        [DIR] | --all  stop sharing a directory, or unmount one

  --help  -h  print this
  --version   print the version

DIR is the current directory unless given. lofuse alone is lofuse list.
Codes expire after 10 minutes unless --expire says otherwise (0 for never).
";

/// Every command by its name and its short form, if it has one.
const COMMANDS: &[(&str, Option<&str>)] = &[
    ("share", Some("s")),
    ("invite", Some("i")),
    ("connect", Some("c")),
    ("list", Some("ls")),
    ("peers", Some("p")),
    ("kick", Some("k")),
    ("revoke", Some("r")),
    ("attach", Some("a")),
    ("stop", None),
];

const SERVER_START_TIMEOUT: Duration = Duration::from_secs(5);
const SERVER_START_POLL: Duration = Duration::from_millis(20);
const FAILURE_EXIT: u8 = 1;
const USAGE_EXIT: u8 = 2;
const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error(transparent)]
    Control(#[from] ControlError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("unknown command {0:?}; see lofuse --help")]
    UnknownCommand(String),
    #[error("nothing is shared or mounted")]
    NoServer,
    #[error("the lofuse server did not start; its log is {}", .0.display())]
    ServerDidNotStart(PathBuf),
    #[error("the lofuse server went away before answering")]
    NoAnswer,
    #[error("the lofuse server went away while answering")]
    AnswerCutShort,
}

#[derive(Debug, PartialEq, Eq)]
enum Request<'a> {
    Help,
    Version,
    Server,
    Command {
        name: &'static str,
        args: &'a [OsString],
    },
}

impl CliError {
    const fn exit_code(&self) -> u8 {
        match self {
            Self::UnknownCommand(_) => USAGE_EXIT,
            _ => FAILURE_EXIT,
        }
    }

    /// A server that exits as idle can close a connection it never took up.
    fn hang_up(err: io::Error, answered: bool) -> Self {
        let is_hang_up = matches!(
            err.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionReset
        );

        match (is_hang_up, answered) {
            (false, _) => Self::Io(err),
            (true, false) => Self::NoAnswer,
            (true, true) => Self::AnswerCutShort,
        }
    }
}

fn command_name(word: &str) -> Option<&'static str> {
    COMMANDS
        .iter()
        .find(|(name, short)| *name == word || *short == Some(word))
        .map(|(name, _)| *name)
}

fn parse(words: &[OsString]) -> Result<Request<'_>, CliError> {
    let Some((first, args)) = words.split_first() else {
        return Ok(Request::Command {
            name: "list",
            args: &[],
        });
    };
    let word = first.to_string_lossy();

    match &*word {
        "-h" | "--help" | "help" => Ok(Request::Help),
        "-V" | "--version" => Ok(Request::Version),
        SERVER_ARG => Ok(Request::Server),
        _ => command_name(&word)
            .map(|name| Request::Command { name, args })
            .ok_or_else(|| CliError::UnknownCommand(word.into_owned())),
    }
}

fn starts_server(command: &str) -> bool {
    matches!(command, "share" | "connect")
}

fn succeeds_without_server(command: &str, args: &[OsString]) -> bool {
    command == "list" || (command == "stop" && args.iter().any(|arg| arg == "--all"))
}

fn start_server(dir: &Path) -> Result<Child, CliError> {
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("log"))?;
    let child = Command::new(env::current_exe()?)
        .arg(SERVER_ARG)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log)
        .process_group(0)
        .spawn()?;

    Ok(child)
}

/// A server that exits at once without failing found another one running,
/// whose socket is then waited for instead.
fn wait_for_server(server: &mut Child, socket: &Path, log: &Path) -> Result<UnixStream, CliError> {
    let deadline = Instant::now() + SERVER_START_TIMEOUT;
    loop {
        if let Ok(stream) = UnixStream::connect(socket) {
            return Ok(stream);
        }
        let has_failed = server.try_wait()?.is_some_and(|status| !status.success());
        if has_failed || Instant::now() >= deadline {
            return Err(CliError::ServerDidNotStart(log.to_path_buf()));
        }
        thread::sleep(SERVER_START_POLL);
    }
}

fn connect(dir: &Path, command: &str) -> Result<Option<UnixStream>, CliError> {
    let socket = dir.join("sock");
    if let Ok(stream) = UnixStream::connect(&socket) {
        return Ok(Some(stream));
    }
    if !starts_server(command) {
        return Ok(None);
    }
    let mut server = start_server(dir)?;

    wait_for_server(&mut server, &socket, &dir.join("log")).map(Some)
}

/// Prints one frame of the server's answer, and returns the exit code once
/// it comes.
fn print_frame(
    kind: u8,
    bytes: &[u8],
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<Option<u8>, CliError> {
    match kind {
        control::OUT => {
            out.write_all(bytes)?;
            out.write_all(b"\n")?;
        }
        control::ERR => {
            err.write_all(b"lofuse: ")?;
            err.write_all(bytes)?;
            err.write_all(b"\n")?;
        }
        control::EXIT => {
            let code = bytes.first().copied().ok_or(ControlError::Malformed)?;

            return Ok(Some(code));
        }
        _ => return Err(ControlError::Malformed.into()),
    }

    Ok(None)
}

fn relay(
    stream: &mut impl Read,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<u8, CliError> {
    let mut answered = false;
    loop {
        let (kind, bytes) = match control::read_frame(stream) {
            Ok(frame) => frame,
            Err(ControlError::Io(io_err)) => return Err(CliError::hang_up(io_err, answered)),
            Err(other) => return Err(other.into()),
        };
        answered = true;
        if let Some(code) = print_frame(kind, &bytes, out, err)? {
            return Ok(code);
        }
    }
}

fn ask(dir: &Path, cwd: &Path, command: &str, args: &[OsString]) -> Result<u8, CliError> {
    let Some(mut stream) = connect(dir, command)? else {
        return if succeeds_without_server(command, args) {
            Ok(0)
        } else {
            Err(CliError::NoServer)
        };
    };
    let mut words = vec![OsString::from(command)];
    words.extend_from_slice(args);
    control::send_request(&mut stream, cwd, &words).map_err(|err| CliError::hang_up(err, false))?;

    relay(
        &mut stream,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    )
}

fn run_command(command: &str, args: &[OsString]) -> Result<u8, CliError> {
    let dir = control::dir()?;
    let cwd = env::current_dir()?;

    match ask(&dir, &cwd, command, args) {
        Err(CliError::NoAnswer) => ask(&dir, &cwd, command, args),
        result => result,
    }
}

fn serve() -> ExitCode {
    match daemon::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("lofuse server: {err}");

            ExitCode::FAILURE
        }
    }
}

fn exit_with(result: Result<u8, CliError>) -> ExitCode {
    match result {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("lofuse: {err}");

            ExitCode::from(err.exit_code())
        }
    }
}

pub fn main() -> ExitCode {
    let words: Vec<OsString> = env::args_os().skip(1).collect();

    match parse(&words) {
        Ok(Request::Help) => {
            print!("{USAGE}");

            ExitCode::SUCCESS
        }
        Ok(Request::Version) => {
            println!("lofuse {VERSION}");

            ExitCode::SUCCESS
        }
        Ok(Request::Server) => serve(),
        Ok(Request::Command { name, args }) => exit_with(run_command(name, args)),
        Err(err) => exit_with(Err(err)),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn words(text: &[&str]) -> Vec<OsString> {
        text.iter().map(OsString::from).collect()
    }

    fn command_of(text: &[&str]) -> Option<&'static str> {
        match parse(&words(text)) {
            Ok(Request::Command { name, .. }) => Some(name),
            _ => None,
        }
    }

    fn answer(frames: &[(u8, &[u8])]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (kind, frame) in frames {
            control::write_frame(&mut bytes, *kind, frame).unwrap();
        }

        bytes
    }

    #[test]
    fn short_forms_name_their_commands() {
        assert_eq!(command_of(&[]), Some("list"));
        assert_eq!(command_of(&["ls"]), Some("list"));
        assert_eq!(command_of(&["s", "--read"]), Some("share"));
        assert_eq!(command_of(&["c"]), Some("connect"));
        assert_eq!(command_of(&["stop", "--all"]), Some("stop"));
        assert_eq!(command_of(&["st"]), None);
        assert!(matches!(
            parse(&words(&["bogus"])),
            Err(CliError::UnknownCommand(word)) if word == "bogus"
        ));
        assert_eq!(parse(&words(&["--help"])).unwrap(), Request::Help);
        assert_eq!(parse(&words(&["--version"])).unwrap(), Request::Version);
        assert_eq!(parse(&words(&["-V"])).unwrap(), Request::Version);
        assert_eq!(parse(&words(&[SERVER_ARG])).unwrap(), Request::Server);
    }

    #[test]
    fn the_manual_page_names_every_command() {
        let page = include_str!("../man/lofuse.1");
        for (name, short) in COMMANDS {
            assert!(page.contains(&format!(".It Cm {name}")), "{name}");
            if let Some(short) = short {
                assert!(page.contains(&format!(".Cm {short} .")), "{short}");
            }
        }
    }

    #[test]
    fn the_answer_is_printed_until_the_exit_code() {
        let bytes = answer(&[
            (control::OUT, b"one"),
            (control::ERR, b"bad"),
            (control::EXIT, &[1]),
            (control::OUT, b"never"),
        ]);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = relay(&mut Cursor::new(bytes), &mut out, &mut err).unwrap();
        assert_eq!(code, 1);
        assert_eq!(out, b"one\n");
        assert_eq!(err, b"lofuse: bad\n");
    }

    #[test]
    fn a_missing_answer_is_told_from_a_cut_one() {
        let relayed =
            |bytes: Vec<u8>| relay(&mut Cursor::new(bytes), &mut Vec::new(), &mut io::sink());
        assert!(matches!(relayed(Vec::new()), Err(CliError::NoAnswer)));
        assert!(matches!(
            relayed(answer(&[(control::OUT, b"half")])),
            Err(CliError::AnswerCutShort)
        ));
        assert!(matches!(
            relayed(answer(&[(b'?', b"")])),
            Err(CliError::Control(ControlError::Malformed))
        ));
    }
}
