//! The built program, started the way a browser starts it, against a stand-in for the running
//! app. Runs on every system CI builds for, so the framing and the socket are tried on each.
#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};

#[cfg(windows)]
use uds_windows::UnixListener;

const ORIGIN: &str = "chrome-extension://bhcifkmpemflglmjcbkecnppbigipgda/";

fn read_frame(from: &mut impl Read) -> Vec<u8> {
    let mut length = [0; 4];
    from.read_exact(&mut length).unwrap();
    let mut body = vec![0; u32::from_ne_bytes(length) as usize];
    from.read_exact(&mut body).unwrap();
    body
}

fn write_frame(to: &mut impl Write, body: &[u8]) {
    to.write_all(&(body.len() as u32).to_ne_bytes()).unwrap();
    to.write_all(body).unwrap();
    to.flush().unwrap();
}

#[test]
fn a_browsers_request_reaches_the_app_with_the_browsers_word_on_who_asks() {
    let home = tempfile::tempdir().unwrap();
    let folder = home.path().join("data/browser");
    std::fs::create_dir_all(&folder).unwrap();
    let listener = UnixListener::bind(folder.join("browser.sock")).unwrap();
    let app = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let request = read_frame(&mut stream);
        write_frame(&mut stream, br#"{"ok":true}"#);
        String::from_utf8(request).unwrap()
    });
    // Chrome on Windows adds the second argument.
    let mut host = Command::new(env!("CARGO_BIN_EXE_simple-vault"))
        .args([ORIGIN, "--parent-window=0"])
        .env("SIMPLE_VAULT_HOME", home.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = host.stdin.take().unwrap();
    write_frame(&mut input, br#"{"type":"matches","url":"https://a/","origin":"chrome-extension://liar/"}"#);
    assert_eq!(read_frame(&mut host.stdout.take().unwrap()), br#"{"ok":true}"#);
    let request = app.join().unwrap();
    assert!(request.contains(ORIGIN) && !request.contains("liar"), "{request}");
    // The browser closing the line ends the program.
    drop(input);
    assert!(host.wait().unwrap().success());
}
