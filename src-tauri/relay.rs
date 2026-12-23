//! What a browser in a Flatpak sandbox starts as the native messaging host. It cannot start Simple
//! Vault itself (its libraries are not in the sandbox), so this only passes frames between the
//! browser and the app's socket, which sits beside it in the browser's own data folder. Built by
//! `build.rs` with nothing but the standard library, and copied there by the app.
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;

const MAX_REQUEST: usize = 64 * 1024;
const MAX_ANSWER: usize = 1024 * 1024;

fn read_frame(from: &mut impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut length = [0; 4];
    from.read_exact(&mut length)?;
    let length = u32::from_ne_bytes(length) as usize;
    if length > limit {
        return Err(io::Error::other("message too long"));
    }
    let mut body = vec![0; length];
    from.read_exact(&mut body)?;
    Ok(body)
}

fn write_frame(to: &mut impl Write, body: &[u8]) -> io::Result<()> {
    to.write_all(&(body.len() as u32).to_ne_bytes())?;
    to.write_all(body)?;
    to.flush()
}

fn main() {
    // Chromium-family browsers pass the extension's origin first, Firefox the host manifest's path
    // and then the extension's ID. The app is told it as a frame of its own.
    let mut args = std::env::args().skip(1);
    let first = args.next().unwrap_or_default();
    let origin = if first.starts_with("chrome-extension://") { first } else { args.next().unwrap_or_default() };
    let socket = std::env::current_exe().map(|me| me.with_file_name("browser.sock"));
    let (mut input, mut output) = (io::stdin().lock(), io::stdout().lock());
    while let Ok(request) = read_frame(&mut input, MAX_REQUEST) {
        let forward = || -> io::Result<Vec<u8>> {
            let mut app = UnixStream::connect(socket.as_ref().map_err(|_| io::Error::other("no path"))?)?;
            write_frame(&mut app, origin.as_bytes())?;
            write_frame(&mut app, &request)?;
            read_frame(&mut app, MAX_ANSWER)
        };
        let reply = forward().unwrap_or_else(|_| {
            br#"{"error":"not-running","message":"Start Simple Vault and turn on browser integration."}"#.to_vec()
        });
        if write_frame(&mut output, &reply).is_err() {
            return;
        }
    }
}
