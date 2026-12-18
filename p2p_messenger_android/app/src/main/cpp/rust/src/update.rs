//! Self-update. Once a day every app (Android client and server, Linux Flatpak, Windows, headless server)
//! looks at the GitHub releases of the project, over Tor, and downloads its own asset when a newer version
//! is out. Installing it is left to the platform (PackageInstaller, `flatpak install`, a replace script).
//!
//! - The release list is the Atom feed (`releases.atom`): it has no API rate limit (Tor exits share the
//!   60 requests/hour of the unauthenticated API) and lists pre-releases too.
//! - A tag with a `-` (`v7.4.0-beta.1`) is a beta. Without the beta flag only plain versions count.
//! - The download is checked against the release's `SHA256SUMS`, and `SHA256SUMS` against `SHA256SUMS.sig`:
//!   an Ed25519 signature made OFFLINE by the owner (`tools/sign-update.sh`) over the tag and the sums.
//!   A GitHub account or CI compromise alone cannot ship an update. A release without the signature counts
//!   as not published yet. TLS uses the webpki roots, not the OS store.
//! - An interrupted download keeps its `.part` file and resumes with an HTTP range request.
//! - State lives in one directory per app: `beta` (flag file), `last-check` (stamp), `status` (for the
//!   settings screens), `checked` (its mtime is the end of the last finished check), the verified download.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arti_client::TorClient;
use futures::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use sha2::{Digest, Sha256};
use tor_rtcompat::tokio::TokioRustlsRuntime;

const REPO: &str = "Yavuz-Kagan-Yadigar/Typeon";
/// Below 3 h, so a 3-hourly scheduler that fires a little early does not skip a whole period.
const CHECK_EVERY: Duration = Duration::from_secs(170 * 60);
const MAX_ASSET_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_SMALL_BYTES: u64 = 1024 * 1024;
/// A tag that is not signed or built yet is looked at again after this long, not on every scheduler tick.
const WAIT_RETRY: Duration = Duration::from_secs(3 * 3600);
/// Longest HTTP header or chunk-size line accepted.
const MAX_LINE: u64 = 16 * 1024;
/// File with the highest stable version this install ran or saw a valid signature for.
const FLOOR: &str = "stable-floor";
/// The same for betas. Betas and stable releases are each compared only with their own kind (see `wanted`).
const BETA_FLOOR: &str = "beta-floor";

/// Public half of the owner's offline release key (private half in `~/.config/typeon-signing`, never in the repo).
const UPDATE_KEY: [u8; 32] = hex_literal(b"f1678c65025d25526c1abb556fc163e01f0041d58a354f2b2f1e947a7a07dffc");

const fn hex_literal(h: &[u8; 64]) -> [u8; 32] {
    const fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("bad hex"),
        }
    }
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = nib(h[2 * i]) << 4 | nib(h[2 * i + 1]);
        i += 1;
    }
    out
}

/// The bytes the release key signs: a header, the tag, then `SHA256SUMS` verbatim. The tag is inside so an
/// old signed release cannot be passed off as a newer one.
pub fn signed_message(tag: &str, sums: &str) -> Vec<u8> {
    format!("typeon-update v1\n{tag}\n{sums}").into_bytes()
}

/// Checks `sig_hex` (128 hex chars) over `msg` with [`UPDATE_KEY`]. Returns the tag and the sums.
pub fn verify_release(msg: &[u8], sig_hex: &str) -> Result<(String, String), String> {
    verify_with(&UPDATE_KEY, msg, sig_hex)
}

fn verify_with(key: &[u8; 32], msg: &[u8], sig_hex: &str) -> Result<(String, String), String> {
    let sig: [u8; 64] = hex::decode(sig_hex.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("SHA256SUMS.sig: not a signature")?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(key).map_err(|e| e.to_string())?;
    key.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(&sig))
        .map_err(|_| "SHA256SUMS.sig: bad signature".to_string())?;
    let text = std::str::from_utf8(msg).map_err(|_| "signed release: not UTF-8")?;
    let rest = text.strip_prefix("typeon-update v1\n").ok_or("signed release: bad header")?;
    let (tag, sums) = rest.split_once('\n').ok_or("signed release: no tag")?;
    Ok((tag.to_string(), sums.to_string()))
}

/// The lowercase hash `SHA256SUMS` lists for `name`.
pub fn sums_hash(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let (hash, file) = l.split_once(char::is_whitespace)?;
        (file.trim().trim_start_matches('*') == name).then(|| hash.to_ascii_lowercase())
    })
}

/// Files `check` leaves next to a verified download, so a privileged installer (the server's systemd
/// `ExecStartPre`) can verify the file again without trusting whoever wrote it.
pub const SIGNED_FILE: &str = "release.signed";
pub const SIG_FILE: &str = "release.sig";

pub type TorClientRt = TorClient<TokioRustlsRuntime>;
pub type Tor = Arc<TorClientRt>;

pub fn beta_enabled(dir: &Path) -> bool {
    dir.join("beta").exists()
}

pub fn set_beta(dir: &Path, on: bool) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    // A changed channel should be looked at now, not tomorrow.
    let _ = std::fs::remove_file(dir.join("last-check"));
    if on {
        std::fs::write(dir.join("beta"), b"")
    } else {
        match std::fs::remove_file(dir.join("beta")) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

/// `(major, minor, patch, pre)`; `pre` empty for a release. Orders like semver for the tags this project uses.
fn parse_version(v: &str) -> Option<(Vec<u64>, Option<String>)> {
    let v = v.trim().trim_start_matches('v');
    let (num, pre) = match v.split_once('-') {
        Some((n, p)) => (n, Some(p.to_string())),
        None => (v, None),
    };
    let nums: Option<Vec<u64>> = num.split('.').map(|p| p.parse().ok()).collect();
    Some((nums?, pre))
}

fn pre_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let (mut x, mut y) = (a.split('.'), b.split('.'));
    loop {
        match (x.next(), y.next()) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some(p), Some(q)) => {
                let o = match (p.parse::<u64>(), q.parse::<u64>()) {
                    (Ok(m), Ok(n)) => m.cmp(&n),
                    (Ok(_), Err(_)) => std::cmp::Ordering::Less,
                    (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
                    _ => p.cmp(q),
                };
                if o.is_ne() {
                    return o;
                }
            }
        }
    }
}

/// True when `candidate` is a later version than `current`.
pub fn is_newer(candidate: &str, current: &str) -> bool {
    let (Some((cn, cp)), Some((un, up))) = (parse_version(candidate), parse_version(current)) else { return false };
    match cn.cmp(&un) {
        std::cmp::Ordering::Equal => match (cp, up) {
            (None, Some(_)) => true,
            (Some(c), Some(u)) => pre_cmp(&c, &u).is_gt(),
            _ => false,
        },
        o => o.is_gt(),
    }
}

/// Tags in the feed that the channel allows, newest first. The feed also lists bare tags whose release is
/// not published yet (CI still building), so the caller falls back down this list.
fn pick_tags(atom: &str, beta: bool) -> Vec<String> {
    let mut tags: Vec<String> = Vec::new();
    for part in atom.split("/releases/tag/").skip(1) {
        let tag = part.split(['"', '<', '\'']).next().unwrap_or("");
        if tag.is_empty() || parse_version(tag).is_none() || (!beta && tag.contains('-')) || tags.iter().any(|t| t == tag) {
            continue;
        }
        tags.push(tag.to_string());
    }
    tags.sort_by(|a, b| if is_newer(a, b) { std::cmp::Ordering::Less } else if is_newer(b, a) { std::cmp::Ordering::Greater } else { std::cmp::Ordering::Equal });
    tags
}

/// The highest stable (`beta` false) or beta version this install ran or verified.
fn read_floor(dir: &Path, beta: bool) -> Option<String> {
    let v = std::fs::read_to_string(dir.join(if beta { BETA_FLOOR } else { FLOOR })).ok()?;
    let v = v.trim();
    (v.contains('-') == beta && parse_version(v).is_some()).then(|| v.to_string())
}

/// A floor file that exists but does not parse (or is of the other channel's
/// kind) is corrupt, not absent: treating it as absent would fail open and
/// let whoever controls the feed offer any old signed release.
fn floor_corrupt(dir: &Path, beta: bool) -> bool {
    let name = if beta { BETA_FLOOR } else { FLOOR };
    dir.join(name).exists() && read_floor(dir, beta).is_none()
}

fn raise_floor(dir: &Path, version: &str) {
    let v = version.trim().trim_start_matches('v');
    let beta = v.contains('-');
    // A corrupt floor is never overwritten or trusted: fail closed.
    if parse_version(v).is_none() || floor_corrupt(dir, beta) || read_floor(dir, beta).is_some_and(|f| !is_newer(v, &f)) {
        return;
    }
    // Readers never see a half-written floor (same pattern as `set_status`).
    let name = if beta { BETA_FLOOR } else { FLOOR };
    let tmp = dir.join(format!("{name}.tmp"));
    if std::fs::write(&tmp, v).is_ok() {
        let _ = std::fs::rename(&tmp, dir.join(name));
    }
}

/// Whether `tag` may be installed over `current`. A rollback (beta build, beta switch off) goes to a stable
/// release that is not older than `floor`: whoever controls the feed can hide the newer releases, and
/// without the floor a beta install would take any old signed release it is shown.
/// A rollback to a stable with no stable floor known is refused: an install that never ran or verified
/// a stable has no floor to judge an old signed release against, so it fails closed (a signed rollback
/// statement from the release tool closes that).
/// Betas and stable releases are compared each with their own kind: a stable tag with the running stable or the
/// stable floor, a beta tag with the running beta or the beta floor. Version numbers of the two kinds do not order
/// the builds (a 9.0.0 can be cut after 9.1.0-beta.4 and hold more), so a beta install still takes a newer stable.
/// With no version of the tag's kind known, the plain comparison with `current` decides (non-rollback only).
fn wanted(tag: &str, current: &str, rollback: bool, floor: Option<&str>, beta_floor: Option<&str>) -> bool {
    let beta = tag.contains('-');
    let own = if current.contains('-') == beta { Some(current) } else if beta { beta_floor } else { floor };
    let newer = match own {
        Some(o) => is_newer(tag, o),
        None => is_newer(tag, current),
    };
    newer || (rollback && !beta && floor.is_some_and(|f| !is_newer(f, tag)))
}

/// `read_line` with a length cap: a peer that never sends a newline must not grow the buffer without end.
async fn read_line_capped<R: futures::io::AsyncBufRead + Unpin>(reader: &mut R, line: &mut String) -> Result<usize, String> {
    let n = idle("read", reader.take(MAX_LINE).read_line(line)).await?;
    if n as u64 >= MAX_LINE && !line.ends_with('\n') {
        return Err("HTTP line too long".into());
    }
    Ok(n)
}

/// Any single network step (connect, handshake, one read) that stalls this long fails the check; the next
/// tick retries on a fresh circuit. Without it a dead circuit held the check for the whole hour.
const IDLE: Duration = Duration::from_secs(120);

/// The error with its whole `source()` chain: arti's top line alone ("internal error (bug)") says nothing.
fn report(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut cause = e.source();
    while let Some(c) = cause {
        out.push_str(": ");
        out.push_str(&c.to_string());
        cause = c.source();
    }
    out
}

async fn idle<T, E: std::error::Error>(what: &str, f: impl std::future::Future<Output = Result<T, E>>) -> Result<T, String> {
    match tokio::time::timeout(IDLE, f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(format!("{what}: {}", report(&e))),
        Err(_) => Err(format!("{what}: stalled for {} s", IDLE.as_secs())),
    }
}

/// Plain HTTP/1.1 GET over Tor and TLS. Follows redirects to GitHub hosts only. The body goes to `sink`.
/// `from` > 0 asks for the bytes from that offset on (a resumed download); a server that ignores the range
/// fails with `range ignored`.
async fn get(route: Option<&Tor>, url: &str, max: u64, from: u64, sink: &mut (dyn FnMut(&[u8]) -> Result<(), String> + Send)) -> Result<(), String> {
    get_from(route, url, max, from, None, github_host, sink).await
}

fn github_host(host: &str) -> bool {
    host == "github.com" || host.ends_with(".github.com") || host.ends_with(".githubusercontent.com")
}

/// Hugging Face and its CDN (model files redirect to `*.hf.co`).
fn huggingface_host(host: &str) -> bool {
    host == "huggingface.co" || host.ends_with(".huggingface.co") || host == "hf.co" || host.ends_with(".hf.co")
}

/// A connection [`get_from`] can run TLS over: a Tor stream or a direct TCP socket.
trait Io: futures::io::AsyncRead + futures::io::AsyncWrite + Unpin + Send {}
impl<T: futures::io::AsyncRead + futures::io::AsyncWrite + Unpin + Send> Io for T {}

/// [`get`] with the hosts it may connect to (the first URL and every redirect), and an optional
/// last byte (inclusive) for a bounded range. `tor` None connects directly (speech models with the
/// user's Tor switch off only).
async fn get_from(
    tor: Option<&Tor>,
    url: &str,
    max: u64,
    from: u64,
    end: Option<u64>,
    allowed: fn(&str) -> bool,
    sink: &mut (dyn FnMut(&[u8]) -> Result<(), String> + Send),
) -> Result<(), String> {
    let mut url = url.to_string();
    for _ in 0..5 {
        let rest = url.strip_prefix("https://").ok_or("only https")?;
        let (host, path) = rest.split_once('/').map(|(h, p)| (h, format!("/{p}"))).unwrap_or((rest, "/".into()));
        let host = host.to_string();
        if !allowed(&host) {
            return Err(format!("redirect to foreign host {host}"));
        }
        // A fresh circuit per request: a retry must not land on the same dead exit again, and update
        // traffic shares no circuit with anything else.
        let mut prefs = arti_client::StreamPrefs::new();
        prefs.set_isolation(arti_client::IsolationToken::new());
        let stream: Box<dyn Io> = match tor {
            Some(tor) => {
                let what = format!("tor connect {host}");
                Box::new(match idle(&what, tor.connect_with_prefs((host.as_str(), 443), &prefs)).await {
                    Ok(s) => s,
                    // Seen on a phone: arti kept failing isolated exit circuits ("internal error (bug)") while
                    // shared ones worked. One more try on the shared circuit before giving up.
                    Err(e) => {
                        log::warn!("update: {e}; retrying on a shared circuit");
                        // Guards left "down" by an offline spell (see TorHandle::mark_guards_retriable).
                        if e.contains("No usable guards") {
                            if let Ok(c) = tor.circmgr() {
                                c.mark_all_guards_retriable();
                            }
                        }
                        idle(&what, tor.connect((host.as_str(), 443))).await?
                    }
                })
            }
            None => {
                use tokio_util::compat::TokioAsyncReadCompatExt;
                Box::new(idle(&format!("connect {host}"), tokio::net::TcpStream::connect((host.as_str(), 443))).await?.compat())
            }
        };
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        // ring has no post-quantum key exchange (rustls deprecates it for that). Acceptable here: the update is checked
        // against the owner's offline signature (`SHA256SUMS.sig`), and the TLS runs inside a Tor stream.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(|e| e.to_string())?;
        let mut tls = idle(&format!("tls {host}"), futures_rustls::TlsConnector::from(Arc::new(config)).connect(name, stream)).await?;
        let ranged = from > 0 || end.is_some();
        let range = match end {
            Some(end) => format!("Range: bytes={from}-{end}\r\n"),
            None if from > 0 => format!("Range: bytes={from}-\r\n"),
            None => String::new(),
        };
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: typeon-updater\r\nAccept: */*\r\n{range}Connection: close\r\n\r\n"
        );
        idle("write", tls.write_all(request.as_bytes())).await?;
        idle("write", tls.flush()).await?;
        let mut reader = BufReader::new(tls);

        let mut status = 0u16;
        let mut location = None;
        let mut length: Option<u64> = None;
        let mut chunked = false;
        let mut range_start: Option<u64> = None;
        let mut line = String::new();
        let mut saw_blank = false;
        for i in 0..100 {
            line.clear();
            if read_line_capped(&mut reader, &mut line).await? == 0 {
                return Err("connection closed in headers".into());
            }
            let l = line.trim_end();
            if i == 0 {
                status = l.split(' ').nth(1).and_then(|s| s.parse().ok()).ok_or("bad status line")?;
                continue;
            }
            if l.is_empty() {
                saw_blank = true;
                break;
            }
            if let Some((k, v)) = l.split_once(':') {
                let v = v.trim();
                match k.trim().to_ascii_lowercase().as_str() {
                    "location" => location = Some(v.to_string()),
                    "content-length" => length = v.parse().ok(),
                    "transfer-encoding" => chunked = v.to_ascii_lowercase().contains("chunked"),
                    "content-range" => range_start = v.strip_prefix("bytes ").and_then(|r| r.split('-').next()).and_then(|n| n.trim().parse().ok()),
                    _ => {}
                }
            }
        }
        if !saw_blank {
            return Err("headers not terminated".into());
        }
        if (300..400).contains(&status) {
            let loc = location.ok_or("redirect without location")?;
            url = if loc.starts_with('/') { format!("https://{host}{loc}") } else { loc };
            continue;
        }
        if ranged && (status == 200 || (status == 206 && range_start != Some(from))) {
            return Err("range ignored".into());
        }
        if status != if ranged { 206 } else { 200 } {
            return Err(format!("HTTP {status} for {url}"));
        }
        if length.is_some_and(|l| l > max) {
            return Err("response too large".into());
        }
        let mut total = 0u64;
        let mut buf = vec![0u8; 64 * 1024];
        let mut take = |n: usize, buf: &[u8], total: &mut u64| -> Result<(), String> {
            *total += n as u64;
            if *total > max {
                return Err("response too large".into());
            }
            sink(&buf[..n])
        };
        if chunked {
            loop {
                line.clear();
                read_line_capped(&mut reader, &mut line).await?;
                let size = u64::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16).map_err(|_| "bad chunk size")?;
                if size == 0 {
                    break;
                }
                let mut left = size;
                while left > 0 {
                    let want = left.min(buf.len() as u64) as usize;
                    idle("read", reader.read_exact(&mut buf[..want])).await?;
                    take(want, &buf, &mut total)?;
                    left -= want as u64;
                }
                line.clear();
                read_line_capped(&mut reader, &mut line).await?;
            }
        } else {
            loop {
                if length.is_some_and(|l| total >= l) {
                    break;
                }
                let n = idle("read", reader.read(&mut buf)).await?;
                if n == 0 {
                    break;
                }
                take(n, &buf, &mut total)?;
            }
            if length.is_some_and(|l| total != l) {
                return Err("truncated body".into());
            }
        }
        return Ok(());
    }
    Err("too many redirects".into())
}

async fn get_text(route: Option<&Tor>, url: &str) -> Result<String, String> {
    let mut body = Vec::new();
    get(route, url, MAX_SMALL_BYTES, 0, &mut |b| {
        body.extend_from_slice(b);
        Ok(())
    })
    .await?;
    String::from_utf8(body).map_err(|e| e.to_string())
}

fn sha256_file(path: &Path) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher).ok()?;
    Some(hex::encode(hasher.finalize()))
}

/// `status` file, one line `<newest GitHub version> <state>`, read by the settings screens. State is
/// `checking`, `latest`, `waiting` (newer tag, release not built yet), `downloading <MB>`, `ready` or
/// `error <text>`. The version is `-` until the feed was read once. A final state also touches `checked`.
fn set_status(dir: &Path, github: Option<&str>, state: &str) {
    let prev = std::fs::read_to_string(dir.join("status")).unwrap_or_default();
    let github = github.unwrap_or_else(|| prev.split(' ').next().filter(|v| !v.is_empty()).unwrap_or("-"));
    let state = state.replace('\n', " ");
    // Readers never see a half-written file.
    let tmp = dir.join("status.tmp");
    if std::fs::write(&tmp, format!("{github} {state}")).is_ok() {
        let _ = std::fs::rename(&tmp, dir.join("status"));
    }
    if state != "checking" && !state.starts_with("downloading") {
        let _ = std::fs::write(dir.join("checked"), b"");
    }
}

/// Looks for a newer release and downloads `asset` from it into `dir`. `asset` names the release file, with
/// `{v}` standing for the version (`typeon-client-{v}.apk`). Returns the verified file and its version, or
/// `None` when this app is up to date or was checked less than a day ago (`force` skips that wait).
/// `downgrade`: a beta build with the beta switch off goes back to the newest release, even an older one.
/// Android passes false: PackageInstaller refuses a lower versionCode, so a phone waits for the next release.
pub async fn check(tor: &Tor, dir: &Path, current: &str, asset: &str, force: bool, downgrade: bool) -> Result<Option<(String, PathBuf)>, String> {
    Ok(check_with_digest(tor, dir, current, asset, force, downgrade).await?.map(|(version, path, _)| (version, path)))
}

/// Like [`check`], but also returns the verified SHA-256 hex digest (`want`
/// from the signed `SHA256SUMS`: the existing file matched it, or the fresh
/// download hashed to it) alongside the verified path. The Android JNI
/// wrappers plumb it to Kotlin, which re-hashes the file before installing.
pub async fn check_with_digest(tor: &Tor, dir: &Path, current: &str, asset: &str, force: bool, downgrade: bool) -> Result<Option<(String, PathBuf, String)>, String> {
    check_route_with_digest(Some(tor), dir, current, asset, force, downgrade).await
}

/// Like [`check_with_digest`], but `route` None fetches straight from GitHub (the user's "Update over Tor" switch off).
pub async fn check_route_with_digest(route: Option<&Tor>, dir: &Path, current: &str, asset: &str, force: bool, downgrade: bool) -> Result<Option<(String, PathBuf, String)>, String> {
    let result = check_inner(route, dir, current, asset, force, downgrade).await;
    if let Err(e) = &result {
        set_status(dir, None, &format!("error {e}"));
    }
    result
}

async fn check_inner(route: Option<&Tor>, dir: &Path, current: &str, asset: &str, force: bool, downgrade: bool) -> Result<Option<(String, PathBuf, String)>, String> {
    // One check per process: two at once (switch flipped twice, periodic + immediate work) wrote the same
    // `.part` file.
    static RUNNING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one = RUNNING.lock().await;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    raise_floor(dir, current);
    // The download of the version now running is installed: drop it. Android cannot do this itself, the
    // install kills the process that would.
    let running = current.trim_start_matches('v');
    let _ = std::fs::remove_file(dir.join(format!("{running}-{}", asset.replace("{v}", running))));
    let stamp = dir.join("last-check");
    if !force {
        let fresh = std::fs::metadata(&stamp)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age < CHECK_EVERY);
        if fresh {
            return Ok(None);
        }
    }
    set_status(dir, None, "checking");
    let beta = beta_enabled(dir);
    let atom = get_text(route, &format!("https://github.com/{REPO}/releases.atom")).await?;
    // The newest release that has our asset. A tag without one (release not published yet, or a build that
    // left this platform out) is skipped, and is looked at again after `WAIT_RETRY`.
    let rollback = downgrade && !beta && current.contains('-');
    // A present-but-corrupt floor fails closed: no update is taken on its word.
    if floor_corrupt(dir, false) || floor_corrupt(dir, true) {
        return Err("update version floor corrupt".to_string());
    }
    let floor = read_floor(dir, false);
    let beta_floor = read_floor(dir, true);
    let tags = pick_tags(&atom, beta);
    let github = tags.first().map(|t| t.trim_start_matches('v').to_string());
    let github = github.as_deref();
    let mut found = None;
    let mut skipped = false;
    for tag in tags.into_iter().filter(|t| wanted(t, current, rollback, floor.as_deref(), beta_floor.as_deref())) {
        let version = tag.trim_start_matches('v').to_string();
        let name = asset.replace("{v}", &version);
        let base = format!("https://github.com/{REPO}/releases/download/{tag}");
        let sums = match get_text(route, &format!("{base}/SHA256SUMS")).await {
            Ok(s) => s,
            Err(e) if e.starts_with("HTTP 404") => {
                skipped = true;
                continue;
            }
            Err(e) => return Err(e),
        };
        let Some(want) = sums_hash(&sums, &name) else {
            skipped = true;
            continue;
        };
        // Signed by the owner after CI published the release; until then the release waits.
        let sig = match get_text(route, &format!("{base}/SHA256SUMS.sig")).await {
            Ok(s) => s,
            Err(e) if e.starts_with("HTTP 404") => {
                skipped = true;
                continue;
            }
            Err(e) => return Err(e),
        };
        let msg = signed_message(&tag, &sums);
        if let Err(e) = verify_release(&msg, &sig) {
            // A bad signature does not fix itself on a retry: wait the normal interval, not the caller's backoff.
            let _ = std::fs::write(&stamp, b"");
            return Err(format!("{tag}: {e}"));
        }
        // The floor is raised only once the download itself verifies (below,
        // after the rename): a signed-but-never-downloaded release must not
        // raise it, or a later real rollback to it is refused as too old.
        found = Some((tag, version, name, base, want, msg, sig));
        break;
    }
    let Some((tag, version, name, base, want, msg, sig)) = found else {
        if skipped {
            // Stamp dated back so the check runs again after `WAIT_RETRY`, not on every tick.
            if let Ok(f) = std::fs::File::create(&stamp) {
                let _ = f.set_modified(std::time::SystemTime::now() - CHECK_EVERY.saturating_sub(WAIT_RETRY));
            }
        } else {
            let _ = std::fs::write(&stamp, b"");
        }
        set_status(dir, github, if skipped { "waiting" } else { "latest" });
        return Ok(None);
    };

    let target = dir.join(format!("{version}-{name}"));
    if sha256_file(&target).as_deref() != Some(want.as_str()) {
        let part = dir.join(format!("{version}-{name}.part"));
        // Old downloads are dead weight once a newer one is wanted. A `.part` of this same file stays: it resumes.
        if let Ok(entries) = std::fs::read_dir(dir) {
            for e in entries.flatten() {
                let n = e.file_name();
                if n != "beta" && n != "last-check" && n != "status" && n != "checked" && n != FLOOR && n != BETA_FLOOR && e.path() != part {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        let mut hasher = Sha256::new();
        let mut done = match std::fs::File::open(&part).and_then(|mut f| std::io::copy(&mut f, &mut hasher)) {
            Ok(n) => n,
            Err(_) => {
                hasher = Sha256::new();
                0
            }
        };
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(&part).map_err(|e| e.to_string())?;
        if file.metadata().map(|m| m.len()).unwrap_or(0) != done {
            // Unreadable tail: start over.
            file.set_len(0).map_err(|e| e.to_string())?;
            hasher = Sha256::new();
            done = 0;
        }
        log::info!("update: downloading {name} ({tag}) from byte {done}");
        set_status(dir, github, &format!("downloading {}", done >> 20));
        let complete = done > 0 && hex::encode(hasher.clone().finalize()) == want;
        let result = if complete {
            Ok(())
        } else {
            get(route, &format!("{base}/{name}"), MAX_ASSET_BYTES.saturating_sub(done), done, &mut |b| {
                let before = done >> 20;
                done += b.len() as u64;
                if done >> 20 != before {
                    set_status(dir, github, &format!("downloading {}", done >> 20));
                }
                hasher.update(b);
                std::io::Write::write_all(&mut file, b).map_err(|e| e.to_string())
            })
            .await
        };
        drop(file);
        let got = hex::encode(hasher.finalize());
        if let Err(e) = result.and_then(|()| if got == want { Ok(()) } else { Err(format!("{name}: SHA-256 mismatch")) }) {
            // A dropped circuit keeps the bytes so far; a bad or unresumable file starts over.
            if e.contains("mismatch") || e == "range ignored" || e.starts_with("HTTP 416") || e == "response too large" {
                let _ = std::fs::remove_file(&part);
            }
            return Err(e);
        }
        std::fs::rename(&part, &target).map_err(|e| e.to_string())?;
    }
    std::fs::write(dir.join(SIGNED_FILE), &msg).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(SIG_FILE), sig.trim()).map_err(|e| e.to_string())?;
    // The switch may have gone off during a download that takes minutes: no beta for a stable-only app.
    if version.contains('-') && !beta_enabled(dir) {
        // The beta is off: do not leave the downloaded beta asset behind.
        let _ = std::fs::remove_file(&target);
        set_status(dir, Some("-"), "latest");
        return Ok(None);
    }
    // Download verified against the signed sums (and renamed into place, or
    // already present with the wanted hash): only now raise the floor.
    raise_floor(dir, &version);
    let _ = std::fs::write(&stamp, b"");
    set_status(dir, github, "ready");
    log::info!("update: {tag} ready at {}", target.display());
    Ok(Some((version, target, want)))
}

impl crate::P2PCore {
    /// Stores the update prefs in meta (`_over_tor` / `_wifi_only`, "1"/"0").
    /// The Kotlin prefs of the same names are separate; the JNI wiring copies them here.
    pub(crate) fn set_update_prefs(&self, over_tor: bool, wifi_only: bool) {
        self.meta_put("update_over_tor", if over_tor { "1" } else { "0" });
        self.meta_put("update_wifi_only", if wifi_only { "1" } else { "0" });
    }

    /// Default true when unset (only an explicit "0" turns it off).
    pub(crate) fn update_over_tor(&self) -> bool {
        self.meta_str("update_over_tor").as_deref() != Some("0")
    }

    /// Default true when unset, preserving the unmetered-only check.
    pub(crate) fn update_wifi_only(&self) -> bool {
        self.meta_str("update_wifi_only").as_deref() != Some("0")
    }
}

/// True = this check must not run. Wi-Fi-only on a metered network skips unless `force` (a manual
/// check-now), matching the WorkManager behavior the Kotlin side had before these prefs existed.
/// `update_over_tor` off is not a skip: the check runs on a direct connection (see [`update_route`]).
fn update_skip_for_prefs(force: bool) -> Result<bool, String> {
    let (wifi_only, metered) = crate::catch_panic(|| {
        let core = crate::core_lock_read();
        (core.update_wifi_only(), core.metered)
    })?;
    if wifi_only && metered && !force {
        log::info!("update: skipped, update_wifi_only is on and the network is metered");
        return Ok(true);
    }
    Ok(false)
}

/// Set by [`cancel_model_download`]; checked between body chunks.
static MODEL_CANCEL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Bytes of the running model download so far (finished parts plus parts in flight).
static MODEL_DONE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn cancel_model_download() {
    MODEL_CANCEL.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub fn model_download_progress() -> u64 {
    MODEL_DONE.load(std::sync::atomic::Ordering::Relaxed)
}

/// Downloads a speech model from Hugging Face over Tor into `dest`, checked against the pinned
/// `sha256` (lowercase hex). One Tor circuit is slow (a phone saw ~20 KB/s), so the file is
/// fetched as 4 MB ranges by several workers, each on its own isolated circuit. A finished range
/// is kept as `dest.partN`, so a stopped download resumes with the ranges still missing.
/// `over_tor` false connects straight to Hugging Face (the user's Tor switch off; the desktop uses
/// this, the Android app has its own direct path in Kotlin).
pub fn download_model_blocking(url: &str, sha256: &str, size: u64, dest: &str, over_tor: bool) -> Result<(), String> {
    use std::sync::atomic::Ordering;
    const CHUNK: u64 = 4 << 20;
    const WORKERS: usize = 6;
    MODEL_DONE.store(0, Ordering::Relaxed);
    let url = url.to_string();
    if !url.strip_prefix("https://").and_then(|r| r.split('/').next()).is_some_and(huggingface_host) {
        return Err("not a Hugging Face URL".into());
    }
    let want = sha256.to_ascii_lowercase();
    let target = PathBuf::from(dest);
    if sha256_file(&target).as_deref() == Some(want.as_str()) {
        return Ok(());
    }
    let tor = if over_tor {
        Some(crate::catch_panic(|| crate::core_lock_read().tor.as_ref().map(|t| t.client.clone()))?.ok_or("Tor is not running")?)
    } else {
        None
    };
    MODEL_CANCEL.store(false, Ordering::Relaxed);
    let parts = size.div_ceil(CHUNK);
    let part = |i: u64| PathBuf::from(format!("{dest}.part{i}"));
    let part_len = |i: u64| CHUNK.min(size - i * CHUNK);
    let have = |i: u64| std::fs::metadata(part(i)).is_ok_and(|m| m.len() == part_len(i));
    MODEL_DONE.store((0..parts).filter(|i| have(*i)).map(part_len).sum(), Ordering::Relaxed);
    let queue = std::sync::Mutex::new((0..parts).filter(|i| !have(*i)).collect::<std::collections::VecDeque<u64>>());
    let worker = || async {
        loop {
            let Some(i) = queue.lock().unwrap_or_else(|p| p.into_inner()).pop_front() else { return Ok(()) };
            let (from, len) = (i * CHUNK, part_len(i));
            let mut tries = 0;
            let body = loop {
                let mut body = Vec::with_capacity(len as usize);
                let got = tokio::time::timeout(
                    Duration::from_secs(600),
                    get_from(tor.as_ref(), &url, len, from, Some(from + len - 1), huggingface_host, &mut |b| {
                        if MODEL_CANCEL.load(Ordering::Relaxed) {
                            return Err("cancelled".into());
                        }
                        MODEL_DONE.fetch_add(b.len() as u64, Ordering::Relaxed);
                        body.extend_from_slice(b);
                        Ok(())
                    }),
                )
                .await
                .unwrap_or_else(|_| Err("part timed out".into()));
                match got {
                    Ok(()) if body.len() as u64 == len => break body,
                    Ok(()) => {}
                    Err(e) if e == "cancelled" => return Err(e),
                    Err(e) if tries >= 4 => return Err(e),
                    Err(e) => log::warn!("model download: part {i}: {e}; retrying"),
                }
                MODEL_DONE.fetch_sub(body.len() as u64, Ordering::Relaxed);
                tries += 1;
            };
            let tmp = PathBuf::from(format!("{dest}.part{i}.tmp"));
            std::fs::write(&tmp, &body).and_then(|()| std::fs::rename(&tmp, part(i))).map_err(|e| e.to_string())?;
        }
    };
    let results: Vec<Result<(), String>> = crate::RUNTIME.block_on(futures::future::join_all((0..WORKERS).map(|_| worker())));
    results.into_iter().collect::<Result<Vec<()>, String>>()?;
    // Every part is here: join them, check the whole file, and only then put it in place.
    let joined = PathBuf::from(format!("{dest}.part"));
    let mut hasher = Sha256::new();
    {
        let mut out = std::fs::File::create(&joined).map_err(|e| e.to_string())?;
        for i in 0..parts {
            let bytes = std::fs::read(part(i)).map_err(|e| e.to_string())?;
            hasher.update(&bytes);
            std::io::Write::write_all(&mut out, &bytes).map_err(|e| e.to_string())?;
        }
    }
    for i in 0..parts {
        let _ = std::fs::remove_file(part(i));
    }
    if hex::encode(hasher.finalize()) != want {
        let _ = std::fs::remove_file(&joined);
        return Err("SHA-256 mismatch".into());
    }
    std::fs::rename(&joined, &target).map_err(|e| e.to_string())
}

/// Blocking form for the client apps (JNI, desktop): uses the core's running Tor client.
pub fn check_blocking(dir: &str, current: &str, asset: &str, force: bool, downgrade: bool) -> Result<Option<(String, PathBuf)>, String> {
    if update_skip_for_prefs(force)? {
        return Ok(None);
    }
    let route = update_route()?;
    crate::RUNTIME.block_on(async {
        tokio::time::timeout(Duration::from_secs(3600), check_route_with_digest(route.as_ref(), Path::new(dir), current, asset, force, downgrade))
            .await
            .map_err(|_| "update check timed out".to_string())?
            .map(|o| o.map(|(v, p, _)| (v, p)))
    })
}

/// Blocking form of [`check_with_digest`] for the client apps (JNI).
pub fn check_blocking_with_digest(dir: &str, current: &str, asset: &str, force: bool, downgrade: bool) -> Result<Option<(String, PathBuf, String)>, String> {
    if update_skip_for_prefs(force)? {
        return Ok(None);
    }
    let route = update_route()?;
    crate::RUNTIME.block_on(async {
        tokio::time::timeout(Duration::from_secs(3600), check_route_with_digest(route.as_ref(), Path::new(dir), current, asset, force, downgrade))
            .await
            .map_err(|_| "update check timed out".to_string())?
    })
}

/// Tor client for the update check when the "Update over Tor" switch is on; `None` = direct GitHub connection.
fn update_route() -> Result<Option<Tor>, String> {
    let over_tor = crate::catch_panic(|| crate::core_lock_read().update_over_tor())?;
    if !over_tor {
        return Ok(None);
    }
    let tor = crate::catch_panic(|| crate::core_lock_read().tor.as_ref().map(|t| t.client.clone()))?
        .ok_or("Tor is not running")?;
    Ok(Some(tor))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert!(is_newer("7.4.0", "7.3.1"));
        assert!(is_newer("v7.10.0", "7.9.9"));
        assert!(!is_newer("7.3.1", "7.3.1"));
        assert!(is_newer("7.4.0", "7.4.0-beta.2"));
        assert!(!is_newer("7.4.0-beta.2", "7.4.0"));
        assert!(is_newer("7.4.0-beta.10", "7.4.0-beta.9"));
        assert!(is_newer("7.4.0-beta.1", "7.3.1"));
        assert!(!is_newer("junk", "7.3.1"));
    }

    #[test]
    fn release_signature() {
        // Made with the release key over this exact message (openssl pkeyutl -sign -rawin).
        let msg = signed_message("v1.0.0", "abc  typeon-server-linux\n");
        let sig = "e6898c55400d678d63f5d2e0820987b2ffcb32c4e4b382b4610ca1589ff11b2a20fc28d52e550b2a8de6454d6d182c8dd64cc187cb5a6717437d7a423876510e";
        let (tag, sums) = verify_release(&msg, sig).unwrap();
        assert_eq!(tag, "v1.0.0");
        assert_eq!(sums_hash(&sums, "typeon-server-linux").as_deref(), Some("abc"));
        assert!(verify_release(&signed_message("v9.0.0", "abc  typeon-server-linux\n"), sig).is_err());
        assert!(verify_release(&msg, &sig.replace('e', "f")).is_err());
        assert!(verify_release(&msg, "00").is_err());
    }

    #[test]
    fn channel() {
        let atom = r#"<link href="https://github.com/x/y/releases/tag/v7.4.0-beta.1"/>
            <link href="https://github.com/x/y/releases/tag/v7.3.1"/><link href="https://github.com/x/y/releases/tag/v7.3.0"/>"#;
        assert_eq!(pick_tags(atom, false), ["v7.3.1", "v7.3.0"]);
        assert_eq!(pick_tags(atom, true), ["v7.4.0-beta.1", "v7.3.1", "v7.3.0"]);
    }

    #[test]
    fn rollback_floor() {
        assert!(wanted("7.4.1", "7.4.0", false, None, None));
        assert!(!wanted("7.3.0", "7.4.0-beta.1", false, Some("7.3.0"), None));
        assert!(wanted("7.3.2", "7.4.0-beta.1", true, Some("7.3.2"), None));
        assert!(!wanted("7.3.1", "7.4.0-beta.1", true, Some("7.3.2"), None));
        assert!(!wanted("7.3.9-beta.1", "7.4.0-beta.1", true, None, None));
        // Rollback with no stable floor known fails closed.
        assert!(!wanted("7.3.0", "7.4.0-beta.1", true, None, None));
        // Each kind against its own: a beta install takes a stable newer than its stable floor...
        assert!(wanted("9.0.0", "9.1.0-beta.4", false, Some("8.0.0"), Some("9.1.0-beta.4")));
        // ...but no stable it already had, and a stable install no beta it already had.
        assert!(!wanted("9.0.0", "9.1.0-beta.4", false, Some("9.0.0"), Some("9.1.0-beta.4")));
        assert!(!wanted("9.1.0-beta.4", "9.0.0", false, Some("9.0.0"), Some("9.1.0-beta.4")));
        assert!(wanted("9.1.0-beta.5", "9.0.0", false, Some("9.0.0"), Some("9.1.0-beta.4")));
        // No floor of the tag's kind: plain comparison, so an unknown install takes no older stable.
        assert!(!wanted("8.0.0", "9.1.0-beta.4", false, None, None));
        let dir = std::env::temp_dir().join(format!("typeon-floor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        raise_floor(&dir, "7.3.2");
        raise_floor(&dir, "v7.3.1");
        raise_floor(&dir, "7.5.0-beta.1");
        raise_floor(&dir, "7.5.0-beta.2");
        raise_floor(&dir, "7.4.0-beta.9");
        assert_eq!(read_floor(&dir, false).as_deref(), Some("7.3.2"));
        assert_eq!(read_floor(&dir, true).as_deref(), Some("7.5.0-beta.2"));
        raise_floor(&dir, "v7.4.0");
        assert_eq!(read_floor(&dir, false).as_deref(), Some("7.4.0"));
        // A present-but-corrupt floor reads as corrupt, never as absent, and is not overwritten.
        std::fs::write(dir.join(FLOOR), b"junk").unwrap();
        assert!(floor_corrupt(&dir, false));
        assert_eq!(read_floor(&dir, false), None);
        raise_floor(&dir, "9.9.9");
        assert!(floor_corrupt(&dir, false));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Real GitHub over real Tor: `TYPEON_UPDATE_LIVE=<dir> cargo test --lib update::tests::live -- --ignored`.
    #[test]
    #[ignore]
    fn live() {
        let dir = PathBuf::from(std::env::var("TYPEON_UPDATE_LIVE").expect("TYPEON_UPDATE_LIVE"));
        crate::RUNTIME.block_on(async {
            let cfg = arti_client::config::TorClientConfigBuilder::from_directories(dir.join("state"), dir.join("cache"))
                .build()
                .unwrap();
            let client = TorClient::with_runtime(TokioRustlsRuntime::current().unwrap())
                .config(cfg)
                .create_bootstrapped()
                .await
                .unwrap();
            let tor = Arc::new(client);
            let beta = std::env::var("TYPEON_UPDATE_BETA").is_ok();
            set_beta(&dir.join("u"), beta).unwrap();
            let asset = std::env::var("TYPEON_UPDATE_ASSET").unwrap_or("typeon-server.service".into());
            let got = check(&tor, &dir.join("u"), "0.0.1", &asset, true, false).await.unwrap();
            println!("{got:?}");
            assert!(got.is_some());
        });
    }
}
