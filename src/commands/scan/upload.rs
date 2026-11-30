//! APK uploads (`/apk-uploads`): start, send chunks of up to 8 MB, finish,
//! then poll until KLUE has checked and stored the file. A failed upload is
//! aborted so it doesn't take one of the 3 upload slots.

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
    thread,
    time::{Duration, Instant},
};

use reqwest::Method;
use serde_json::{Value, json};

use super::common::size_text;
use crate::{
    api::{Body, Client, Reply, Retry},
    error::{Error, Result},
    json::Json,
    output,
};

const PATH: &str = "/apk-uploads";
const DEFAULT_CHUNK: u64 = 8 * 1024 * 1024;
/// How long KLUE may take to check and store a finished upload.
const FINALIZE_LIMIT: Duration = Duration::from_secs(15 * 60);
/// Tries per chunk. Sending a chunk again is safe: KLUE ignores a chunk it
/// already has and answers with the bytes it holds.
const CHUNK_TRIES: u64 = 3;

/// Upload an APK; returns the upload ID and the final status reply.
pub fn upload(client: &Client, path: &str) -> Result<(String, Reply)> {
    let name = Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::Usage(format!("{path} is not a file.")))?;
    let mut file = File::open(path).map_err(|err| Error::io(path, err))?;
    let size = file.metadata().map_err(|err| Error::io(path, err))?.len();
    if size == 0 {
        return Err(Error::Usage(format!("{path} is empty.")));
    }
    let started = client
        .post(PATH, json!({ "name": name, "size": size }))?
        .json()?;
    let upload_id = started
        .str_of("uploadId")
        .ok_or_else(|| Error::msg("KLUE didn't send an upload ID."))?
        .to_owned();
    match send(client, &mut file, path, name, size, &upload_id, &started) {
        Ok(reply) => Ok((upload_id, reply)),
        Err(err) => {
            // Best effort: the original error is the one worth reporting.
            let _ = client.delete(PATH, &[("uploadId", upload_id)]);
            Err(err)
        }
    }
}

fn send(
    client: &Client,
    file: &mut File,
    path: &str,
    name: &str,
    size: u64,
    upload_id: &str,
    started: &Value,
) -> Result<Reply> {
    let chunk = started
        .num("maxChunkBytes")
        .filter(|n| *n > 0)
        .map_or(DEFAULT_CHUNK, |n| n as u64);
    let mut received = started.num("received").unwrap_or(0).max(0) as u64;
    let mut stalls = 0;
    while received < size {
        let len = chunk.min(size - received);
        let mut data = Vec::with_capacity(len as usize);
        file.seek(SeekFrom::Start(received))
            .and_then(|_| file.by_ref().take(len).read_to_end(&mut data))
            .map_err(|err| Error::io(path, err))?;
        if data.len() as u64 != len {
            return Err(Error::msg(format!("{path} changed while uploading.")));
        }
        let query = [
            ("uploadId", upload_id.to_owned()),
            ("offset", received.to_string()),
        ];
        let now = put_chunk(client, &query, data)?
            .num("received")
            .ok_or_else(|| Error::msg("KLUE didn't say how much it received."))?
            .max(0) as u64;
        // KLUE ignores a chunk at the wrong offset and says where to go on.
        if now <= received {
            stalls += 1;
            if stalls >= 3 {
                return Err(Error::msg("The upload stopped making progress."));
            }
        } else {
            stalls = 0;
        }
        received = now;
        output::note(format!(
            "Uploading {name}: {}% ({} of {})",
            received.min(size) * 100 / size,
            size_text(received.min(size)),
            size_text(size)
        ));
    }
    let query = [("uploadId", upload_id.to_owned())];
    // Finishing again is safe: KLUE answers with the current state.
    client.call(Method::PATCH, PATH, &query, Body::Empty, Retry::Transient)?;
    output::note("Checking the APK…");
    let begun = Instant::now();
    loop {
        let reply = client.get(PATH, &query)?;
        let status = reply.json()?;
        match status.text("state").as_str() {
            "done" => return Ok(reply),
            "error" => {
                return Err(Error::msg(format!(
                    "KLUE couldn't store the APK: {} ({}, ref {})",
                    status.text("error"),
                    status.text("code"),
                    status.text("ref")
                )));
            }
            _ if begun.elapsed() > FINALIZE_LIMIT => {
                return Err(Error::msg(
                    "KLUE is still checking the APK after 15 minutes; try again later.",
                ));
            }
            _ => thread::sleep(Duration::from_secs(2)),
        }
    }
}

/// Send one chunk, trying again after a dropped connection or a busy server.
fn put_chunk(client: &Client, query: &[(&str, String)], data: Vec<u8>) -> Result<Value> {
    let mut tries = 0;
    loop {
        tries += 1;
        let body = Body::Bytes {
            data: data.clone(),
            content_type: "application/octet-stream",
        };
        let failure = match client.call_long(Method::PUT, PATH, query, body) {
            Ok(reply) => return reply.json(),
            Err(err @ Error::Network { .. }) => err,
            Err(Error::Api(err)) if err.is_transient() => Error::Api(err),
            Err(err) => return Err(err),
        };
        if tries >= CHUNK_TRIES {
            return Err(failure);
        }
        output::warn("Sending a chunk failed. Trying again.");
        thread::sleep(Duration::from_secs(2 * tries));
    }
}
