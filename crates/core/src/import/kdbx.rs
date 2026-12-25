//! Opens the outer layers of a KDBX 3 or 4 file (key, cipher, blocks) and measures what is
//! inside before anything keeps it.
//!
//! The content is compressed, and so are attachments inside it. The `keepass` crate unpacks both
//! without a limit and has no setting for one, so a file of a few hundred kilobytes could take
//! gigabytes and stop the browser or app. Only here is the content unpacked in a stream, counted
//! and thrown away. What passes goes to the crate as a file of the same content, still
//! compressed, under a fixed key without the slow key derivation: that has been done.
//!
//! Anything unclear is refused: the crate must never see a file this module couldn't measure.

use std::io::{BufRead, BufReader, Read};

use aes::Aes256;
use aes::cipher::{
    BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, KeyInit, KeyIvInit, StreamCipher,
    block_padding::Pkcs7,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use data_encoding::HEXLOWER_PERMISSIVE;
use flate2::read::GzDecoder;
use hmac::{Hmac, Mac};
use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;

use super::err;
use super::keepass::variant_dictionary;
use super::limits::ITEMS;
use super::zip_export::MAX_JSON;
use crate::{Error, Result};

/// The password of the file handed on.
pub const HANDED_ON: &str = "handed on";

/// What a file may hold. An element of a few characters takes far more memory once it is read,
/// entries and groups most of all, so their number is limited like the size.
#[derive(Clone, Copy)]
struct Limits {
    /// Bytes of the whole content, and of all attachments unpacked from inside it.
    bytes: u64,
    /// Entries (earlier versions too) and groups.
    entries: usize,
    elements: usize,
    /// Bytes of all lists of tags: every few characters of them become a text of their own.
    tags: usize,
    /// Attachments in front of the document (KDBX 4).
    files: usize,
}

const LIMITS: Limits = Limits {
    bytes: MAX_JSON,
    entries: ITEMS,
    elements: 8_000_000,
    tags: 32 * 1024 * 1024,
    files: 100_000,
};

const AES: [u8; 16] = [
    0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff,
];
const TWOFISH: [u8; 16] = [
    0xad, 0x68, 0xf2, 0x9f, 0x57, 0x6f, 0x4b, 0xb9, 0xa3, 0x6a, 0xd4, 0x7a, 0xf9, 0x65, 0x34, 0x6c,
];
const CHACHA20: [u8; 16] = [
    0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a,
];
const KDF_AES: [[u8; 16]; 2] = [
    [
        0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f,
        0xea,
    ],
    [
        0x7c, 0x02, 0xbb, 0x82, 0x79, 0xa7, 0x4a, 0xc0, 0x92, 0x7d, 0x11, 0x4a, 0x00, 0x64, 0x82,
        0x38,
    ],
];
const KDF_ARGON2D: [u8; 16] = [
    0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c,
];
const KDF_ARGON2ID: [u8; 16] = [
    0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6,
];

const END_OF_HEADER: &[u8] = b"\r\n\r\n";
/// The number of the block key that signs the header (KDBX 4).
const HEADER_KEY: u64 = u64::MAX;

fn damaged() -> Error {
    err("this KeePass file is damaged")
}

fn unsupported() -> Error {
    err("could not open the KeePass database: it uses settings PassAuth does not know")
}

fn too_big() -> Error {
    err("this KeePass file is too large to import")
}

/// `data`, a KDBX 3 or 4 file, as a file the crate may open with the password [`HANDED_ON`].
/// `Error::Decrypt` for a wrong password or key file.
pub fn checked(data: &[u8], password: Option<&str>, key_file: Option<&[u8]>) -> Result<Vec<u8>> {
    checked_within(data, password, key_file, LIMITS)
}

fn checked_within(
    data: &[u8],
    password: Option<&str>,
    key_file: Option<&[u8]>,
    limits: Limits,
) -> Result<Vec<u8>> {
    let key = composite_key(password, key_file);
    let v4 = match data.get(10..12) {
        Some([3, 0]) => false,
        Some([4, 0]) => true,
        _ => return Err(unsupported()),
    };
    let header = Header::read(data, v4)?;
    let content = if v4 {
        open_4(data, &header, &key)?
    } else {
        open_3(data, &header, &key)?
    };
    let inner: Box<dyn Read + '_> = match header.compression()? {
        0 => Box::new(&content[..]),
        1 => Box::new(GzDecoder::new(&content[..])),
        _ => return Err(unsupported()),
    };
    // One more than allowed: at the end that says whether there was more.
    let mut inner = BufReader::new(inner.take(limits.bytes + 1));
    let fits = measure(&mut inner, v4, limits);
    if inner.get_ref().limit() == 0 {
        return Err(too_big());
    }
    fits?;
    if v4 {
        write_4(data, &header, &content)
    } else {
        write_3(data, &header, &content)
    }
}

// ------------------------------------------------------------------ the key

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

/// The password and the key file as one key.
fn composite_key(password: Option<&str>, key_file: Option<&[u8]>) -> [u8; 32] {
    let password = password.map(|p| sha256(&[p.as_bytes()]));
    let key_file = key_file.map(key_file_key);
    let parts: Vec<&[u8]> = password
        .iter()
        .map(|p| &p[..])
        .chain(key_file.iter().map(|k| &k[..]))
        .collect();
    sha256(&parts)
}

/// The key in a key file: from its XML, 32 bytes, 64 hex digits, or the hash of any other file.
fn key_file_key(content: &[u8]) -> Vec<u8> {
    if let Some(key) = xml_key(content) {
        return key;
    }
    if content.len() == 32 {
        return content.to_vec();
    }
    if content.len() == 64
        && let Ok(key) = HEXLOWER_PERMISSIVE.decode(content)
    {
        return key;
    }
    sha256(&[content]).to_vec()
}

/// The key of an XML key file: base64, or hex digits in groups (version 2.0).
fn xml_key(content: &[u8]) -> Option<Vec<u8>> {
    let mut reader = Reader::from_reader(content);
    let mut version = XmlVersion::Implicit1_0;
    let mut path: Vec<String> = Vec::new();
    let (mut format, mut key) = (None, None);
    loop {
        match reader.read_event().ok()? {
            Event::Eof => break,
            Event::Decl(e) => version = e.xml_version().ok()?,
            Event::Start(e) => path.push(e.name().as_ref().to_string()),
            Event::End(_) => {
                path.pop();
            }
            Event::Text(e) => {
                let text = || e.xml_content(version).into_owned();
                if path == ["KeyFile", "Meta", "Version"] {
                    format = Some(text());
                } else if path == ["KeyFile", "Key", "Data"] {
                    key = Some(text());
                }
            }
            _ => {}
        }
    }
    let key = key?;
    let decoded = if format.as_deref() == Some("2.0") {
        let digits: String = key.split_whitespace().collect();
        HEXLOWER_PERMISSIVE.decode(digits.as_bytes()).ok()
    } else {
        BASE64.decode(&key).ok()
    };
    Some(decoded.unwrap_or_else(|| key.into_bytes()))
}

fn aes_kdf(key: &[u8; 32], seed: &[u8], rounds: u64) -> Result<[u8; 32]> {
    let cipher = Aes256::new_from_slice(seed).map_err(|_| damaged())?;
    let (mut a, mut b) = ([0; 16], [0; 16]);
    a.copy_from_slice(&key[..16]);
    b.copy_from_slice(&key[16..]);
    let mut blocks = [a.into(), b.into()];
    for _ in 0..rounds {
        cipher.encrypt_blocks(&mut blocks);
    }
    Ok(sha256(&[&blocks[0], &blocks[1]]))
}

/// The key derivation a KDBX 4 header asks for. Its costs were checked before
/// (`check_kdf_bounds`).
fn derive_4(key: &[u8; 32], settings: &[u8]) -> Result<[u8; 32]> {
    // Of a setting given twice the last counts, as in the crate.
    let settings = variant_dictionary(settings);
    let get = |name: &[u8]| {
        let found = settings.iter().rev().find(|(k, _)| *k == name);
        found.map(|(_, v)| *v).ok_or_else(damaged)
    };
    let number = |name: &[u8]| get(name).and_then(|v| little_endian(v).ok_or_else(damaged));
    let id = get(b"$UUID")?;
    if KDF_AES.iter().any(|aes| id == aes) {
        return aes_kdf(key, get(b"S")?, number(b"R")?);
    }
    let algorithm = if id == KDF_ARGON2D {
        Algorithm::Argon2d
    } else if id == KDF_ARGON2ID {
        Algorithm::Argon2id
    } else {
        return Err(unsupported());
    };
    let version = match number(b"V")? {
        0x10 => Version::V0x10,
        0x13 => Version::V0x13,
        _ => return Err(unsupported()),
    };
    let small = |n: u64| u32::try_from(n).map_err(|_| damaged());
    let params = Params::new(
        small(number(b"M")? / 1024)?,
        small(number(b"I")?)?,
        small(number(b"P")?)?,
        Some(32),
    )
    .map_err(|_| unsupported())?;
    let mut out = [0; 32];
    Argon2::new(algorithm, version, params)
        .hash_password_into(key, get(b"S")?, &mut out)
        .map_err(|_| unsupported())?;
    Ok(out)
}

fn little_endian(bytes: &[u8]) -> Option<u64> {
    (bytes.len() <= 8).then(|| {
        let digits = bytes.iter().rev();
        digits.fold(0, |n, b| (n << 8) | u64::from(*b))
    })
}

// ------------------------------------------------------------- the outer layer

/// The fields of the unencrypted header, by their number, and where it ends.
struct Header<'a> {
    fields: Vec<(u8, &'a [u8])>,
    end: usize,
}

impl<'a> Header<'a> {
    fn read(data: &'a [u8], v4: bool) -> Result<Self> {
        let mut rest = data.get(12..).ok_or_else(damaged)?;
        let mut fields = Vec::new();
        loop {
            let (&id, after) = rest.split_first().ok_or_else(damaged)?;
            let (len, after) = after
                .split_at_checked(if v4 { 4 } else { 2 })
                .ok_or_else(damaged)?;
            let len = little_endian(len).and_then(|n| usize::try_from(n).ok());
            let (value, after) = len
                .and_then(|n| after.split_at_checked(n))
                .ok_or_else(damaged)?;
            rest = after;
            if id == 0 {
                let end = data.len() - rest.len();
                return Ok(Self { fields, end });
            }
            fields.push((id, value));
        }
    }

    /// Of a field given twice the last counts, as in the crate.
    fn get(&self, id: u8) -> Result<&'a [u8]> {
        let found = self.fields.iter().rev().find(|(i, _)| *i == id);
        found.map(|(_, v)| *v).ok_or_else(damaged)
    }

    fn compression(&self) -> Result<u32> {
        let flags = self.get(3)?.first_chunk().ok_or_else(damaged)?;
        Ok(u32::from_le_bytes(*flags))
    }

    /// The payload, decrypted with the key for it.
    fn decrypt(&self, key: &[u8; 32], payload: &[u8], wrong: fn() -> Error) -> Result<Vec<u8>> {
        let (cipher, iv) = (self.get(2)?, self.get(7)?);
        let mut out = payload.to_vec();
        if cipher == CHACHA20 {
            let mut stream = chacha20::ChaCha20::new_from_slices(key, iv).map_err(|_| damaged())?;
            stream.apply_keystream(&mut out);
            return Ok(out);
        }
        let len = if cipher == AES {
            cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
                .map_err(|_| damaged())?
                .decrypt_padded::<Pkcs7>(&mut out)
                .map(<[u8]>::len)
        } else if cipher == TWOFISH {
            cbc::Decryptor::<twofish::Twofish>::new_from_slices(key, iv)
                .map_err(|_| damaged())?
                .decrypt_padded::<Pkcs7>(&mut out)
                .map(<[u8]>::len)
        } else {
            return Err(unsupported());
        };
        let len = len.map_err(|_| wrong())?;
        out.truncate(len);
        Ok(out)
    }
}

/// The compressed content of a KDBX 3 file. A wrong key shows only in what comes out.
fn open_3(data: &[u8], header: &Header<'_>, key: &[u8; 32]) -> Result<Vec<u8>> {
    let rounds = little_endian(header.get(6)?).ok_or_else(damaged)?;
    let key = aes_kdf(key, header.get(5)?, rounds)?;
    let key = sha256(&[header.get(4)?, &key]);
    let payload = header.decrypt(&key, &data[header.end..], || Error::Decrypt)?;
    let start = header.get(9)?;
    if start.len() != 32 {
        return Err(damaged());
    }
    let (found, mut rest) = payload.split_at_checked(32).ok_or(Error::Decrypt)?;
    if found != start {
        return Err(Error::Decrypt);
    }
    // Blocks of number (4 bytes), hash (32), length (4) and data; an empty one ends them.
    let mut out = Vec::with_capacity(rest.len());
    loop {
        let (head, after) = rest.split_at_checked(40).ok_or_else(damaged)?;
        let len = little_endian(&head[36..]).and_then(|n| usize::try_from(n).ok());
        let (block, after) = len
            .and_then(|n| after.split_at_checked(n))
            .ok_or_else(damaged)?;
        if block.is_empty() {
            return Ok(out);
        }
        if head[4..36] != sha256(&[block]) {
            return Err(damaged());
        }
        out.extend_from_slice(block);
        rest = after;
    }
}

/// The key that signs block `n` of a KDBX 4 file.
fn block_key(key: &[u8; 64], n: u64) -> [u8; 64] {
    let hash = Sha512::new().chain_update(n.to_le_bytes());
    hash.chain_update(key).finalize().into()
}

fn sign(key: &[u8; 64], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// The keys for the payload and for the blocks of a KDBX 4 file.
fn keys_4(master_seed: &[u8], derived: &[u8; 32]) -> ([u8; 32], [u8; 64]) {
    let blocks = Sha512::new().chain_update(master_seed);
    let blocks = blocks.chain_update(derived).chain_update([1]).finalize();
    (sha256(&[master_seed, derived]), blocks.into())
}

/// The compressed content of a KDBX 4 file.
fn open_4(data: &[u8], header: &Header<'_>, key: &[u8; 32]) -> Result<Vec<u8>> {
    let (head, rest) = data.split_at(header.end);
    let (hash, rest) = rest.split_at_checked(32).ok_or_else(damaged)?;
    let (signature, mut rest) = rest.split_at_checked(32).ok_or_else(damaged)?;
    if hash != sha256(&[head]) {
        return Err(damaged());
    }
    let derived = derive_4(key, header.get(11)?)?;
    let (key, blocks) = keys_4(header.get(4)?, &derived);
    let expected = sign(&block_key(&blocks, HEADER_KEY), &[head]);
    if !bool::from(expected.ct_eq(signature)) {
        return Err(Error::Decrypt);
    }
    // Blocks of signature (32 bytes), length (4) and data; an empty one ends them.
    let mut payload = Vec::with_capacity(rest.len());
    let mut n = 0u64;
    while !rest.is_empty() {
        let (head, after) = rest.split_at_checked(36).ok_or_else(damaged)?;
        let (signature, len) = head.split_at(32);
        let (block, after) = little_endian(len)
            .and_then(|n| usize::try_from(n).ok())
            .and_then(|n| after.split_at_checked(n))
            .ok_or_else(damaged)?;
        let expected = sign(&block_key(&blocks, n), &[&n.to_le_bytes(), len, block]);
        if !bool::from(expected.ct_eq(signature)) {
            return Err(damaged());
        }
        if block.is_empty() {
            break;
        }
        payload.extend_from_slice(block);
        rest = after;
        n += 1;
    }
    header.decrypt(&key, &payload, damaged)
}

// ---------------------------------------------------------------- the content

fn read_error(_: std::io::Error) -> Error {
    damaged()
}

/// Read the whole content once, keeping none of it.
fn measure(content: &mut impl BufRead, v4: bool, limits: Limits) -> Result<()> {
    if v4 {
        // Fields in front of the document (attachments among them): kind, length and data.
        let mut files = 0;
        loop {
            let mut head = [0; 5];
            content.read_exact(&mut head).map_err(read_error)?;
            let len = u64::from(u32::from_le_bytes([head[1], head[2], head[3], head[4]]));
            let skipped = std::io::copy(&mut content.by_ref().take(len), &mut std::io::sink());
            if skipped.map_err(read_error)? != len {
                return Err(damaged());
            }
            if head[0] == 0 {
                break;
            }
            files += 1;
            if files > limits.files {
                return Err(too_big());
            }
        }
    }
    let mut reader = Reader::from_reader(content);
    let mut buf = Vec::new();
    let (mut elements, mut entries, mut tags) = (0, 0, 0);
    let mut in_tags = false;
    let mut left = limits.bytes;
    // The text of the compressed attachment being read.
    let mut packed: Option<Vec<u8>> = None;
    loop {
        buf.clear();
        let event = reader.read_event_into(&mut buf).map_err(|_| damaged())?;
        if in_tags {
            tags += event.len();
            if tags > limits.tags {
                return Err(too_big());
            }
        }
        match &event {
            Event::Eof => return Ok(()),
            Event::Start(e) | Event::Empty(e) => {
                elements += 1;
                // Here and in `says`: without a prefix, because the crate leaves it out too.
                let name = e.local_name();
                if matches!(name.as_ref(), "Entry" | "Group") {
                    entries += 1;
                }
                if elements > limits.elements || entries > limits.entries {
                    return Err(too_big());
                }
                in_tags = name.as_ref() == "Tags";
                if packed.is_some() {
                    return Err(damaged());
                }
                if says(e, "Compressed")? && matches!(event, Event::Start(_)) {
                    // Encrypted once more, its size can't be known here. Known programs compress an
                    // attachment or protect it, never both.
                    if says(e, "Protected")? {
                        return Err(unsupported());
                    }
                    packed = Some(Vec::new());
                }
            }
            Event::End(_) => {
                in_tags = false;
                if let Some(text) = packed.take() {
                    left = unpacked_within(text, left)?;
                }
            }
            Event::Text(e) => {
                if let Some(text) = &mut packed {
                    text.extend_from_slice(e.as_bytes());
                }
            }
            Event::CData(e) => {
                if let Some(text) = &mut packed {
                    text.extend_from_slice(e.as_bytes());
                }
            }
            Event::GeneralRef(_) if packed.is_some() => return Err(damaged()),
            _ => {}
        }
    }
}

/// Whether an element has this attribute with anything but a clear "no".
fn says(element: &BytesStart<'_>, name: &str) -> Result<bool> {
    for attribute in element.attributes() {
        let attribute = attribute.map_err(|_| damaged())?;
        if attribute.key.local_name().as_ref() == name {
            let value = attribute.value.trim().to_ascii_lowercase();
            if !matches!(value.as_str(), "" | "false" | "0" | "null") {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// What is left of `left` bytes once this attachment (gzip in base64) is unpacked.
fn unpacked_within(mut text: Vec<u8>, left: u64) -> Result<u64> {
    text.retain(|b| !b.is_ascii_whitespace());
    let data = BASE64.decode(&text).map_err(|_| damaged())?;
    if data.is_empty() {
        return Ok(left);
    }
    let mut unpacked = GzDecoder::new(&data[..]).take(left + 1);
    let size = std::io::copy(&mut unpacked, &mut std::io::sink()).map_err(read_error)?;
    left.checked_sub(size).ok_or_else(too_big)
}

// --------------------------------------------------------------- handing it on

/// Seeds and start vectors of the file handed on. It exists only in memory, next to its
/// content, so they protect nothing.
const SEED: [u8; 32] = [0; 32];
const IV: [u8; 16] = [0; 16];

fn encrypt(key: &[u8; 32], content: &[u8]) -> Vec<u8> {
    cbc::Encryptor::<Aes256>::new(key.into(), &IV.into()).encrypt_padded_vec::<Pkcs7>(content)
}

fn write_3(data: &[u8], header: &Header<'_>, content: &[u8]) -> Result<Vec<u8>> {
    let mut out = data[..12].to_vec();
    let fields: [(u8, &[u8]); 10] = [
        (2, &AES),
        (3, header.get(3)?),
        (4, &SEED),
        (5, &SEED),
        (6, &1u64.to_le_bytes()),
        (7, &IV),
        (8, header.get(8)?),
        (9, &SEED),
        (10, header.get(10)?),
        (0, END_OF_HEADER),
    ];
    for (id, value) in fields {
        out.push(id);
        out.extend(
            u16::try_from(value.len())
                .map_err(|_| damaged())?
                .to_le_bytes(),
        );
        out.extend(value);
    }
    let len = u32::try_from(content.len()).map_err(|_| too_big())?;
    let mut payload = SEED.to_vec();
    if len > 0 {
        payload.extend(0u32.to_le_bytes());
        payload.extend(sha256(&[content]));
        payload.extend(len.to_le_bytes());
        payload.extend(content);
    }
    payload.extend([0; 40]);
    let key = aes_kdf(&composite_key(Some(HANDED_ON), None), &SEED, 1)?;
    out.extend(encrypt(&sha256(&[&SEED, &key]), &payload));
    Ok(out)
}

fn write_4(data: &[u8], header: &Header<'_>, content: &[u8]) -> Result<Vec<u8>> {
    // The settings: their version, then type, name and value of each, then an end mark.
    let mut kdf = vec![0x00, 0x01];
    let settings: [(u8, &[u8], &[u8]); 3] = [
        (0x42, b"$UUID", &KDF_AES[0]),
        (0x05, b"R", &1u64.to_le_bytes()),
        (0x42, b"S", &SEED),
    ];
    for (kind, name, value) in settings {
        kdf.push(kind);
        kdf.extend((name.len() as u32).to_le_bytes());
        kdf.extend(name);
        kdf.extend((value.len() as u32).to_le_bytes());
        kdf.extend(value);
    }
    kdf.push(0);
    let mut out = data[..12].to_vec();
    let fields: [(u8, &[u8]); 6] = [
        (2, &AES),
        (3, header.get(3)?),
        (4, &SEED),
        (7, &IV),
        (11, &kdf),
        (0, END_OF_HEADER),
    ];
    for (id, value) in fields {
        out.push(id);
        out.extend((value.len() as u32).to_le_bytes());
        out.extend(value);
    }
    let derived = aes_kdf(&composite_key(Some(HANDED_ON), None), &SEED, 1)?;
    let (key, blocks) = keys_4(&SEED, &derived);
    let hash = sha256(&[&out]);
    let signature = sign(&block_key(&blocks, HEADER_KEY), &[&out]);
    out.extend(hash);
    out.extend(signature);
    let payload = encrypt(&key, content);
    let len = u32::try_from(payload.len()).map_err(|_| too_big())?;
    for (n, block) in [(0u64, &payload[..]), (1, &[])] {
        let len = if block.is_empty() { 0 } else { len }.to_le_bytes();
        out.extend(sign(
            &block_key(&blocks, n),
            &[&n.to_le_bytes(), &len, block],
        ));
        out.extend(len);
        out.extend(block);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use keepass::config::{CompressionConfig, KdfConfig, OuterCipherConfig};
    use keepass::db::Value;
    use keepass::{Database, DatabaseKey};

    use super::*;

    fn message(r: Result<Vec<u8>>) -> String {
        r.unwrap_err().to_string()
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut out = GzEncoder::new(Vec::new(), Compression::default());
        out.write_all(data).unwrap();
        out.finish().unwrap()
    }

    /// Title, password and attachments of every entry, as the crate reads them.
    fn content(file: &[u8], key: DatabaseKey) -> Vec<(String, String, Vec<Vec<u8>>)> {
        let db = Database::open(&mut &file[..], key).unwrap();
        let mut out: Vec<_> = db
            .iter_all_entries()
            .map(|e| {
                let get = |k| e.get(k).unwrap_or_default().to_owned();
                let files = e.attachments().map(|a| a.data.get().clone()).collect();
                (get("Title"), get("Password"), files)
            })
            .collect();
        out.sort();
        out
    }

    fn handed_on() -> DatabaseKey {
        DatabaseKey::new().with_password(HANDED_ON)
    }

    fn sample() -> Database {
        let mut db = Database::new();
        db.config.kdf_config = KdfConfig::Aes { rounds: 10 };
        for n in 0..3 {
            let mut root = db.root_mut();
            let mut e = root.add_entry();
            e.set_unprotected("Title", format!("Entry {n} & <more>"));
            e.set("Password", Value::protected(format!("geheim-{n}")));
            e.add_attachment("a.bin", Value::unprotected(vec![n; 1000]));
        }
        db
    }

    fn saved(db: &Database, key: DatabaseKey) -> Vec<u8> {
        let mut out = Vec::new();
        db.save(&mut out, key).unwrap();
        out
    }

    /// Every cipher, key derivation and compression the format has gives the crate the same
    /// content as the file itself.
    #[test]
    fn every_kind_of_file_opens_as_before() {
        let mut kdfs = vec![KdfConfig::Aes { rounds: 77 }];
        for version in [0x10, 0x13] {
            let version = argon2_of_keepass::Version::from_u32(version).unwrap();
            let (iterations, memory, parallelism) = (2, 64 * 1024, 2);
            kdfs.push(KdfConfig::Argon2 {
                iterations,
                memory,
                parallelism,
                version,
            });
            kdfs.push(KdfConfig::Argon2id {
                iterations,
                memory,
                parallelism,
                version,
            });
        }
        let key = || DatabaseKey::new().with_password("kp");
        for cipher in [
            OuterCipherConfig::AES256,
            OuterCipherConfig::Twofish,
            OuterCipherConfig::ChaCha20,
        ] {
            for compression in [CompressionConfig::None, CompressionConfig::GZip] {
                for kdf in &kdfs {
                    let mut db = sample();
                    db.config.outer_cipher_config = cipher.clone();
                    db.config.compression_config = compression.clone();
                    db.config.kdf_config = kdf.clone();
                    let what = format!("{:?}", db.config);
                    let file = saved(&db, key());
                    let ours =
                        checked(&file, Some("kp"), None).unwrap_or_else(|e| panic!("{e}: {what}"));
                    assert_eq!(content(&ours, handed_on()), content(&file, key()), "{what}");
                    let wrong = checked(&file, Some("other"), None);
                    assert!(matches!(wrong, Err(Error::Decrypt)), "{what}");
                }
            }
        }
    }

    #[test]
    fn every_kind_of_key_file_works() {
        let hex = "36057B1C35037FD962257893C0A22403EE3F8FBB504D998108B821CB00D28F89";
        let files: [&[u8]; 12] = [
            &[7; 32],
            hex.as_bytes(),
            &[b'z'; 64],
            b"any file",
            b"",
            b"<KeyFile><Key><Data>NXyYiJMHg3ls+eBmjbAjWec9lcOToJiofbhNiFMTJMw=</Data></Key></KeyFile>",
            b"<KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>not base64!</Data></Key></KeyFile>",
            b"<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<KeyFile>\n<Meta><Version>2.0</Version></Meta>\n<Key><Data Hash=\"A65F0C2D\">\n\t36057B1C 35037FD9 62257893 C0A22403\r\n\tEE3F8FBB 504D9981 08B821CB 00D28F89\n</Data></Key></KeyFile>",
            b"<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data>no hex</Data></Key></KeyFile>",
            b"<KeyFile><Key></Key></KeyFile>",
            b"<Not><A></A></Not>",
            b"<KeyFile><Key><Data>broken</Key>",
        ];
        for (n, file) in files.into_iter().enumerate() {
            let key = || DatabaseKey::new().with_keyfile(&mut &file[..]).unwrap();
            let alone = saved(&sample(), key());
            assert!(checked(&alone, None, Some(file)).is_ok(), "{n}");
            let both = saved(&sample(), key().with_password("kp"));
            assert!(checked(&both, Some("kp"), Some(file)).is_ok(), "{n}");
            assert!(checked(&both, Some("kp"), None).is_err(), "{n}");
        }
    }

    /// A KDBX 3 file with this document.
    fn version_3(document: &str, compressed: bool) -> Vec<u8> {
        let mut start = vec![0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 1, 0, 3, 0];
        let flags: &[u8] = &[u8::from(compressed), 0, 0, 0];
        for (id, value) in [(3u8, flags), (8, &[4; 32]), (10, &[2, 0, 0, 0]), (0, b"")] {
            start.push(id);
            start.extend((value.len() as u16).to_le_bytes());
            start.extend(value);
        }
        let header = Header::read(&start, false).unwrap();
        let content = if compressed {
            gzip(document.as_bytes())
        } else {
            document.as_bytes().to_vec()
        };
        write_3(&start, &header, &content).unwrap()
    }

    fn document(binaries: &str, group: &str) -> String {
        format!(
            "<KeePassFile><Meta><Binaries>{binaries}</Binaries></Meta><Root><Group>\
             <UUID>tP/vJ/3uSHyomfPZ4dXVlg==</UUID><Name>Root</Name>{group}</Group></Root></KeePassFile>"
        )
    }

    const ENTRY: &str = "<Entry><UUID>AAECAwQFBgcICQoLDA0ODw==</UUID>\
         <String><Key>Title</Key><Value>Mail</Value></String>\
         <Binary><Key>a.txt</Key><Value Ref=\"0\"/></Binary></Entry>";

    #[test]
    fn version_3_with_packed_attachments() {
        let packed = BASE64.encode(gzip(b"hello"));
        for attachment in [
            format!("<Binary ID=\"0\" Compressed=\"True\">{packed}</Binary>"),
            format!("<Binary ID=\"0\" Compressed=\"True\">\n{packed}\n</Binary>"),
            "<Binary ID=\"0\" Compressed=\"False\">aGVsbG8=</Binary>".to_owned(),
            "<Binary ID=\"0\" Compressed=\"True\"/>".to_owned(),
        ] {
            for compressed in [false, true] {
                let file = version_3(&document(&attachment, ENTRY), compressed);
                let ours = checked(&file, Some(HANDED_ON), None).unwrap();
                let same = std::panic::catch_unwind(|| content(&file, handed_on()));
                // The crate alone doesn't take line breaks around an attachment.
                let Ok(same) = same else { continue };
                assert_eq!(content(&ours, handed_on()), same);
                assert_eq!(same[0].0, "Mail");
            }
        }
        let file = version_3(&document("", ENTRY), true);
        let wrong = checked(&file, Some("other"), None);
        assert!(matches!(wrong, Err(Error::Decrypt)));
    }

    /// `before` and then this many megabytes of spaces, packed small and quickly: one
    /// block again and again.
    fn bomb(before: &[u8], megabytes: usize) -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::best());
        let spaces = vec![b' '; 1024 * 1024];
        let mut ends = Vec::new();
        for data in [before, &spaces, &spaces] {
            gz.write_all(data).unwrap();
            gz.flush().unwrap();
            ends.push(gz.get_ref().len());
        }
        let mut out = gz.get_ref()[..ends[2]].to_vec();
        for _ in 2..megabytes {
            out.extend_from_within(ends[1]..ends[2]);
        }
        out
    }

    /// The zip bomb itself: under 400 KB of file with more than 256 MiB in it.
    #[test]
    fn content_without_end_is_refused() {
        let mut inner = Vec::new();
        for (id, value) in [(1u8, &[3u8, 0, 0, 0][..]), (2, &[9; 64]), (0, b"")] {
            inner.push(id);
            inner.extend((value.len() as u32).to_le_bytes());
            inner.extend(value);
        }
        inner.extend(
            document("", "<Notes>")
                .split("</Group>")
                .next()
                .unwrap()
                .bytes(),
        );
        let packed = bomb(&inner, 257);
        assert!(packed.len() < 400_000, "{}", packed.len());
        let any = saved(&sample(), DatabaseKey::new().with_password("kp"));
        let header = Header::read(&any, true).unwrap();
        let file = write_4(&any, &header, &packed).unwrap();
        let e = super::super::import(&file, Some(HANDED_ON), None).unwrap_err();
        assert!(e.to_string().contains("too large"), "{e}");
    }

    #[test]
    fn every_limit_holds() {
        let open = |file: &[u8], limits| checked_within(file, Some(HANDED_ON), None, limits);
        let doc = document("", ENTRY);
        let file = version_3(&doc, true);
        let bytes = doc.len() as u64;
        assert!(open(&file, Limits { bytes, ..LIMITS }).is_ok());
        let less = Limits {
            bytes: bytes - 1,
            ..LIMITS
        };
        assert!(message(open(&file, less)).contains("too large"));
        let two = Limits {
            entries: 2,
            ..LIMITS
        };
        assert!(open(&file, two).is_ok(), "a group and an entry");
        let one = Limits {
            entries: 1,
            ..LIMITS
        };
        assert!(message(open(&file, one)).contains("too large"));
        let few = Limits {
            elements: 5,
            ..LIMITS
        };
        assert!(message(open(&file, few)).contains("too large"));

        let tagged = document("", &format!("{ENTRY}<Entry><Tags>a;b;c;d</Tags></Entry>"));
        let file = version_3(&tagged, true);
        let tags = |tags| Limits { tags, ..LIMITS };
        assert!(open(&file, tags(20)).is_ok());
        assert!(message(open(&file, tags(6))).contains("too large"));

        // The crate reads these names like the ones without a prefix.
        let doc = document("", "<x:Entry><x:Tags>a;b;c;d</x:Tags></x:Entry>");
        let file = version_3(&doc, true);
        assert!(open(&file, two).is_ok());
        assert!(message(open(&file, one)).contains("too large"));
        assert!(message(open(&file, tags(6))).contains("too large"));

        // Attachments unpacked from inside the document count together.
        let packed = BASE64.encode(gzip(&[0; 6000]));
        let one = |id| format!("<Binary ID=\"{id}\" Compressed=\"1\">{packed}</Binary>");
        let limits = Limits {
            bytes: 10_000,
            ..LIMITS
        };
        let file = version_3(&document(&one(0), ENTRY), true);
        assert!(open(&file, limits).is_ok());
        for prefix in ["", "x:"] {
            let both = (one(0) + &one(1)).replace("Compressed", &format!("{prefix}Compressed"));
            let file = version_3(&document(&both, ENTRY), true);
            assert!(message(open(&file, limits)).contains("too large"));
        }
        let file = version_3(&document(&(one(0) + &one(1)), ENTRY), true);
        assert!(open(&file, LIMITS).is_ok());

        // In front of the document (KDBX 4): one attachment for each entry and two settings.
        let file = saved(&sample(), handed_on());
        let files = |files| Limits { files, ..LIMITS };
        assert!(open(&file, files(5)).is_ok());
        assert!(message(open(&file, files(4))).contains("too large"));
    }

    /// What such names do in the crate: an attachment marked with one is unpacked.
    #[test]
    fn the_crate_leaves_out_prefixes() {
        let packed = BASE64.encode(gzip(&[7; 5000]));
        let binary = format!("<Binary ID=\"0\" x:Compressed=\"True\">{packed}</Binary>");
        let file = version_3(&document(&binary, &ENTRY.replace("Entry", "x:Entry")), true);
        assert_eq!(content(&file, handed_on())[0].2, [vec![7; 5000]]);
    }

    /// An attachment whose unpacked size can't be told.
    #[test]
    fn hidden_attachments_are_refused() {
        let packed = BASE64.encode(gzip(b"x"));
        for binary in [
            format!("<Binary ID=\"0\" Compressed=\"True\" Protected=\"True\">{packed}</Binary>"),
            format!("<Binary ID=\"0\" Compressed=\"&#84;rue\">{packed}&#65;</Binary>"),
            format!("<Binary ID=\"0\" Compressed=\"&#84;rue\">{packed}!</Binary>"),
            format!("<Binary ID=\"0\" Compressed=\"True\">{packed}<A/></Binary>"),
            "<Binary ID=\"0\" Compressed=\"True\">eG1s</Binary>".to_owned(),
            // The crate leaves out the prefix of a name.
            format!("<Binary ID=\"0\" x:Compressed=\"True\">{packed}!</Binary>"),
            format!("<Binary ID=\"0\" x:Compressed=\"True\" Protected=\"True\">{packed}</Binary>"),
        ] {
            let file = version_3(&document(&binary, ENTRY), true);
            assert!(checked(&file, Some(HANDED_ON), None).is_err(), "{binary}");
        }
    }

    /// Cut short or changed anywhere, a file is an error, never a panic.
    #[test]
    fn broken_files_are_errors() {
        let files = [
            version_3(&document("", ENTRY), true),
            saved(&sample(), handed_on()),
        ];
        for file in files {
            for n in 0..file.len() {
                let _ = checked(&file[..n], Some(HANDED_ON), None);
            }
            for n in (0..file.len()).step_by(3) {
                let mut changed = file.clone();
                changed[n] ^= 0x41;
                if super::super::keepass::check_kdf_bounds(&changed).is_ok() {
                    let _ = checked(&changed, Some(HANDED_ON), None);
                }
            }
        }
    }
}
