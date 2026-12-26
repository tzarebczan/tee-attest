//! A strict CBOR decoder for COSE_Sign1 and the Nitro attestation document (RFC 8949).
//!
//! Definite lengths except the outer Nitro payload map, no floats, no duplicate map keys, no trailing bytes, bounded depth
//! and item count. What it refuses, a verifier has no reason to accept.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cbor {
    /// Major type 0.
    Uint(u64),
    /// Major type 1, holding `n` of the value `-1 - n`.
    Nint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Tag(u64, Box<Cbor>),
    Bool(bool),
    Null,
}

const MAX_DEPTH: usize = 8;
const MAX_ITEMS: usize = 4096;

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    items: usize,
    nitro_payload: bool,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        let end = self.at.checked_add(n).filter(|end| *end <= self.bytes.len()).ok_or("truncated CBOR")?;
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }

    fn argument(&mut self, info: u8) -> Result<u64, String> {
        Ok(match info {
            0..=23 => info as u64,
            24 => self.take(1)?[0] as u64,
            25 => u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as u64,
            26 => u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as u64,
            27 => u64::from_be_bytes(self.take(8)?.try_into().unwrap()),
            31 => return Err("indefinite-length CBOR is not accepted".into()),
            _ => return Err("reserved CBOR additional information".into()),
        })
    }

    fn length(&mut self, info: u8) -> Result<usize, String> {
        let n = self.argument(info)?;
        // Every item takes at least one byte, so a length beyond the input is malformed.
        let remaining = self.bytes.len() - self.at;
        usize::try_from(n).ok().filter(|n| *n <= remaining).ok_or_else(|| "CBOR length beyond the input".to_string())
    }

    fn item(&mut self, depth: usize) -> Result<Cbor, String> {
        if depth > MAX_DEPTH {
            return Err("CBOR nested too deeply".into());
        }
        self.items += 1;
        if self.items > MAX_ITEMS {
            return Err("too many CBOR items".into());
        }
        let head = self.take(1)?[0];
        let (major, info) = (head >> 5, head & 0x1f);
        Ok(match major {
            0 => Cbor::Uint(self.argument(info)?),
            1 => Cbor::Nint(self.argument(info)?),
            2 => {
                let n = self.length(info)?;
                Cbor::Bytes(self.take(n)?.to_vec())
            }
            3 => {
                let n = self.length(info)?;
                Cbor::Text(String::from_utf8(self.take(n)?.to_vec()).map_err(|_| "CBOR text is not UTF-8")?)
            }
            4 => {
                let n = self.length(info)?;
                let mut out = Vec::with_capacity(n.min(64));
                for _ in 0..n {
                    out.push(self.item(depth + 1)?);
                }
                Cbor::Array(out)
            }
            5 => {
                // Nitro Sandboxes may end the outer payload map with a break.
                // Only inspect it at a key boundary, never in a string or after a key.
                let count = if self.nitro_payload && depth == 0 && info == 31 { None } else { Some(self.length(info)?) };
                let mut out: Vec<(Cbor, Cbor)> = Vec::new();
                while count.is_none_or(|n| out.len() < n) {
                    if count.is_none() && self.bytes.get(self.at) == Some(&0xff) {
                        self.at += 1;
                        break;
                    }
                    let key = self.item(depth + 1)?;
                    if out.iter().any(|(k, _)| *k == key) {
                        return Err("duplicate CBOR map key".into());
                    }
                    let value = self.item(depth + 1)?;
                    out.push((key, value));
                }
                Cbor::Map(out)
            }
            6 => {
                let tag = self.argument(info)?;
                Cbor::Tag(tag, Box::new(self.item(depth + 1)?))
            }
            _ => match info {
                20 => Cbor::Bool(false),
                21 => Cbor::Bool(true),
                22 => Cbor::Null,
                _ => return Err("CBOR floats and other simple values are not accepted".into()),
            },
        })
    }
}

/// Decode exactly one item spanning all of `bytes`.
pub fn decode(bytes: &[u8]) -> Result<Cbor, String> {
    decode_one(bytes, false)
}

/// Only the map inside the signed payload may have an indefinite length.
pub(crate) fn decode_nitro_payload(bytes: &[u8]) -> Result<Cbor, String> {
    decode_one(bytes, true)
}

fn decode_one(bytes: &[u8], nitro_payload: bool) -> Result<Cbor, String> {
    let mut reader = Reader { bytes, at: 0, items: 0, nitro_payload };
    let item = reader.item(0)?;
    if reader.at != bytes.len() {
        return Err("trailing bytes after the CBOR item".into());
    }
    Ok(item)
}

impl Cbor {
    pub fn get(&self, key: &str) -> Option<&Cbor> {
        match self {
            Cbor::Map(entries) => entries.iter().find(|(k, _)| matches!(k, Cbor::Text(t) if t == key)).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn get_int(&self, key: u64) -> Option<&Cbor> {
        match self {
            Cbor::Map(entries) => entries.iter().find(|(k, _)| matches!(k, Cbor::Uint(n) if *n == key)).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// The header of a byte string of `len` bytes (for building COSE's Sig_structure).
pub fn bytes_header(len: usize) -> Vec<u8> {
    let len = len as u64;
    match len {
        0..=23 => vec![0x40 | len as u8],
        24..=0xff => vec![0x58, len as u8],
        0x100..=0xffff => [vec![0x59], (len as u16).to_be_bytes().to_vec()].concat(),
        0x1_0000..=0xffff_ffff => [vec![0x5a], (len as u32).to_be_bytes().to_vec()].concat(),
        _ => [vec![0x5b], len.to_be_bytes().to_vec()].concat(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_the_shapes_cose_uses() {
        assert_eq!(decode(&[0xa1, 0x01, 0x38, 0x22]).unwrap(), Cbor::Map(vec![(Cbor::Uint(1), Cbor::Nint(34))]));
        assert_eq!(
            decode(&[0x84, 0x40, 0xa0, 0x41, 0xff, 0xf6]).unwrap(),
            Cbor::Array(vec![Cbor::Bytes(vec![]), Cbor::Map(vec![]), Cbor::Bytes(vec![0xff]), Cbor::Null])
        );
        assert_eq!(decode(&[0xd2, 0x80]).unwrap(), Cbor::Tag(18, Box::new(Cbor::Array(vec![]))));
    }

    #[test]
    fn refuses_what_a_verifier_has_no_reason_to_accept() {
        for (bytes, why) in [
            (&[0x9f, 0xff][..], "indefinite"),
            (&[0x5f, 0xff][..], "indefinite"),
            (&[0x01, 0x02][..], "trailing"),
            (&[0xa2, 0x01, 0x02, 0x01, 0x03][..], "duplicate"),
            (&[0xfb, 0, 0, 0, 0, 0, 0, 0, 0][..], "floats"),
            (&[0x5a, 0xff, 0xff, 0xff, 0xff][..], "beyond"),
            (&[0x18][..], "truncated"),
            (&[0x1c][..], "reserved"),
        ] {
            let error = decode(bytes).unwrap_err();
            assert!(error.contains(why), "{bytes:02x?}: {error}");
        }
        let deep: Vec<u8> = std::iter::repeat_n(0x81, 20).chain([0x00]).collect();
        assert!(decode(&deep).unwrap_err().contains("deeply"));
    }

    #[test]
    fn only_the_nitro_payload_map_may_end_with_a_break() {
        let signed = [0xbf, 0x01, 0x41, 0xff, 0xff];
        assert_eq!(decode_nitro_payload(&signed), decode(&[0xa1, 0x01, 0x41, 0xff]));
        assert!(decode(&signed).is_err());
        for bad in [
            &[0xbf, 1, 2][..],
            &[0xbf, 1, 0xff],
            &[0xbf, 1, 2, 1, 3, 0xff],
            &[0xbf, 0xff, 0xff],
            &[0xbf, 1, 0xbf, 0xff, 0xff],
            &[0x9f, 0xff],
            &[0xa1, 1, 0xbf, 0xff],
            &[0xbf, 1, 0x5f, 0xff, 0xff],
        ] {
            assert!(decode_nitro_payload(bad).is_err(), "{bad:02x?}");
        }
    }

    #[test]
    fn byte_string_headers() {
        assert_eq!(bytes_header(0), [0x40]);
        assert_eq!(bytes_header(23), [0x57]);
        assert_eq!(bytes_header(24), [0x58, 24]);
        assert_eq!(bytes_header(4000), [0x59, 0x0f, 0xa0]);
    }
}
