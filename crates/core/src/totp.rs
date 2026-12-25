//! RFC 6238 TOTP code generation from `otpauth://` URIs or bare base32 secrets.

use hmac::{KeyInit, Mac, digest::block_api::EagerHash};

use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Totp {
    pub secret: Vec<u8>,
    pub algorithm: Algorithm,
    pub digits: u32,
    pub period: u64,
}

impl Totp {
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        let mut totp = Totp {
            secret: vec![],
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
        };
        let secret = if let Some(rest) = strip_totp_prefix(input) {
            let query = rest.split_once('?').map(|(_, q)| q).unwrap_or("");
            let mut secret = None;
            for pair in query.split('&') {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                let v = percent_decode(v);
                match k.to_ascii_lowercase().as_str() {
                    "secret" => secret = Some(v),
                    "algorithm" => {
                        totp.algorithm = match v.to_ascii_uppercase().as_str() {
                            "SHA1" => Algorithm::Sha1,
                            "SHA256" => Algorithm::Sha256,
                            "SHA512" => Algorithm::Sha512,
                            _ => return Err(Error::InvalidTotp),
                        }
                    }
                    "digits" => totp.digits = v.parse().map_err(|_| Error::InvalidTotp)?,
                    "period" => totp.period = v.parse().map_err(|_| Error::InvalidTotp)?,
                    _ => {}
                }
            }
            secret.ok_or(Error::InvalidTotp)?
        } else {
            input.to_owned()
        };
        totp.secret = decode_base32(&secret)?;
        if totp.secret.is_empty() || !(6..=10).contains(&totp.digits) || totp.period == 0 {
            return Err(Error::InvalidTotp);
        }
        Ok(totp)
    }

    pub fn generate(&self, unix_time: u64) -> String {
        let counter = (unix_time / self.period).to_be_bytes();
        let mac = match self.algorithm {
            Algorithm::Sha1 => hmac::<sha1::Sha1>(&self.secret, &counter),
            Algorithm::Sha256 => hmac::<sha2::Sha256>(&self.secret, &counter),
            Algorithm::Sha512 => hmac::<sha2::Sha512>(&self.secret, &counter),
        };
        let offset = (mac[mac.len() - 1] & 0x0f) as usize;
        let bin =
            u32::from_be_bytes(mac[offset..offset + 4].try_into().expect("4 bytes")) & 0x7fff_ffff;
        // u64: 10^10 (digits = 10) does not fit in a u32.
        let code = u64::from(bin) % 10u64.pow(self.digits);
        format!("{code:0width$}", width = self.digits as usize)
    }

    /// Seconds left before the current code expires.
    pub fn remaining(&self, unix_time: u64) -> u64 {
        self.period - unix_time % self.period
    }
}

/// What follows `otpauth://totp/`, in any case (QR codes in alphanumeric mode are all upper case).
fn strip_totp_prefix(uri: &str) -> Option<&str> {
    const PREFIX: &str = "otpauth://totp/";
    let head = uri.get(..PREFIX.len())?;
    head.eq_ignore_ascii_case(PREFIX)
        .then(|| &uri[PREFIX.len()..])
}

/// `%XX` sequences decoded, nothing else ("+" is not a space). A value that isn't valid
/// afterwards (a stray "%", bytes that aren't UTF-8) stays as it is, as in the apps' parsers.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = |at: usize| b.get(at).and_then(|c| char::from(*c).to_digit(16));
            let (Some(high), Some(low)) = (hex(i + 1), hex(i + 2)) else {
                return s.to_owned();
            };
            out.push((high * 16 + low) as u8);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_owned())
}

fn hmac<D: EagerHash>(key: &[u8], msg: &[u8]) -> Vec<u8>
where
    hmac::Hmac<D>: KeyInit + Mac,
{
    let mut mac =
        <hmac::Hmac<D> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn decode_base32(s: &str) -> Result<Vec<u8>> {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    data_encoding::BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|_| Error::InvalidTotp)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B test vectors (8 digits).
    #[test]
    fn rfc6238_vectors() {
        let cases = [
            (
                Algorithm::Sha1,
                b"12345678901234567890".to_vec(),
                "94287082",
            ),
            (
                Algorithm::Sha256,
                b"12345678901234567890123456789012".to_vec(),
                "46119246",
            ),
            (
                Algorithm::Sha512,
                b"1234567890123456789012345678901234567890123456789012345678901234".to_vec(),
                "90693936",
            ),
        ];
        for (algorithm, secret, expected) in cases {
            let t = Totp {
                secret,
                algorithm,
                digits: 8,
                period: 30,
            };
            assert_eq!(t.generate(59), expected);
        }
    }

    #[test]
    fn parse_uri_and_bare() {
        let t = Totp::parse(
            "otpauth://totp/Ex:alice?secret=JBSWY3DPEHPK3PXP&issuer=Ex&digits=8&algorithm=SHA256",
        )
        .unwrap();
        assert_eq!(
            (t.digits, t.algorithm, t.period),
            (8, Algorithm::Sha256, 30)
        );
        let bare = Totp::parse("jbsw y3dp ehpk 3pxp").unwrap();
        assert_eq!(bare.secret, b"Hello!\xde\xad\xbe\xef");
        assert_eq!(bare.generate(0).len(), 6);
        assert!(Totp::parse("not base32 !!").is_err());
    }

    /// core-8: links with percent sequences or an upper-case scheme.
    #[test]
    fn encoded_and_upper_case_links() {
        let want = Totp::parse("JBSWY3DPEHPK3PXP").unwrap();
        for link in [
            "otpauth://totp/Ex:me?secret=JBSWY3DPEHPK3PXP%3D%3D%3D%3D&issuer=Ex",
            "otpauth://totp/x?secret=JBSW%20Y3DP%20EHPK%203PXP",
            "OTPAUTH://TOTP/EX:ME?SECRET=JBSWY3DPEHPK3PXP&ISSUER=EX",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=%36&period=3%30&algorithm=SHA%31",
        ] {
            assert_eq!(Totp::parse(link).unwrap(), want, "{link}");
        }
        for link in [
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP%",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP%3",
            "otpauth://totp/x?secret=JBSWY3DP+EHPK3PXP",
            "otpauth://totp/x?secret=%FF%FE",
            "otpauth://totp/x?secret=%",
            "otpauth://totp%2Fx?secret=JBSWY3DPEHPK3PXP",
            "otpauth://é",
        ] {
            assert!(Totp::parse(link).is_err(), "{link}");
        }
    }

    #[test]
    fn ten_digits_do_not_overflow() {
        let t = Totp::parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=10").unwrap();
        for time in [0, 59, 1_111_111_109, 2_000_000_000] {
            let code = t.generate(time);
            assert_eq!(code.len(), 10);
            assert!(code.chars().all(|c| c.is_ascii_digit()));
        }
    }
}
