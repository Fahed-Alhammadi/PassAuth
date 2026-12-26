//! PIN unlock that survives a browser restart (the extension). The device keeps a salt, a
//! secret and a sealed copy of the account's keys; the server keeps a share, which it gives
//! only to whoever proves the PIN, and counts the wrong ones. Neither side alone can test a
//! PIN: the device copy lacks the share, the server lacks the device's secret.
//!
//! ```text
//! P      = Argon2id(PIN, salt)                                          (PIN_* below)
//! auth   = HKDF-SHA256(P ‖ secret, "passauth/pin-unlock/auth/v1/<account id>")
//! key    = HKDF-SHA256(P ‖ secret ‖ share, "passauth/pin-unlock/key/v1/<account id>")
//! sealed = the account's keys sealed under `key` (`UnlockedAccount::seal_for_device`)
//! ```

use zeroize::Zeroizing;

use crate::crypto::{SymmetricKey, hkdf_key, random_bytes};
use crate::item::{b64, unb64};
use crate::kdf::{KdfParams, argon2id};
use crate::keys::{UnlockedAccount, open_for_device};
use crate::{Error, Result};

/// The Argon2id cost of a PIN, fixed: never read from the account, the server or the stored
/// record, so none of them can make a PIN cheap to guess. A change needs record `v: 2`.
const PIN_MEMORY_KIB: u32 = 131_072;
const PIN_ITERATIONS: u32 = 3;
const PIN_PARALLELISM: u32 = 1;

const SALT_LEN: usize = 16;
const SECRET_LEN: usize = 32;
const SHARE_LEN: usize = 32;

/// HKDF infos, followed by the account id.
const AUTH_INFO: &str = "passauth/pin-unlock/auth/v1/";
const KEY_INFO: &str = "passauth/pin-unlock/key/v1/";

fn pin_params(salt: &str) -> KdfParams {
    KdfParams {
        memory_kib: PIN_MEMORY_KIB,
        iterations: PIN_ITERATIONS,
        parallelism: PIN_PARALLELISM,
        salt: salt.into(),
    }
}

/// A PIN just set, everything base64url. `auth` and `share` go to the server and are never
/// stored on the device; `salt`, `secret` and `sealed` stay on the device and are never sent.
pub struct PinSetup {
    pub salt: String,
    pub secret: Zeroizing<String>,
    pub auth: Zeroizing<String>,
    pub share: Zeroizing<String>,
    pub sealed: String,
}

/// One try of a PIN: [`auth`](Self::auth) asks the server for its share,
/// [`open`](Self::open) opens the device's copy with it.
pub struct PinAttempt {
    account_id: String,
    /// P ‖ secret.
    stretched: Zeroizing<[u8; 64]>,
}

impl PinAttempt {
    /// `salt` (16 bytes) and `secret` (32 bytes) as [`PinSetup`] gave them.
    pub fn new(pin: &str, salt: &str, secret: &str, account_id: &str) -> Result<Self> {
        let params = pin_params(salt);
        params.validate()?;
        Self::with_params(pin, &params, secret, account_id)
    }

    fn with_params(pin: &str, params: &KdfParams, secret: &str, account_id: &str) -> Result<Self> {
        if unb64(&params.salt)?.len() != SALT_LEN {
            return Err(Error::Malformed("PIN salt length"));
        }
        let secret = Zeroizing::new(unb64(secret)?);
        if secret.len() != SECRET_LEN {
            return Err(Error::Malformed("PIN secret length"));
        }
        let p = argon2id(pin.as_bytes(), params)?;
        let mut stretched = Zeroizing::new([0u8; 64]);
        stretched[..32].copy_from_slice(p.as_slice());
        stretched[32..].copy_from_slice(&secret);
        Ok(Self {
            account_id: account_id.into(),
            stretched,
        })
    }

    /// What proves the PIN to the server (base64url, 32 bytes).
    pub fn auth(&self) -> Zeroizing<String> {
        let info = format!("{AUTH_INFO}{}", self.account_id);
        let auth = hkdf_key(self.stretched.as_slice(), &[], info.as_bytes());
        Zeroizing::new(b64(auth.as_bytes()))
    }

    fn key(&self, share: &str) -> Result<SymmetricKey> {
        let share = Zeroizing::new(unb64(share)?);
        if share.len() != SHARE_LEN {
            return Err(Error::Malformed("PIN share length"));
        }
        let mut ikm = Zeroizing::new([0u8; 96]);
        ikm[..64].copy_from_slice(self.stretched.as_slice());
        ikm[64..].copy_from_slice(&share);
        let info = format!("{KEY_INFO}{}", self.account_id);
        Ok(hkdf_key(ikm.as_slice(), &[], info.as_bytes()))
    }

    /// Open the device's copy with the server's share. Check the result against the account's
    /// bundle ([`UnlockedAccount::matches_bundle`]) before using it.
    pub fn open(&self, share: &str, sealed: &str) -> Result<UnlockedAccount> {
        open_for_device(&self.account_id, self.key(share)?.as_bytes(), sealed)
    }
}

impl UnlockedAccount {
    /// Set `pin` for this account on one device: a new salt, secret and share every time.
    pub fn pin_setup(&self, pin: &str) -> Result<PinSetup> {
        let params = pin_params(&b64(&random_bytes::<SALT_LEN>()?));
        params.validate()?;
        self.pin_setup_with(pin, params)
    }

    fn pin_setup_with(&self, pin: &str, params: KdfParams) -> Result<PinSetup> {
        let secret = Zeroizing::new(random_bytes::<SECRET_LEN>()?);
        let secret = Zeroizing::new(b64(secret.as_slice()));
        let share = Zeroizing::new(random_bytes::<SHARE_LEN>()?);
        let share = Zeroizing::new(b64(share.as_slice()));
        let attempt = PinAttempt::with_params(pin, &params, &secret, &self.account_id)?;
        let sealed = self.seal_for_device(attempt.key(&share)?.as_bytes())?;
        Ok(PinSetup {
            salt: params.salt,
            secret,
            auth: attempt.auth(),
            share,
            sealed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::test_params;
    use crate::keys::AccountBundle;

    fn cheap(salt: &str) -> KdfParams {
        KdfParams {
            salt: salt.into(),
            ..test_params()
        }
    }

    fn attempt(pin: &str, s: &PinSetup, id: &str) -> PinAttempt {
        PinAttempt::with_params(pin, &cheap(&s.salt), &s.secret, id).unwrap()
    }

    #[test]
    fn the_cost_is_fixed() {
        let p = pin_params("AAAAAAAAAAAAAAAAAAAAAA");
        assert_eq!((p.memory_kib, p.iterations, p.parallelism), (131_072, 3, 1));
        assert!(p.validate().is_ok());
    }

    #[test]
    fn a_pin_opens_only_with_every_part() {
        let acct = AccountBundle::create_with_kdf("user-1", "pw", false, test_params()).unwrap();
        let u = &acct.unlocked;
        let s = u.pin_setup_with("482915", test_params()).unwrap();
        let right = attempt("482915", &s, "user-1");
        assert_eq!(*right.auth(), *s.auth);
        let back = right.open(&s.share, &s.sealed).unwrap();
        assert!(back.matches_bundle(&acct.bundle));
        assert_eq!(back.account_key.as_bytes(), u.account_key.as_bytes());

        // Another PIN, account, secret or salt: neither the proof nor the key.
        let other = u.pin_setup_with("482915", test_params()).unwrap();
        let salted = PinSetup {
            salt: b64(&[2; 16]),
            secret: s.secret.clone(),
            auth: s.auth.clone(),
            share: s.share.clone(),
            sealed: s.sealed.clone(),
        };
        for wrong in [
            attempt("482916", &s, "user-1"),
            attempt("482915", &s, "user-2"),
            attempt("482915", &other, "user-1"),
            attempt("482915", &salted, "user-1"),
        ] {
            assert_ne!(*wrong.auth(), *s.auth);
            assert!(matches!(
                wrong.open(&s.share, &s.sealed),
                Err(Error::Decrypt)
            ));
        }
        // The right PIN without the right share.
        assert!(matches!(
            right.open(&other.share, &s.sealed),
            Err(Error::Decrypt)
        ));
        // What the server learns opens nothing.
        assert!(open_for_device("user-1", &unb64(&s.auth).unwrap(), &s.sealed).is_err());
        assert!(open_for_device("user-1", &unb64(&s.share).unwrap(), &s.sealed).is_err());
    }

    #[test]
    fn every_setup_is_new() {
        let acct = AccountBundle::create_with_kdf("user-1", "pw", false, test_params()).unwrap();
        // The public entry point: its own random salt and the real cost.
        let a = acct.unlocked.pin_setup("482915").unwrap();
        let b = acct.unlocked.pin_setup("482915").unwrap();
        assert_ne!(a.salt, b.salt);
        assert_ne!(*a.secret, *b.secret);
        assert_ne!(*a.share, *b.share);
        assert_ne!(*a.auth, *b.auth);
        let back = PinAttempt::new("482915", &a.salt, &a.secret, "user-1").unwrap();
        assert_eq!(*back.auth(), *a.auth);
        assert!(back.open(&a.share, &a.sealed).is_ok());
    }

    #[test]
    fn lengths_are_checked() {
        let ok = |n: usize| b64(&vec![7u8; n]);
        for n in [0, 15, 17, 32] {
            assert!(PinAttempt::new("482915", &ok(n), &ok(32), "u").is_err());
        }
        for n in [0, 16, 31, 33] {
            assert!(PinAttempt::new("482915", &ok(16), &ok(n), "u").is_err());
        }
        assert!(PinAttempt::new("482915", "not base64!", &ok(32), "u").is_err());
        let a = PinAttempt::with_params("482915", &cheap(&ok(16)), &ok(32), "u").unwrap();
        for n in [0, 31, 33, 64] {
            assert!(matches!(
                a.open(&ok(n), &ok(105)),
                Err(Error::Malformed("PIN share length"))
            ));
        }
        assert!(a.open("not base64!", &ok(105)).is_err());
    }
}
