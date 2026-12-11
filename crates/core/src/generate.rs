//! Password, passphrase, PIN, username and recovery-code generation, and strength estimates.
//! Everything is local and drawn from the operating system's random number generator.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{Error, Result};

const WORDS: &str = include_str!("../assets/eff_large_wordlist.txt");
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.<>/?~";
const AMBIGUOUS: &str = "Il1O0o|";

/// A uniform number below `n` (rejection sampling, so no modulo bias).
fn below(n: usize) -> usize {
    let n = n as u64;
    let limit = u64::MAX - u64::MAX % n;
    loop {
        let v = u64::from_le_bytes(simple_vault_crypto::random());
        if v < limit {
            return (v % n) as usize;
        }
    }
}

fn pick<T: Copy>(from: &[T]) -> T {
    from[below(from.len())]
}

#[derive(Debug, Clone, Serialize)]
pub struct Generated {
    pub value: Zeroizing<String>,
    /// Entropy of the generating process.
    pub bits: f64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum Recipe {
    Password {
        length: usize,
        lower: bool,
        upper: bool,
        digits: bool,
        symbols: bool,
        #[serde(default)]
        custom: String,
        #[serde(default)]
        exclude: String,
        #[serde(default)]
        avoid_ambiguous: bool,
    },
    Pronounceable {
        length: usize,
    },
    Passphrase {
        words: usize,
        separator: String,
        capitalize: bool,
        number: bool,
    },
    Pin {
        length: usize,
    },
    Username,
    RecoveryCodes {
        count: usize,
    },
}

impl Default for Recipe {
    fn default() -> Self {
        Recipe::Password {
            length: 20,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
            custom: String::new(),
            exclude: String::new(),
            avoid_ambiguous: false,
        }
    }
}

fn check(n: usize, range: std::ops::RangeInclusive<usize>, what: &str) -> Result<()> {
    if range.contains(&n) { Ok(()) } else { Err(Error::invalid(format!("{what} must be between {} and {}", range.start(), range.end()))) }
}

fn done(value: String, bits: f64) -> Generated {
    Generated { value: Zeroizing::new(value), bits }
}

fn password(length: usize, classes: &[Vec<char>]) -> Result<Generated> {
    let pool: Vec<char> = {
        let mut all: Vec<char> = classes.iter().flatten().copied().collect();
        all.sort_unstable();
        all.dedup();
        all
    };
    if pool.len() < 2 {
        return Err(Error::invalid("choose at least two different characters"));
    }
    if length < classes.len() {
        return Err(Error::invalid("the password is too short to include every chosen character type"));
    }
    // Redraw the whole password until every class appears: uniform over the acceptable ones.
    loop {
        let value: Zeroizing<String> = Zeroizing::new((0..length).map(|_| pick(&pool)).collect());
        if classes.iter().all(|c| value.chars().any(|x| c.contains(&x))) {
            return Ok(Generated { value, bits: length as f64 * (pool.len() as f64).log2() });
        }
    }
}

pub fn generate(recipe: &Recipe) -> Result<Generated> {
    match recipe {
        Recipe::Password { length, lower, upper, digits, symbols, custom, exclude, avoid_ambiguous } => {
            check(*length, 4..=256, "length")?;
            let keep = |c: &char| !c.is_control() && !exclude.contains(*c) && !(*avoid_ambiguous && AMBIGUOUS.contains(*c));
            let classes: Vec<Vec<char>> =
                [(*lower, LOWER), (*upper, UPPER), (*digits, DIGITS), (*symbols, SYMBOLS), (true, custom.as_str())]
                    .into_iter()
                    .filter(|(on, _)| *on)
                    .map(|(_, set)| set.chars().filter(keep).collect::<Vec<_>>())
                    .filter(|c| !c.is_empty())
                    .collect();
            password(*length, &classes)
        }
        Recipe::Pronounceable { length } => {
            check(*length, 6..=128, "length")?;
            let consonants: Vec<char> = "bcdfghjklmnprstvz".chars().collect();
            let vowels: Vec<char> = "aeiou".chars().collect();
            let value: String = (0..*length).map(|i| pick(if i % 2 == 0 { &consonants } else { &vowels })).collect();
            let bits = length.div_ceil(2) as f64 * (consonants.len() as f64).log2() + (length / 2) as f64 * (vowels.len() as f64).log2();
            Ok(done(value, bits))
        }
        Recipe::Passphrase { words, separator, capitalize, number } => {
            check(*words, 3..=20, "word count")?;
            let list: Vec<&str> = WORDS.lines().collect();
            let mut chosen: Vec<String> = (0..*words)
                .map(|_| {
                    let w = pick(&list);
                    if *capitalize { w[..1].to_uppercase() + &w[1..] } else { w.to_string() }
                })
                .collect();
            let mut bits = *words as f64 * (list.len() as f64).log2();
            if *number {
                let at = below(chosen.len());
                chosen[at].push_str(&below(10).to_string());
                bits += (10.0 * *words as f64).log2();
            }
            Ok(done(chosen.join(separator), bits))
        }
        Recipe::Pin { length } => {
            check(*length, 4..=32, "length")?;
            Ok(done((0..*length).map(|_| (b'0' + below(10) as u8) as char).collect(), *length as f64 * 10f64.log2()))
        }
        Recipe::Username => {
            let list: Vec<&str> = WORDS.lines().collect();
            let value = format!("{}-{}{:03}", pick(&list), pick(&list), below(1000));
            Ok(done(value, 2.0 * (list.len() as f64).log2() + 1000f64.log2()))
        }
        Recipe::RecoveryCodes { count } => {
            check(*count, 1..=50, "count")?;
            let set: Vec<char> = "23456789abcdefghjkmnpqrstuvwxyz".chars().collect();
            let codes: Vec<String> = (0..*count)
                .map(|_| {
                    let s: String = (0..10).map(|_| pick(&set)).collect();
                    format!("{}-{}", &s[..5], &s[5..])
                })
                .collect();
            Ok(done(codes.join("\n"), 10.0 * (set.len() as f64).log2()))
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Strength {
    /// 0 (guessed at once) to 4 (very strong), from zxcvbn.
    pub score: u8,
    /// Estimated guesses, as a power of ten.
    pub guesses_log10: f64,
    /// Against a slow hash such as the one protecting a vault.
    pub crack_time: String,
    pub warning: String,
    pub suggestions: Vec<String>,
}

/// An estimate for passwords people chose. It cannot know whether one was used elsewhere.
pub fn strength(password: &str, context: &[&str]) -> Strength {
    let short: String = password.chars().take(100).collect();
    let e = zxcvbn::zxcvbn(&short, context);
    Strength {
        score: u8::from(e.score()),
        guesses_log10: e.guesses_log10(),
        crack_time: e.crack_times().offline_slow_hashing_1e4_per_second().to_string(),
        warning: e.feedback().and_then(|f| f.warning()).map(|w| w.to_string()).unwrap_or_default(),
        suggestions: e.feedback().map(|f| f.suggestions().iter().map(|s| s.to_string()).collect()).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pw(length: usize, symbols: bool, custom: &str, exclude: &str) -> Recipe {
        Recipe::Password {
            length,
            lower: true,
            upper: true,
            digits: true,
            symbols,
            custom: custom.into(),
            exclude: exclude.into(),
            avoid_ambiguous: true,
        }
    }

    #[test]
    fn passwords_honour_every_option() {
        for _ in 0..200 {
            let g = generate(&pw(12, false, "€", "abc")).unwrap();
            let v: Vec<char> = g.value.chars().collect();
            assert_eq!(v.len(), 12);
            assert!(v.iter().any(char::is_ascii_lowercase) && v.iter().any(char::is_ascii_uppercase));
            assert!(v.iter().any(char::is_ascii_digit) && v.contains(&'€'));
            assert!(!v.iter().any(|c| "abc".contains(*c) || AMBIGUOUS.contains(*c)));
            assert!(g.bits > 60.0);
        }
    }

    #[test]
    fn every_mode_produces_its_shape() {
        let p = generate(&Recipe::Passphrase { words: 6, separator: ".".into(), capitalize: true, number: false }).unwrap();
        assert_eq!(p.value.split('.').count(), 6);
        assert!(p.value.starts_with(char::is_uppercase) && p.bits > 77.0);
        assert!(generate(&Recipe::Pin { length: 6 }).unwrap().value.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(generate(&Recipe::RecoveryCodes { count: 8 }).unwrap().value.lines().count(), 8);
        assert_eq!(generate(&Recipe::Pronounceable { length: 14 }).unwrap().value.len(), 14);
        assert!(generate(&Recipe::Username).unwrap().value.contains('-'));
        assert_eq!(WORDS.lines().count(), 7776);
        let a = generate(&Recipe::default()).unwrap();
        assert_ne!(a.value, generate(&Recipe::default()).unwrap().value);
    }

    #[test]
    fn impossible_requests_fail() {
        assert!(generate(&pw(3, true, "", "")).is_err());
        assert!(generate(&pw(1000, true, "", "")).is_err());
        assert!(generate(&Recipe::Pin { length: 2 }).is_err());
        let all: String = [LOWER, UPPER, DIGITS].concat();
        assert!(generate(&pw(12, false, "", &all)).is_err());
    }

    #[test]
    fn strength_separates_bad_from_good() {
        assert_eq!(strength("password", &[]).score, 0);
        assert!(strength("password1", &[]).score <= 1);
        assert_eq!(strength("v9#Lq2!xR7@pZm4&Kd", &[]).score, 4);
    }
}
