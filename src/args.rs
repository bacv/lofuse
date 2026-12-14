use std::{ffi::OsString, slice, str::FromStr, time::Duration};

const END_OF_FLAGS: &str = "--";
const DEFAULT_CODE_LIFETIME: Duration = Duration::from_mins(10);
const EXPIRE_FLAG: &str = "--expire";

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ArgsError {
    #[error("unknown flag {0}; see lofuse --help")]
    UnknownFlag(String),
    #[error("{0} needs a value")]
    MissingValue(String),
    #[error("too many arguments; see lofuse --help")]
    TooManyArguments,
    #[error("{flag} takes {expected}, not {value:?}")]
    BadValue {
        flag: String,
        expected: &'static str,
        value: String,
    },
}

/// A flag's names, the first being the one to ask for it by.
pub struct Flag {
    pub names: &'static [&'static str],
    pub takes_value: bool,
}

pub struct Args {
    pub positional: Vec<OsString>,
    given: Vec<Given>,
}

struct Given {
    name: &'static str,
    value: Option<OsString>,
}

impl Flag {
    #[must_use]
    pub const fn switch(names: &'static [&'static str]) -> Self {
        assert!(!names.is_empty(), "a flag needs a name");

        Self {
            names,
            takes_value: false,
        }
    }

    #[must_use]
    pub const fn with_value(names: &'static [&'static str]) -> Self {
        assert!(!names.is_empty(), "a flag needs a name");

        Self {
            names,
            takes_value: true,
        }
    }

    const fn name(&self) -> &'static str {
        self.names[0]
    }

    fn is_called(&self, arg: &OsString) -> bool {
        self.names.iter().any(|name| arg == name)
    }
}

impl Args {
    pub fn parse(
        args: &[OsString],
        known_flags: &[Flag],
        max_positional: usize,
    ) -> Result<Self, ArgsError> {
        let mut parsed = Self {
            positional: Vec::new(),
            given: Vec::new(),
        };
        let mut rest = args.iter();
        while let Some(arg) = rest.next() {
            if arg == END_OF_FLAGS {
                parsed.positional.extend(rest.cloned());
                break;
            }
            if looks_like_flag(arg) {
                parsed.given.push(take_flag(arg, &mut rest, known_flags)?);
            } else {
                parsed.positional.push(arg.clone());
            }
        }
        if parsed.positional.len() > max_positional {
            return Err(ArgsError::TooManyArguments);
        }

        Ok(parsed)
    }

    #[must_use]
    pub fn has(&self, flag: &str) -> bool {
        self.given.iter().any(|given| given.name == flag)
    }

    pub fn value<T: FromStr>(
        &self,
        flag: &str,
        expected: &'static str,
    ) -> Result<Option<T>, ArgsError> {
        let Some(raw) = self.last_value(flag) else {
            return Ok(None);
        };
        let bad_value = || ArgsError::BadValue {
            flag: flag.to_owned(),
            expected,
            value: raw.to_string_lossy().into_owned(),
        };
        let parsed = raw
            .to_str()
            .ok_or_else(bad_value)?
            .parse()
            .map_err(|_| bad_value())?;

        Ok(Some(parsed))
    }

    /// How long a new code works. `None` is for ever.
    pub fn code_lifetime(&self) -> Result<Option<Duration>, ArgsError> {
        // Minutes as u32 keep `Instant::now() + lifetime` far from overflowing.
        let minutes = self.value::<u32>(EXPIRE_FLAG, "a number of minutes")?;

        Ok(match minutes {
            None => Some(DEFAULT_CODE_LIFETIME),
            Some(0) => None,
            Some(minutes) => Some(Duration::from_mins(u64::from(minutes))),
        })
    }

    fn last_value(&self, flag: &str) -> Option<&OsString> {
        self.given
            .iter()
            .rev()
            .find(|given| given.name == flag)?
            .value
            .as_ref()
    }
}

fn looks_like_flag(arg: &OsString) -> bool {
    let bytes = arg.as_encoded_bytes();

    bytes.len() > 1 && bytes.starts_with(b"-")
}

fn take_flag(
    arg: &OsString,
    rest: &mut slice::Iter<'_, OsString>,
    known_flags: &[Flag],
) -> Result<Given, ArgsError> {
    let flag = known_flags
        .iter()
        .find(|flag| flag.is_called(arg))
        .ok_or_else(|| ArgsError::UnknownFlag(arg.to_string_lossy().into_owned()))?;
    let value = if flag.takes_value {
        let value = rest
            .next()
            .ok_or_else(|| ArgsError::MissingValue(arg.to_string_lossy().into_owned()))?;

        Some(value.clone())
    } else {
        None
    };

    Ok(Given {
        name: flag.name(),
        value,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FLAGS: [Flag; 3] = [
        Flag::switch(&["--read"]),
        Flag::with_value(&["-p", "--port"]),
        Flag::with_value(&[EXPIRE_FLAG]),
    ];

    fn words(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    fn parse(args: &[&str]) -> Result<Args, ArgsError> {
        Args::parse(&words(args), &FLAGS, 1)
    }

    #[test]
    fn flags_and_positionals_mix_in_any_order() {
        let args = parse(&["--port", "80", "dir", "--read"]).unwrap();

        assert_eq!(args.positional, words(&["dir"]));
        assert!(args.has("--read"));
        assert_eq!(args.value::<u16>("-p", "a port").unwrap(), Some(80));
    }

    #[test]
    fn absent_flags_have_no_value() {
        let args = parse(&[]).unwrap();

        assert!(!args.has("--read"));
        assert_eq!(args.value::<u16>("-p", "a port").unwrap(), None);
    }

    #[test]
    fn the_last_of_repeated_values_wins() {
        let args = parse(&["-p", "1", "-p", "2"]).unwrap();

        assert_eq!(args.value::<u16>("-p", "a port").unwrap(), Some(2));
    }

    #[test]
    fn everything_after_double_dash_is_positional() {
        let args = parse(&["--", "--read"]).unwrap();

        assert_eq!(args.positional, words(&["--read"]));
        assert!(!args.has("--read"));
    }

    #[test]
    fn a_lone_dash_is_positional() {
        assert_eq!(parse(&["-"]).unwrap().positional, words(&["-"]));
    }

    #[test]
    fn mistakes_are_named() {
        assert_eq!(
            parse(&["--write"]).err(),
            Some(ArgsError::UnknownFlag("--write".to_owned()))
        );
        assert_eq!(
            parse(&["--port"]).err(),
            Some(ArgsError::MissingValue("--port".to_owned()))
        );
        assert_eq!(parse(&["a", "b"]).err(), Some(ArgsError::TooManyArguments));
        assert_eq!(
            parse(&["-p", "x"])
                .unwrap()
                .value::<u16>("-p", "a port")
                .err(),
            Some(ArgsError::BadValue {
                flag: "-p".to_owned(),
                expected: "a port",
                value: "x".to_owned(),
            })
        );
    }

    #[test]
    fn codes_last_ten_minutes_unless_told_otherwise() {
        let lifetime = |args: &[&str]| parse(args).unwrap().code_lifetime();

        assert_eq!(lifetime(&[]), Ok(Some(Duration::from_mins(10))));
        assert_eq!(
            lifetime(&["--expire", "2"]),
            Ok(Some(Duration::from_mins(2)))
        );
        assert_eq!(lifetime(&["--expire", "0"]), Ok(None));
        assert!(lifetime(&["--expire", "-1"]).is_err());
    }
}
