//! The generator and fixture key material are compiled only into this test target.
pub mod identity;
pub mod provider;

use gotthard_core::CoreError;
use std::{collections::BTreeMap, fmt::Write as _, path::Path, process::Command};
#[cfg(feature = "kat-gen")]
use std::{io::Write as _, process::Stdio};

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

type Fields = BTreeMap<(String, String), String>;

pub struct Vectors {
    fields: Fields,
    generate: bool,
}

fn json(mode: &str, name: &str, deterministic: bool) -> Command {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut cmd = Command::new("python3");
    cmd.arg("-I")
        .arg(root.join("tests/kat_support/fixture.py"))
        .arg(mode)
        .arg(root.join("../../vectors").join(format!("{name}.json")))
        .arg(deterministic.to_string());
    cmd
}

impl Vectors {
    pub(super) fn read(name: &str, deterministic: bool) -> Fields {
        let result = json("read", name, deterministic).output().unwrap();
        assert!(
            result.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout)
            .unwrap()
            .lines()
            .map(|line| {
                let mut columns = line.splitn(3, '\t');
                let case = columns.next().unwrap().to_owned();
                let field = columns.next().unwrap().to_owned();
                ((case, field), columns.next().unwrap().to_owned())
            })
            .collect()
    }

    pub fn verify(name: &str, cases: fn(&mut Self)) {
        let mut v = Self {
            fields: Self::read(name, name != "recovery_code"),
            generate: false,
        };
        cases(&mut v);
        assert!(
            v.fields.is_empty(),
            "unverified fields in {name}: {:?}",
            v.fields.keys()
        );
    }

    #[cfg(feature = "kat-gen")]
    pub fn write(name: &str, cases: fn(&mut Self)) {
        let mut v = Self {
            fields: Fields::new(),
            generate: true,
        };
        cases(&mut v);
        let mut child = json("write", name, name != "recovery_code")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        for ((case, field), value) in v.fields {
            writeln!(input, "{case}\t{field}\t{value}").unwrap();
        }
        drop(input);
        assert!(child.wait().unwrap().success());
    }

    /// Store a field on generation or consume its frozen value on verification.
    pub fn field(&mut self, case: &str, field: &str, value: &str) -> String {
        let key = (case.to_owned(), field.to_owned());
        if self.generate {
            assert!(self.fields.insert(key, value.to_owned()).is_none());
            value.to_owned()
        } else {
            self.fields
                .remove(&key)
                .unwrap_or_else(|| panic!("missing {case}.{field}"))
        }
    }

    pub fn text(&mut self, case: &str, field: &str, value: &str) {
        assert!(
            self.field(case, field, value) == value,
            "changed {case}.{field}"
        );
    }

    pub fn bytes(&mut self, case: &str, field: &str, value: &[u8]) {
        self.text(case, field, &hex(value));
    }

    /// Always return the checked-in wire to the decoder in verification mode.
    pub fn sealed(&mut self, case: &str, actual: &[u8]) -> Vec<u8> {
        let wire = self.frozen(case, || actual.to_vec());
        assert!(wire == actual, "wire mismatch in {case}");
        wire
    }

    /// The closure is used only to generate a new HPKE seal or store deterministic bytes.
    pub fn frozen(&mut self, case: &str, make: impl FnOnce() -> Vec<u8>) -> Vec<u8> {
        let key = (case.to_owned(), "wire".to_owned());
        if self.generate {
            let wire = make();
            assert!(self.fields.insert(key, hex(&wire)).is_none());
            wire
        } else {
            unhex(
                &self
                    .fields
                    .remove(&key)
                    .unwrap_or_else(|| panic!("missing {case}.wire")),
            )
        }
    }

    pub fn error<T>(&mut self, case: &str, result: Result<T, CoreError>, expected: CoreError) {
        assert_eq!(result.err().as_ref(), Some(&expected), "{case}");
        let detail = format!("{expected:?}");
        self.text(case, "expect", "error");
        self.text(case, "error", detail.split(['(', ' ']).next().unwrap());
    }
}
