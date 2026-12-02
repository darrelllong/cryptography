//! NIST CAVP DRBG response files (`drbgtestvectors.zip`, CAVS 14.3), as the
//! vector files under `tests/vectors/` transcribe them.
//!
//! A vector file holds groups from two archive directories, each introduced
//! by a `# ---- <directory>/<response file> ----` line. The directory fixes
//! the call sequence ("The NIST SP 800-90A Deterministic Random Bit Generator
//! Validation System (DRBGVS)", section 6.2), which is the group's [`Flow`].
//! A group opens with bracketed parameter lines and holds trials, each a
//! `COUNT` and its `NAME = hex` fields.

use super::{decode_hex, encode_hex};

/// Trials in every group of the archive.
const TRIALS_PER_GROUP: u32 = 15;

/// The DRBGVS call sequence of a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flow {
    /// `drbgvectors_no_reseed`: instantiate, generate (output discarded),
    /// generate (output compared with `ReturnedBits`).
    NoReseed,
    /// `drbgvectors_pr_false`: instantiate, reseed, generate (discarded),
    /// generate (compared).
    ReseedFirst,
}

pub(crate) struct Trial {
    pub(crate) count: u32,
    fields: Vec<(String, Vec<u8>)>,
}

pub(crate) struct Group {
    pub(crate) flow: Flow,
    /// The bracketed header lines, in file order.
    pub(crate) parameters: Vec<String>,
    pub(crate) trials: Vec<Trial>,
}

impl Trial {
    /// Every value of the field `name`, in file order: `AdditionalInput`
    /// appears once per generate call.
    pub(crate) fn all(&self, name: &str) -> Vec<&[u8]> {
        self.fields
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
            .collect()
    }

    /// The value of a field that appears exactly once.
    pub(crate) fn one(&self, name: &str) -> &[u8] {
        let found = self.all(name);
        assert_eq!(found.len(), 1, "COUNT = {}: one `{name}`", self.count);
        found[0]
    }
}

/// Every group of a vector file, in file order. `rsp` is the response file's
/// name as the directory markers spell it, for instance `CTR_DRBG.rsp`.
pub(crate) fn parse(text: &str, rsp: &str) -> Vec<Group> {
    let no_reseed = format!("# ---- drbgvectors_no_reseed/{rsp} ----");
    let pr_false = format!("# ---- drbgvectors_pr_false/{rsp} ----");
    let mut groups: Vec<Group> = Vec::new();
    let mut flow = None;
    let mut in_header = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            if line == no_reseed {
                flow = Some(Flow::NoReseed);
            } else if line == pr_false {
                flow = Some(Flow::ReseedFirst);
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if !in_header {
                groups.push(Group {
                    flow: flow.expect("group header before a file marker"),
                    parameters: Vec::new(),
                    trials: Vec::new(),
                });
                in_header = true;
            }
            groups
                .last_mut()
                .expect("group just pushed")
                .parameters
                .push(line.to_owned());
            continue;
        }
        in_header = false;
        let (name, value) = line.split_once(" =").expect("`NAME = value` record line");
        let value = value.trim();
        let group = groups.last_mut().expect("record before a group header");
        if name == "COUNT" {
            group.trials.push(Trial {
                count: value.parse().expect("decimal COUNT"),
                fields: Vec::new(),
            });
        } else {
            group
                .trials
                .last_mut()
                .expect("field before COUNT")
                .fields
                .push((name.to_owned(), decode_hex(value)));
        }
    }
    groups
}

/// The one group of `groups` run under `flow` whose header lines are exactly
/// `parameters`, checked to hold the trials `COUNT = 0` through `14`.
pub(crate) fn group<'g>(groups: &'g [Group], flow: Flow, parameters: &[String]) -> &'g Group {
    let found: Vec<&Group> = groups
        .iter()
        .filter(|g| g.flow == flow && g.parameters == parameters)
        .collect();
    assert_eq!(found.len(), 1, "{flow:?} {parameters:?}");
    let group = found[0];
    let counts: Vec<u32> = group.trials.iter().map(|t| t.count).collect();
    assert_eq!(
        counts,
        (0..TRIALS_PER_GROUP).collect::<Vec<u32>>(),
        "{flow:?} {parameters:?}"
    );
    group
}

/// One line for each trial of `group` whose output from `run` is not its
/// `ReturnedBits`.
pub(crate) fn mismatches(group: &Group, run: impl Fn(&Trial) -> Vec<u8>) -> Vec<String> {
    group
        .trials
        .iter()
        .filter_map(|trial| {
            let got = run(trial);
            let expected = trial.one("ReturnedBits");
            (got != expected).then(|| {
                format!(
                    "COUNT = {}: ReturnedBits = {}, got {}",
                    trial.count,
                    encode_hex(expected),
                    encode_hex(&got)
                )
            })
        })
        .collect()
}
