//! Which lines of two texts match, as Python's `difflib` finds them.
//!
//! This is `difflib.SequenceMatcher(a=..., b=..., autojunk=False)` with no
//! junk function, and its `get_opcodes()`. Who wrote a line is decided from
//! these matches, so every language must find exactly the same ones. The
//! search below follows Python's own steps and its order of ties.

use std::collections::HashMap;

/// What one stretch of lines did between the old text and the new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    /// The lines are the same in both.
    Equal,
    /// Old lines were swapped for new ones.
    Replace,
    /// Old lines are gone.
    Delete,
    /// New lines came in.
    Insert,
}

impl Op {
    /// The word Python uses for it.
    #[cfg(test)]
    pub(crate) fn word(self) -> &'static str {
        match self {
            Op::Equal => "equal",
            Op::Replace => "replace",
            Op::Delete => "delete",
            Op::Insert => "insert",
        }
    }
}

/// One step: old lines `i1..i2` and new lines `j1..j2` (end not included).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Opcode {
    pub op: Op,
    pub i1: usize,
    pub i2: usize,
    pub j1: usize,
    pub j2: usize,
}

/// The steps that turn `a` into `b`, as Python's `get_opcodes()` gives them.
pub(crate) fn opcodes(a: &[&str], b: &[&str]) -> Vec<Opcode> {
    let mut answer = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    for (ai, bj, size) in matching_blocks(a, b) {
        let op = if i < ai && j < bj {
            Some(Op::Replace)
        } else if i < ai {
            Some(Op::Delete)
        } else if j < bj {
            Some(Op::Insert)
        } else {
            None
        };
        if let Some(op) = op {
            answer.push(Opcode {
                op,
                i1: i,
                i2: ai,
                j1: j,
                j2: bj,
            });
        }
        i = ai + size;
        j = bj + size;
        if size > 0 {
            answer.push(Opcode {
                op: Op::Equal,
                i1: ai,
                i2: i,
                j1: bj,
                j2: j,
            });
        }
    }
    answer
}

/// The places where the two match: `(i, j, n)` means `a[i..i+n]` is
/// `b[j..j+n]`. Ends with `(len(a), len(b), 0)`, as Python's does.
fn matching_blocks(a: &[&str], b: &[&str]) -> Vec<(usize, usize, usize)> {
    let mut finder = Finder::new(a, b);
    let mut blocks = Vec::new();
    let mut queue = vec![(0, a.len(), 0, b.len())];
    while let Some((alo, ahi, blo, bhi)) = queue.pop() {
        let (i, j, k) = finder.longest(alo, ahi, blo, bhi);
        if k > 0 {
            blocks.push((i, j, k));
            if alo < i && blo < j {
                queue.push((alo, i, blo, j));
            }
            if i + k < ahi && j + k < bhi {
                queue.push((i + k, ahi, j + k, bhi));
            }
        }
    }
    blocks.sort_unstable();

    // Join blocks that touch.
    let mut joined = Vec::new();
    let (mut i1, mut j1, mut k1) = (0usize, 0usize, 0usize);
    for (i2, j2, k2) in blocks {
        if i1 + k1 == i2 && j1 + k1 == j2 {
            k1 += k2;
        } else {
            if k1 > 0 {
                joined.push((i1, j1, k1));
            }
            (i1, j1, k1) = (i2, j2, k2);
        }
    }
    if k1 > 0 {
        joined.push((i1, j1, k1));
    }
    joined.push((a.len(), b.len(), 0));
    joined
}

/// Python's `find_longest_match`, with its table of where each line of `b`
/// sits. Two rows of run lengths are kept and cleared after use, so a search
/// costs only the matches it looks at.
struct Finder<'t> {
    a: &'t [&'t str],
    b: &'t [&'t str],
    /// Each line of `b`, and where it sits, in rising order.
    places: HashMap<&'t str, Vec<usize>>,
    /// The longest match ending at `b[j]`, for the row before.
    before: Vec<usize>,
    before_set: Vec<usize>,
    /// The same, for this row.
    now: Vec<usize>,
    now_set: Vec<usize>,
}

impl<'t> Finder<'t> {
    fn new(a: &'t [&'t str], b: &'t [&'t str]) -> Self {
        let mut places: HashMap<&str, Vec<usize>> = HashMap::new();
        for (j, line) in b.iter().enumerate() {
            places.entry(*line).or_default().push(j);
        }
        Finder {
            a,
            b,
            places,
            before: vec![0; b.len()],
            before_set: Vec::new(),
            now: vec![0; b.len()],
            now_set: Vec::new(),
        }
    }

    /// The longest run `a[i..i+k] == b[j..j+k]` inside the two windows. Of
    /// several, the one that ends first in `a`, then first in `b`.
    fn longest(&mut self, alo: usize, ahi: usize, blo: usize, bhi: usize) -> (usize, usize, usize) {
        let (a, b) = (self.a, self.b);
        let (mut besti, mut bestj, mut bestsize) = (alo, blo, 0usize);
        for (i, line) in a.iter().enumerate().take(ahi).skip(alo) {
            if let Some(places) = self.places.get(line) {
                for &j in places {
                    if j < blo {
                        continue;
                    }
                    if j >= bhi {
                        break;
                    }
                    let k = if j > 0 { self.before[j - 1] } else { 0 } + 1;
                    self.now[j] = k;
                    self.now_set.push(j);
                    if k > bestsize {
                        besti = i + 1 - k;
                        bestj = j + 1 - k;
                        bestsize = k;
                    }
                }
            }
            for &j in &self.before_set {
                self.before[j] = 0;
            }
            self.before_set.clear();
            core::mem::swap(&mut self.before, &mut self.now);
            core::mem::swap(&mut self.before_set, &mut self.now_set);
        }
        for &j in &self.before_set {
            self.before[j] = 0;
        }
        self.before_set.clear();

        // Python widens the match while the lines on each side are equal.
        // With no junk the search above already found the widest, so these
        // two loops never move it. They stay so the steps are the same.
        while besti > alo && bestj > blo && a[besti - 1] == b[bestj - 1] {
            besti -= 1;
            bestj -= 1;
            bestsize += 1;
        }
        while besti + bestsize < ahi
            && bestj + bestsize < bhi
            && a[besti + bestsize] == b[bestj + bestsize]
        {
            bestsize += 1;
        }
        (besti, bestj, bestsize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Step = (&'static str, usize, usize, usize, usize);

    fn codes(a: &'static str, b: &'static str) -> Vec<Step> {
        let words = |t: &'static str| -> Vec<&'static str> {
            if t.is_empty() {
                Vec::new()
            } else {
                t.split(' ').collect()
            }
        };
        let (a, b) = (words(a), words(b));
        opcodes(&a, &b)
            .into_iter()
            .map(|c| (c.op.word(), c.i1, c.i2, c.j1, c.j2))
            .collect()
    }

    /// Answers written down from Python 3.13's `difflib`, one word per line.
    #[test]
    fn matches_python_on_small_cases() {
        let none: Vec<Step> = Vec::new();
        assert_eq!(codes("", ""), none);
        assert_eq!(codes("a", ""), vec![("delete", 0, 1, 0, 0)]);
        assert_eq!(codes("", "a"), vec![("insert", 0, 0, 0, 1)]);
        assert_eq!(codes("a b c", "a b c"), vec![("equal", 0, 3, 0, 3)]);
        assert_eq!(
            codes("a b c d", "a x c d"),
            vec![
                ("equal", 0, 1, 0, 1),
                ("replace", 1, 2, 1, 2),
                ("equal", 2, 4, 2, 4)
            ]
        );
        assert_eq!(
            codes("x a y", "a x"),
            vec![
                ("insert", 0, 0, 0, 1),
                ("equal", 0, 1, 1, 2),
                ("delete", 1, 3, 2, 2)
            ]
        );
        assert_eq!(
            codes("a a a", "a a"),
            vec![("equal", 0, 2, 0, 2), ("delete", 2, 3, 2, 2)]
        );
        assert_eq!(
            codes("q a b x c d", "a b y c d q"),
            vec![
                ("delete", 0, 1, 0, 0),
                ("equal", 1, 3, 0, 2),
                ("replace", 3, 4, 2, 3),
                ("equal", 4, 6, 3, 5),
                ("insert", 6, 6, 5, 6)
            ]
        );
    }

    /// The steps always cover both texts, in order, with no gap.
    #[test]
    fn steps_cover_both_texts() {
        let mut seed = 7u64;
        let mut next = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize
        };
        let words = ["a", "b", "c", "", "x"];
        for _ in 0..500 {
            let a: Vec<&str> = (0..next() % 12).map(|_| words[next() % 5]).collect();
            let b: Vec<&str> = (0..next() % 12).map(|_| words[next() % 5]).collect();
            let (mut i, mut j) = (0, 0);
            for c in opcodes(&a, &b) {
                assert_eq!((c.i1, c.j1), (i, j));
                if c.op == Op::Equal {
                    assert_eq!(a[c.i1..c.i2], b[c.j1..c.j2]);
                }
                (i, j) = (c.i2, c.j2);
            }
            assert_eq!((i, j), (a.len(), b.len()));
        }
    }

    /// Cases written by the Python reference into a file: the file named in
    /// `VOUCH_LINE_DIFF_CASES`, one JSON object per line with `a`, `b` and
    /// Python's `opcodes`. Run on purpose, with `--ignored`.
    #[test]
    #[ignore = "needs VOUCH_LINE_DIFF_CASES, a file of cases from Python"]
    fn matches_python_on_cases_from_a_file() {
        let path = std::env::var("VOUCH_LINE_DIFF_CASES").expect("VOUCH_LINE_DIFF_CASES");
        let text = std::fs::read_to_string(&path).expect("the cases file");
        let mut count = 0;
        for line in text.lines().filter(|l| !l.is_empty()) {
            let case: serde_json::Value = serde_json::from_str(line).unwrap();
            let list = |name: &str| -> Vec<String> {
                case[name]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect()
            };
            let (a, b) = (list("a"), list("b"));
            let a: Vec<&str> = a.iter().map(String::as_str).collect();
            let b: Vec<&str> = b.iter().map(String::as_str).collect();
            let got: Vec<serde_json::Value> = opcodes(&a, &b)
                .into_iter()
                .map(|c| serde_json::json!([c.op.word(), c.i1, c.i2, c.j1, c.j2]))
                .collect();
            assert_eq!(
                serde_json::Value::Array(got),
                case["opcodes"],
                "case {count}: {line}"
            );
            count += 1;
        }
        assert!(count > 0, "no cases in {path}");
        eprintln!("line_diff: {count} cases match Python");
    }
}
