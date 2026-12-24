//! Reads the text of a policy file: strict JSON, with the line of an error.
//!
//! It refuses a key named twice, `NaN`, `Infinity`, a byte-order mark, half a
//! surrogate pair, very long whole numbers and deep nesting.
