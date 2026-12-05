// A cargo-fuzz target for the C ABI's string boundary (core/uniffi/src/c_api.rs):
// any bytes (invalid UTF-8 included, cut at the first NUL as C would) must
// give an answer or an error string, never a crash. Every string the ABI
// returns is freed with vouch_string_free.
#![no_main]

use std::ffi::{c_char, CString};
use std::ptr;

use libfuzzer_sys::fuzz_target;
use vouch_core_uniffi::c_api;

type Fn1 = extern "C" fn(*const c_char, *mut *mut c_char) -> *mut c_char;

fn run(f: Fn1, arg: &CString) {
    let mut err: *mut c_char = ptr::null_mut();
    let out = f(arg.as_ptr(), &mut err);
    if !out.is_null() {
        c_api::vouch_string_free(out);
    }
    if !err.is_null() {
        c_api::vouch_string_free(err);
    }
}

fuzz_target!(|data: &[u8]| {
    let cut = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    let arg = CString::new(&data[..cut]).expect("no NUL before the cut");
    for f in [
        c_api::vouch_canonicalize as Fn1,
        c_api::vouch_verify_decision,
        c_api::vouch_verify_inputs_needed,
        c_api::vouch_check_structure_only,
        c_api::vouch_check_json_no_duplicates,
        c_api::vouch_validate_delegation_chain,
        c_api::vouch_grant_chain_rules,
        c_api::vouch_attenuation_rules,
        c_api::vouch_lineage_rules,
        c_api::vouch_authority_state_rules,
        c_api::vouch_verify_session_voucher,
        c_api::vouch_evaluate_trust,
        c_api::vouch_normalize_trusted_root,
        c_api::vouch_voucher_authority,
        c_api::vouch_issue_credential,
    ] {
        run(f, &arg);
    }
});
