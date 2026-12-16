#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(def) = factory_dsl::parse_and_validate_reader(data) {
        let _ = factory_dsl::canonical_sha256(&def);
    }
});
