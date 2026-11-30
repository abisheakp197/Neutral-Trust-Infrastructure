#![no_main]

use libfuzzer_sys::fuzz_target;

// Request JSON is the untrusted input path: it arrives from an agent and is
// deserialized before any policy check runs, so a panic here is a remote crash.
fuzz_target!(|data: &[u8]| {
    if let Ok(request) = serde_json::from_slice::<ube_foundation::ActionRequest>(data) {
        let _ = request.content_hash();
    }
});
