//! The engine as a WebAssembly module (UNIVERSAL §10.2).
//!
//! Three exports and no imports. With nothing imported the module cannot reach a network, a
//! clock, a random source or a file: whatever host runs it, it can only compute on the bytes
//! it is handed. `wasm/test/abi.test.js` fails if an import ever appears.
//!
//! ```text
//! tee_attest_alloc(len) -> ptr              memory for the caller to write into
//! tee_attest_free(ptr, len)                 give memory back (inputs and results)
//! tee_attest_call(op, op_len, in, in_len) -> (ptr << 32) | len   the result, UTF-8 JSON
//! ```
//!
//! `op` and the input are UTF-8; the operations are those of `tee_attest_core::call_json`.
//! A panic aborts (a trap in the host): the wrapper then reports an error and drops the
//! instance, so nothing is ever read from a half-finished call.

use std::alloc::{Layout, alloc, dealloc};

fn layout(len: usize) -> Option<Layout> {
    Layout::from_size_align(len.max(1), 1).ok()
}

#[unsafe(no_mangle)]
pub extern "C" fn tee_attest_alloc(len: usize) -> *mut u8 {
    match layout(len) {
        // SAFETY: the layout has a non-zero size.
        Some(layout) => unsafe { alloc(layout) },
        None => std::ptr::null_mut(),
    }
}

/// # Safety
/// `ptr` must come from `tee_attest_alloc(len)` or from a `tee_attest_call` result of `len`
/// bytes, and must not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tee_attest_free(ptr: *mut u8, len: usize) {
    if let (false, Some(layout)) = (ptr.is_null(), layout(len)) {
        // SAFETY: by the contract above, `ptr` was allocated with this layout.
        unsafe { dealloc(ptr, layout) }
    }
}

/// # Safety
/// `ptr` must point to `len` initialised bytes, or be null with `len` zero.
unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        return &[];
    }
    // SAFETY: by the contract above.
    unsafe { std::slice::from_raw_parts(ptr, len) }
}

/// # Safety
/// `op` and `input` must each point to that many initialised bytes. The result must be freed
/// with `tee_attest_free(ptr, len)`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tee_attest_call(op: *const u8, op_len: usize, input: *const u8, input_len: usize) -> u64 {
    // SAFETY: by the contract above.
    let output = unsafe { tee_attest_core::call_bytes(bytes(op, op_len), bytes(input, input_len)) };
    let bytes = output.into_bytes();
    let len = bytes.len();
    let ptr = tee_attest_alloc(len);
    if ptr.is_null() {
        return 0;
    }
    // SAFETY: `ptr` has room for `len` bytes and does not overlap `bytes`.
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, len) };
    ((ptr as u64) << 32) | len as u64
}
