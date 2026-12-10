use core::fmt::Write as _;
use core::slice;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use sha2::{Digest, Sha256};

const SALT_PREFIX: &[u8] = b"aegis-pow-v1:";
const SALT_LEN: usize = 16;
const DIGEST_LEN: usize = 32;
const MAX_NONCE_LEN: usize = 1024;
const MAX_SOL_LEN: usize = 64;

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return core::ptr::null_mut();
    }
    let boxed = vec![0u8; len].into_boxed_slice();
    Box::into_raw(boxed) as *mut u8
}

#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let _ = Box::from_raw(core::ptr::slice_from_raw_parts_mut(ptr, len));
    }
}

fn derive_salt(nonce: &[u8]) -> [u8; SALT_LEN] {
    let mut h = Sha256::new();
    h.update(SALT_PREFIX);
    h.update(nonce);
    let digest = h.finalize();
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&digest[..SALT_LEN]);
    salt
}

fn build_argon2<'a>(m_kib: u32, t_cost: u32, p_cost: u32) -> Option<(Params, Argon2<'a>)> {
    let params = Params::new(m_kib, t_cost, p_cost, Some(DIGEST_LEN)).ok()?;
    let ctx = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone());
    Some((params, ctx))
}

#[no_mangle]
pub unsafe extern "C" fn hash_argon2id(
    nonce_ptr: *const u8,
    nonce_len: usize,
    sol_ptr: *const u8,
    sol_len: usize,
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
    out_ptr: *mut u8,
) -> i32 {
    if nonce_ptr.is_null()
        || sol_ptr.is_null()
        || out_ptr.is_null()
        || nonce_len == 0
        || nonce_len > MAX_NONCE_LEN
        || sol_len == 0
        || sol_len > MAX_SOL_LEN
    {
        return -1;
    }
    let nonce = slice::from_raw_parts(nonce_ptr, nonce_len);
    let sol = slice::from_raw_parts(sol_ptr, sol_len);
    let out = slice::from_raw_parts_mut(out_ptr, DIGEST_LEN);
    let Some((_, ctx)) = build_argon2(m_kib, t_cost, p_cost) else {
        return -1;
    };
    let salt = derive_salt(nonce);
    let mut pwd = Vec::with_capacity(nonce_len + 1 + sol_len);
    pwd.extend_from_slice(nonce);
    pwd.push(b':');
    pwd.extend_from_slice(sol);
    if ctx.hash_password_into(&pwd, &salt, out).is_err() {
        return -1;
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn solve_batch(
    nonce_ptr: *const u8,
    nonce_len: usize,
    start_lo: u32,
    start_hi: u32,
    count: u32,
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
    bits: u32,
) -> i32 {
    if nonce_ptr.is_null()
        || nonce_len == 0
        || nonce_len > MAX_NONCE_LEN
        || count == 0
        || count > i32::MAX as u32
        || bits == 0
        || bits > 64
    {
        return -2;
    }
    let nonce = slice::from_raw_parts(nonce_ptr, nonce_len);
    let Some((params, ctx)) = build_argon2(m_kib, t_cost, p_cost) else {
        return -2;
    };
    let salt = derive_salt(nonce);
    let mut blocks = vec![Block::new(); params.block_count()];
    let mut out = [0u8; DIGEST_LEN];
    let mut pwd = Vec::with_capacity(nonce_len + 22);
    let start = ((start_hi as u64) << 32) | (start_lo as u64);
    let mut dec_buf = String::with_capacity(20);
    let shift = 64 - bits;

    for offset in 0..count {
        let Some(candidate) = start.checked_add(offset as u64) else {
            return -1;
        };
        dec_buf.clear();
        let _ = write!(&mut dec_buf, "{candidate}");
        pwd.clear();
        pwd.extend_from_slice(nonce);
        pwd.push(b':');
        pwd.extend_from_slice(dec_buf.as_bytes());
        if ctx
            .hash_password_into_with_memory(&pwd, &salt, &mut out, &mut blocks)
            .is_err()
        {
            return -2;
        }
        let prefix = u64::from_be_bytes([
            out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7],
        ]);
        if (prefix >> shift) == 0 {
            return offset as i32;
        }
    }
    -1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_go_vector() {
        let nonce = b"aegis-test-nonce";
        let sol = b"22";
        let salt = derive_salt(nonce);
        assert_eq!(
            hex_lower(&salt),
            "0b5e85e3069ed182e3cacec941cbe5f9"
        );
        let mut out = [0u8; DIGEST_LEN];
        let rc = unsafe {
            hash_argon2id(
                nonce.as_ptr(),
                nonce.len(),
                sol.as_ptr(),
                sol.len(),
                4096,
                1,
                1,
                out.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(
            hex_lower(&out),
            "067c3fda604d51edf85b404908ed6296e0915ac21cba134ac9c3a111bb4e14b7"
        );
    }

    #[test]
    fn solve_batch_finds_vector_and_rejects_bad_bounds() {
        let nonce = b"aegis-test-nonce";
        // Vector solution 22 starts with 0x06 (5 leading zero bits). Starting at 20 -> offset 2.
        let hit = unsafe {
            solve_batch(nonce.as_ptr(), nonce.len(), 20, 0, 5, 4096, 1, 1, 5)
        };
        assert_eq!(hit, 2);

        assert_eq!(
            unsafe { solve_batch(nonce.as_ptr(), nonce.len(), 0, 0, 5, 4096, 1, 1, 0) },
            -2
        );
        assert_eq!(
            unsafe { solve_batch(nonce.as_ptr(), nonce.len(), 0, 0, 5, 4096, 1, 1, 65) },
            -2
        );
    }

    fn hex_lower(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }
}
