#![no_main]
use libfuzzer_sys::fuzz_target;

struct FuzzRng(u64);
impl alpha_crypto::Rng for FuzzRng {
    fn fill(&mut self, dest: &mut [u8]) {
        for b in dest {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (self.0 >> 32) as u8;
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 {
        return;
    }
    if let Ok(dir) = tempfile::tempdir() {
        let mut rng = FuzzRng(1);
        let _ = alpha_store::LocalRepo::import_bundle_into(
            dir.path(),
            &mut rng,
            data,
            b"fuzz-pw",
            alpha_crypto::Argon2idParams {
                m_cost_kib: 1024,
                t_cost: 1,
                p_cost: 1,
            },
        );
    }
});
