//! The TPM lease use slots (§30.9 step 8, §35.2) against a fake TPM, as the Go helper's tpmuse_test.go.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use flagship_boot::v3::{LEASE_USE_NV_BASE, LEASE_USE_SLOTS, TpmUseStore, UseStore};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

#[derive(Default)]
struct Fake {
    counters: HashMap<String, u64>,
    records: HashMap<String, Vec<u8>>,
    broken: bool,
}

fn idx(i: usize, off: u32) -> String {
    format!(
        "0x{:08x}",
        LEASE_USE_NV_BASE + 2 * u32::try_from(i).unwrap() + off
    )
}

fn fake() -> Rc<RefCell<Fake>> {
    let mut f = Fake::default();
    for i in 0..LEASE_USE_SLOTS {
        f.counters
            .insert(idx(i, 0), 100 * (u64::try_from(i).unwrap() + 1));
        f.records.insert(idx(i, 1), vec![0; 32]);
    }
    Rc::new(RefCell::new(f))
}

fn store(f: &Rc<RefCell<Fake>>, boot_now: u64) -> TpmUseStore<'static> {
    let f = Rc::clone(f);
    TpmUseStore {
        boot_now,
        tool: Box::new(move |input, name, args| {
            let mut f = f.borrow_mut();
            if f.broken {
                return Err(format!("{name}: no TPM"));
            }
            let i = args[0].to_owned();
            match name {
                "tpm2_nvread" => {
                    if let Some(c) = f.counters.get(&i) {
                        assert_eq!(args[2], i, "a counter is read under its own auth");
                        return Ok(c.to_be_bytes().to_vec());
                    }
                    f.records.get(&i).cloned().ok_or_else(|| "undefined".into())
                }
                "tpm2_nvincrement" => {
                    let c = f.counters.get_mut(&i).ok_or("not a counter")?;
                    *c += 1;
                    Ok(vec![])
                }
                "tpm2_nvwrite" => {
                    let data = input.unwrap().to_vec();
                    assert_eq!(data.len(), 32);
                    f.records.insert(i, data);
                    Ok(vec![])
                }
                _ => Err("unexpected".into()),
            }
        }),
    }
}

fn lease(n: u32) -> String {
    format!("{n:032x}")
}

#[test]
fn counts_per_lease() {
    let f = fake();
    let mut s = store(&f, 1000);
    for want in 0..3 {
        assert_eq!(s.uses(&lease(1), 5000).unwrap(), want);
        s.consume(&lease(1), 5000).unwrap();
    }
    assert_eq!(s.uses(&lease(2), 5000).unwrap(), 0);
    s.consume(&lease(2), 5000).unwrap();
    assert_eq!(s.uses(&lease(1), 5000).unwrap(), 3);
}

#[test]
fn slots_run_out_until_a_lease_expires() {
    let f = fake();
    let mut s = store(&f, 1000);
    for i in 1..=4u32 {
        s.consume(&lease(i), 2000 * u64::from(i)).unwrap();
    }
    assert_eq!(
        s.consume(&lease(9), 9000).unwrap_err().code(),
        "lease-no-slot"
    );
    let mut later = store(&f, 2000);
    later.consume(&lease(9), 9000).unwrap();
    assert_eq!(later.uses(&lease(9), 9000).unwrap(), 1);
    assert_eq!(later.uses(&lease(1), 2000).unwrap(), 0);
}

#[test]
fn fails_closed() {
    let f = fake();
    f.borrow_mut().broken = true;
    let mut s = store(&f, 1000);
    assert!(s.uses(&lease(1), 5000).is_err());
    assert!(s.consume(&lease(1), 5000).is_err());
    let mut ok = store(&fake(), 1000);
    assert_eq!(ok.uses(&lease(0), 5000).unwrap_err().code(), "bad-encoding");
}
