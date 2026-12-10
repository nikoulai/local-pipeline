fn canonical_hash_type(raw: u8) -> u8 {
    let base = match raw & 0x1f {
        2 => 2,
        3 => 3,
        _ => 1,
    };
    base | (raw & 0x80)
}

fn main() {
    let malformed = 0x84;
    let valid = 0x81;
    assert_eq!(canonical_hash_type(malformed), canonical_hash_type(valid));
    assert_ne!(malformed, valid);
    println!("VULNERABLE: malformed 0x84 and valid 0x81 canonicalized to the same hash type");
}
