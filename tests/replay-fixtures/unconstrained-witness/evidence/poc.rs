fn accepts(claimed_base: i64, loop_bases: &[i64]) -> bool {
    let rows_are_constant = loop_bases.windows(2).all(|pair| pair[0] == pair[1]);
    let _missing_anchor = claimed_base;
    rows_are_constant
}

fn main() {
    let claimed_base = 7;
    let attacker_loop_base = [11, 11, 11, 11];
    assert!(accepts(claimed_base, &attacker_loop_base));
    assert_ne!(claimed_base, attacker_loop_base[0]);
    println!("VULNERABLE: constant loop base accepted without equality to claimed base");
}
