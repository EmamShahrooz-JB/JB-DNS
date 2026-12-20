//! Dev-only: regenerates the fixed test vector (run with --features signing).
#![cfg(feature = "signing")]

#[test]
fn print_vector() {
    use base64::Engine as _;
    let seed = [0x42u8; 32];
    let claims = jb_licensing::LicenseClaims {
        version: 1,
        license_id: "lic-test-1".into(),
        tier: jb_licensing::Tier::Pro,
        holder: "tester@example.com".into(),
        issued_at: 1_700_000_000,
        expires_at: Some(1_800_000_000),
        device_binding: None,
        grace_days: 7,
        features: vec![],
    };
    let token = jb_licensing::signing::sign_license(&claims, &seed).unwrap();
    let pk = jb_licensing::signing::public_key_of(&seed);
    println!("PK={}", base64::engine::general_purpose::STANDARD.encode(pk));
    println!("TOKEN={token}");
}
