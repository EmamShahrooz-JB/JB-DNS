// Fixed test vector: claims signed with seed 0x42 * 32 (regenerate via
// `cargo test -p jb-licensing --features signing --test gen_vector`).
// Clients only ever see the public key + token below.
fn test_vector() -> ([u8; 32], String, u64) {
    use base64::Engine as _;
    let pk = base64::engine::general_purpose::STANDARD
        .decode("IVL40Zt5HSRFMkLhXy6rbLfP+ntqXtMAl5YOBpiB2xI=")
        .expect("static public key");
    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(&pk);
    let token = "eyJ2ZXJzaW9uIjoxLCJsaWNlbnNlX2lkIjoibGljLXRlc3QtMSIsInRpZXIiOiJwcm8iLCJob2xkZXIiOiJ0ZXN0ZXJAZXhhbXBsZS5jb20iLCJpc3N1ZWRfYXQiOjE3MDAwMDAwMDAsImV4cGlyZXNfYXQiOjE4MDAwMDAwMDAsImRldmljZV9iaW5kaW5nIjpudWxsLCJncmFjZV9kYXlzIjo3LCJmZWF0dXJlcyI6W119.baKLqQKIeOnJ4kRcETGRF2lJWv0kER8Vq7mrLaQtG95R7Y4OSRoEVPyOPxWXkOzoiqEat04OpqWl8QIXgDxdAA=="
        .to_string();
    (pk_arr, token, 1_750_000_000)
}
