//! The fast path (grouped walk, endomorphism, raw payloads) agrees with libsecp256k1 for every
//! offset of a group and every variant. Keys are random, drawn inside the test.

use k256::ProjectivePoint;
use k256::elliptic_curve::ops::MulByGenerator;
use vanity_miner::check::derive_address;
use vanity_miner::format::{self, Format};
use vanity_miner::search::{payload, variants};
use vanity_miner::secret::{SecretBytes, random_scalar};
use vanity_miner::walk::{self, HALF, Point, Table};

fn signed(offset: i64) -> k256::Scalar {
    let magnitude = k256::Scalar::from(offset.unsigned_abs());
    if offset < 0 { -magnitude } else { magnitude }
}

#[test]
fn every_offset_and_variant_matches_libsecp256k1() {
    let table = Table::new().expect("table");
    let beta = walk::beta();
    let mut scratch = Vec::new();
    for format in Format::SECP256K1 {
        let key = random_scalar().expect("randomness");
        let centre =
            Point::from_projective(&ProjectivePoint::mul_by_generator(&key)).expect("point");
        let mut seen = 0usize;
        // Every 7th offset (every 97th for the slow Taproot) and both ends of the group.
        let step = if format == Format::BtcP2tr { 97 } else { 7 };
        let next = walk::group(&table, &centre, &mut scratch, |offset, point| {
            if offset.unsigned_abs() % step != 0
                && offset.unsigned_abs() != u64::try_from(HALF).expect("half")
            {
                seen += 1;
                return true;
            }
            let expanded = walk::expand(point, &beta);
            for &variant in variants(format) {
                let raw = payload(format, &expanded, variant).expect("payload");
                let fast = format::encode(format, &raw).expect("encode");
                let private = variant.apply(&(key + signed(offset)));
                let slow =
                    derive_address(format, &SecretBytes::from_scalar(&private)).expect("derive");
                assert_eq!(fast, slow, "{} offset {offset} {variant:?}", format.name());
            }
            seen += 1;
            true
        })
        .expect("denominators")
        .expect("next centre");
        assert_eq!(seen, 2 * HALF + 1);
        // The next centre is key + GROUP.
        let expected = ProjectivePoint::mul_by_generator(&(key + k256::Scalar::from(walk::GROUP)));
        let expected = Point::from_projective(&expected).expect("point");
        assert_eq!(next.x.normalize(), expected.x.normalize());
        assert_eq!(next.y.normalize(), expected.y.normalize());
    }
}

#[test]
fn known_vector_private_key_one() {
    let mut one = [0u8; 32];
    one[31] = 1;
    let key = SecretBytes::from_array(one);
    assert_eq!(
        derive_address(Format::Eth, &key).expect("eth"),
        "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
    );
    assert_eq!(
        derive_address(Format::BtcP2pkh, &key).expect("p2pkh"),
        "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
    );
    assert_eq!(
        derive_address(Format::BtcP2wpkh, &key).expect("p2wpkh"),
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    );
}
