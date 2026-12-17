//! Published vectors for the ed25519 formats. RFC 8032 (7.1, test 1) gives a seed and its public
//! key; the onion name and the base58 text of that key were computed for this test with
//! Python's standard library (hashlib SHA3-256, base64). The Monero address and the base58
//! blocks are from Monero's documentation ("Standard Address") and its unit tests (base58.cpp).

use vanity_miner::check::derive_key_address;
use vanity_miner::ed25519::address_of;
use vanity_miner::format::{self, Format};
use vanity_miner::secret::{Key, SecretBytes};

fn hex32(text: &str) -> [u8; 32] {
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

const RFC8032_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const RFC8032_PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

#[test]
fn rfc8032_seed_gives_its_public_key_in_both_paths() {
    let expected = "FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z";
    assert_eq!(
        format::encode(Format::Sol, &hex32(RFC8032_PUBLIC)).unwrap(),
        expected
    );
    let seed = hex32(RFC8032_SEED);
    assert_eq!(address_of(Format::Sol, &seed).unwrap(), expected);
    let key = Key::Ed25519Seed(SecretBytes::from_array(seed));
    assert_eq!(derive_key_address(Format::Sol, &key).unwrap(), expected);
}

#[test]
fn onion_name_of_the_rfc8032_key() {
    assert_eq!(
        format::encode(Format::Tor, &hex32(RFC8032_PUBLIC)).unwrap(),
        "25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid"
    );
}

#[test]
fn monero_documentation_address() {
    let mut keys = [0u8; 64];
    keys[..32].copy_from_slice(&hex32(
        "eda9fe8dfcdd25d5430ea64229d04f6b41b2e5a1587c29cd499a63eb79d11711",
    ));
    keys[32..].copy_from_slice(&hex32(
        "3076a02b73d130fb904c9e91075fcd16f735c6850dfadb125eb826d96a113f09",
    ));
    assert_eq!(
        format::monero_address(&keys),
        "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge"
    );
}

#[test]
fn monero_base58_blocks() {
    let cases: [(&[u8], &str); 9] = [
        (&[0x00], "11"),
        (&[0x39], "1z"),
        (&[0xff], "5Q"),
        (&[0x00, 0x00], "111"),
        (&[0x00, 0x39], "11z"),
        (&[0x01, 0x00], "15R"),
        (&[0x00], "11"),
        (&[0x00, 0x00], "111"),
        (&[0x00, 0x00, 0x00], "11111"),
    ];
    for (data, expected) in cases {
        assert_eq!(format::monero_base58(data), expected, "{data:?}");
    }
}
