// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, SigningKey};
use reqsign_core::{ErrorKind, Result};
use reqsign_crypto_aws_lc_rs::default_provider;
use rsa::PrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::pss;
use rsa::sha2::Sha256;
use rsa::traits::PublicKeyParts;

const RSA_PKCS8: &[u8] = include_bytes!("fixtures/rsa_pkcs8.pem");
const RSA_PKCS1: &[u8] = include_bytes!("fixtures/rsa_pkcs1.pem");

#[cfg(feature = "fips")]
#[test]
fn fips_feature_selects_the_fips_module() {
    aws_lc_rs::try_fips_mode().unwrap();
}

#[test]
fn sha_digests_match_known_answers() -> Result<()> {
    let provider = default_provider();
    let large = vec![b'x'; 100 * 1024];
    // Standard SHA examples plus Python hashlib for the block boundary and large input.
    for (input, sha1, sha256) in [
        (
            &b""[..],
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc",
            "a9993e364706816aba3e25717850c26c9cd0d89d",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            &[0; 65],
            "f0fa45906bd0f4c3668fcd0d8f68d4b298b30e5b",
            "98ce42deef51d40269d542f5314bef2c7468d401ad5d85168bfab4c0108f75f7",
        ),
        (
            &large,
            "bfae968e8d739bfd0933f117912493568728678e",
            "8b77ec70310a4f694fff9ad0bf5f1e9da39b97ec5ccb3ced6a6261ac4effee4c",
        ),
    ] {
        assert_eq!(hex::encode(provider.sha1(input)?), sha1);
        assert_eq!(hex::encode(provider.sha256(input)?), sha256);
    }
    Ok(())
}

#[test]
fn hmac_matches_rfc_vectors_and_block_boundaries() -> Result<()> {
    let provider = default_provider();
    let large = vec![b'x'; 100 * 1024];
    // RFC 2202 and RFC 4231 case 2, RFC 4231 case 6 for SHA-2.
    // Additional cases use Python hmac.digest with the indicated hash.
    for (key, input, sha1, sha256, sha512) in [
        (
            &b"Jefe"[..],
            &b"what do ya want for nothing?"[..],
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            concat!(
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554",
                "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
            ),
        ),
        (
            b"",
            b"",
            "fbdb1d1b18aa6c08324b7d64b71fb76370690e1d",
            "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad",
            concat!(
                "b936cee86c9f87aa5d3c6f2e84cb5a4239a5fe50480a6ec66b70ab5b1f4ac673",
                "0c6c515421b327ec1d69402e53dfb49ad7381eb067b338fd7b0cb22247225d47",
            ),
        ),
        (
            b"k",
            &large,
            "f243ece908254dfe06bc7ae8cac9b598c20acdd7",
            "43eb27b47557be23218c5ccdda31d6e619495d76a45b53e869562fafe65d00c5",
            concat!(
                "daf64e5f90456010ccc4d91fae8f4da1dbd715cf039c4d68b92e4fe9ad12d933",
                "1635d3f3b58ade2aa85bd7d4c30fc1e9efe6e4c803d436dd88f00c78202dc582",
            ),
        ),
        (
            &[0xaa; 64],
            b"boundary message",
            "1aa1fde0e049712492f1232b242e7bf8aed4b3a5",
            "75afb80ee49d88f6497d200a5ec44d8a2241da3d0d956ce610fe263a8fc1cfdc",
            concat!(
                "7c3be1dd69d7316e30a8d9bb77118cba9a70915e0e93f0d3a7fe55d16fee758d",
                "17b824680aeacbad9a8c9454362f3cc2867748ed807a3ab2444075b0d68dd4d0",
            ),
        ),
        (
            &[0xaa; 65],
            b"boundary message",
            "146cd0ba6aa0bf386d921d80351c786ad809dc97",
            "3601939db530f2e6c19f7a96a3fd99d4cd47b4add85c4dd0c38180051f12e732",
            concat!(
                "9aa445f1fe990daf5f9cd6ef34b7f48f0150f25ca3171ee544ae5ef4a844ba2a",
                "7e86ed5f6d8f722f2ffc39e52af9e1d8a191eda8312b615d2d9928adf3927820",
            ),
        ),
        (
            &[0xaa; 128],
            b"boundary message",
            "fd0577ca6a9357bbfca285bc461f81308e8de59b",
            "9749a275c481cc59f53ff073a258341dd4a5b289d1e85ffc7a582a8ba6b691c6",
            concat!(
                "ab85997ccba0368370ca569df0ffc9ffc601dddad4078aff096f7138b1c8f902",
                "f634fa85e43c0a7a4eca8dcfd34ea1ba31e6f767f17a1b3112dec612b20252e9",
            ),
        ),
        (
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "90d0dace1c1bdc957339307803160335bde6df2b",
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            concat!(
                "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352",
                "6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
            ),
        ),
    ] {
        assert_eq!(hex::encode(provider.hmac_sha1(key, input)?), sha1);
        assert_eq!(hex::encode(provider.hmac_sha256(key, input)?), sha256);
        assert_eq!(hex::encode(provider.hmac_sha512(key, input)?), sha512);
    }
    Ok(())
}

#[test]
fn concurrent_rs256_signatures_match_openssl_for_both_pem_formats() {
    let provider = &default_provider();
    let large = vec![b'x'; 100 * 1024];
    // Generated with openssl dgst -sha256 -sign rsa_pkcs8.pem on each message.
    let cases = [
        (
            &b""[..],
            concat!(
                "9be01c377465ba51ef3a9c69b08c6bde433bb87d8a4f60e593819601e0a110da",
                "6588d5705fab825cc1800d58311d3aa3bf5cdd9e7fd09f9a782d1f00266b1b4c",
                "f9b9075916ed26fd8f10c91cfca842e071e99154167f6ed2b2a9057dbaed1103",
                "7a3441adb9208451a484b385914514cd9147c2a6ff93bb0901a020f29dc6ec85",
                "36b7acd2ec29bf061a2af85603703c4fe2da0c0db484239805513cf683fdadbe",
                "fdce281f5cd4e8025715351bbd6a781fecb774936661c1f272667db7212cde58",
                "ce992c779e3d6513eb7fe00587d5e4ec6bf459f8e8fc073b6da0a1c3ce6a7385",
                "79faef2378086ec0a44a1556bf87ec152e079a7f88115d57ea5ed4c3e4cf690d",
            ),
        ),
        (
            b"message",
            concat!(
                "74b42c8bdc473a60c0684161f8a80345b3d0ee7f38baae6272fde3f63978f103",
                "a5564489b9732c122c680c113e5624ce64ac0e620819689ecec956cafba36df5",
                "b75b35a80cd46aebf53cd11ca719bbe5c34e07879315cf2af039ddaa5c25e465",
                "2656264ead1179195b6a8d73226304649875186119b8ecaf71fb42c95967aeee",
                "a6d45f5ee6a2dad9b0e620a3c28267c30a3b5226a55787de57850d97bff8ce28",
                "32a669e5c5eb0d0ae89c435380bdbf1c981e76d50347c24f284d2512441395cb",
                "50e4500d0533e4ba9e251a7e19a6b2bf1ea90a69e5d601d94b13a59f21cb7636",
                "d3b1917f87b118a20ccfb169c05e1c30891b6bf273d2029a1d8ffec882071ce1",
            ),
        ),
        (
            &[0x42; 1024],
            concat!(
                "314a16b98b0c09ba034d9dbea360fd72dd062494903d711b9ff6272b0c6ed239",
                "335d613d5c2cc28db3ed8cec079ef12b703ab49e0325c64554c7d389d481f16f",
                "178feaac52c88a5199b833fc99137cc0f1f580b9f22ba51ce1b5e70ad3f497db",
                "b1324f37e36eff321df9eb5da7ce34b7dbfbcfd8a91af30667550b1615e63553",
                "4b02b3afec1479cbdbf904adbd1f84d7331102352738e0a67ec6225647e83fa1",
                "cd62a9e6531ce64d6e41a2fc0193cd862b41f39609a8402e12856dbc74fa2b96",
                "c45b218d72605a1d4490d3f39e0638cc98cb0b13ed2bfc52391e1ea93bb6916b",
                "c489f07907d54949bb804e96c66f293dd2312bd8793437a034b09039e22678c5",
            ),
        ),
        (
            &large,
            concat!(
                "5b1dfdd579e7cc6ced165bdcfb325b80cfce8a3d3bfdc72b7a11bc6699d113c1",
                "e011713f6ae40cead4895d021cb28cd216049ce81e6aa1f1a974835213ac7eb1",
                "6baa9d7a999803a547013673e58c60a749b818bac74f27a8bfba72987d77b235",
                "8b1e9c487e25ab25cab37af54055426fdc45644b492a644eba438cacfba94e0b",
                "813c55514970654b3a92fd325c2fef936f1f1d95af85d2c1ffc484686217a19b",
                "02a83ccd1ba167726aed3ff87c0fd97a84980fb90b4ac2ba057e18f36f612c99",
                "7325e27653de20d943c844a2202a113abfb9ba88d4a1ca95b8d852f6e69baad9",
                "f5528e20067db84ccc1c17e025a1cf67383a11fc08deccfa9e1fa2b79c5d34e5",
            ),
        ),
    ];
    let start = &std::sync::Barrier::new(cases.len());
    std::thread::scope(|scope| {
        for (message, expected) in cases {
            scope.spawn(move || {
                start.wait();
                for pem in [RSA_PKCS8, RSA_PKCS1] {
                    let signature = provider.rsa_pkcs1v15_sha256_sign(pem, message).unwrap();
                    assert_eq!(hex::encode(signature), expected);
                }
            });
        }
    });
}

#[test]
fn ps256_signatures_use_fresh_32_byte_salts_for_both_pem_formats() -> Result<()> {
    let key = PrivateKey::from_pkcs8_pem(std::str::from_utf8(RSA_PKCS8).unwrap()).unwrap();
    let verifier = pss::VerifyingKey::<Sha256>::new_with_salt_len(key.to_public_key(), 32);
    let provider = default_provider();
    let message = b"PS256 interoperability";
    let pkcs8 = provider.rsa_pss_sha256_sign(RSA_PKCS8, message)?;
    let pkcs1 = provider.rsa_pss_sha256_sign(RSA_PKCS1, message)?;
    assert_ne!(pkcs8, pkcs1);
    for bytes in [pkcs8, pkcs1] {
        assert_eq!(bytes.len(), key.size());
        let signature = pss::Signature::try_from(bytes.as_slice()).unwrap();
        verifier.verify(message, &signature).unwrap();
    }
    Ok(())
}

#[test]
fn ps256_rejects_a_2047_bit_modulus() {
    let pem = include_str!("fixtures/rsa_undersized.pem");
    let key = PrivateKey::from_pkcs8_pem(pem).unwrap();
    assert_eq!(key.n().bit_width(), 2047);
    let error = default_provider()
        .rsa_pss_sha256_sign(pem.as_bytes(), b"message")
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::CredentialInvalid);
}

#[test]
fn rsa_rejects_malformed_and_non_rsa_keys() {
    let provider = default_provider();
    for pem in [
        &b"not a private key"[..],
        b"-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----\n",
        b"-----BEGIN RSA PRIVATE KEY-----\nAQID\n-----END RSA PRIVATE KEY-----\n",
        include_bytes!("fixtures/ec_p256_pkcs8.pem"),
    ] {
        for result in [
            provider.rsa_pkcs1v15_sha256_sign(pem, b"message"),
            provider.rsa_pss_sha256_sign(pem, b"message"),
        ] {
            assert_eq!(result.unwrap_err().kind(), ErrorKind::CredentialInvalid);
        }
    }
}

#[test]
fn p256_validates_scalar_bounds_and_signs_in_der() -> Result<()> {
    let provider = default_provider();
    let mut one = [0; 32];
    one[31] = 1;
    let order: [u8; 32] =
        hex::decode("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
            .unwrap()
            .try_into()
            .unwrap();
    let mut largest = order;
    largest[31] -= 1;

    let large = vec![b'x'; 100 * 1024];
    for scalar in [one, [7; 32], largest] {
        let key = SigningKey::from_slice(&scalar).unwrap();
        for message in [&b""[..], b"message", &large] {
            let bytes = provider.ecdsa_p256_sha256_sign(&scalar, message)?;
            let signature = Signature::from_der(&bytes).unwrap();
            key.verifying_key().verify(message, &signature).unwrap();
        }
    }
    for scalar in [[0; 32], order, [0xff; 32]] {
        let error = provider
            .ecdsa_p256_sha256_sign(&scalar, b"message")
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::CredentialInvalid);
    }
    Ok(())
}

#[test]
fn aes_gcm_matches_nist_ciphertext_and_tag() -> Result<()> {
    let provider = default_provider();
    // GCM examples with 96-bit IVs and 128-bit authentication tags.
    let key = hex::decode("feffe9928665731c6d6a8f9467308308").unwrap();
    let nonce = hex::decode("cafebabefacedbaddecaf888")
        .unwrap()
        .try_into()
        .unwrap();
    let aad = hex::decode("feedfacedeadbeeffeedfacedeadbeefabaddad2").unwrap();
    let plaintext = hex::decode(concat!(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72",
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    ))
    .unwrap();
    let key256 = key.repeat(2);
    for (key, empty_tag, block, with_aad) in [
        (
            key,
            "58e2fccefa7e3061367f1d57a4e7455a",
            "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf",
            concat!(
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e",
                "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e0915bc94fbc",
                "3221a5db94fae95ae7121a47",
            ),
        ),
        (
            key256,
            "530f8afbc74536b9a963b4f1c4cb738b",
            "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919",
            concat!(
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa",
                "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece",
                "0f4e1768cddf8853bb2d551b",
            ),
        ),
    ] {
        let zeros = vec![0; key.len()];
        assert_eq!(
            hex::encode(provider.aes_gcm_encrypt(&zeros, &[0; 12], b"", b"")?),
            empty_tag
        );
        assert_eq!(
            hex::encode(provider.aes_gcm_encrypt(&zeros, &[0; 12], b"", &[0; 16])?),
            block
        );
        assert_eq!(
            hex::encode(provider.aes_gcm_encrypt(&key, &nonce, &aad, &plaintext)?),
            with_aad
        );
    }
    Ok(())
}

#[test]
fn aes_gcm_rejects_invalid_key_lengths() {
    let provider = default_provider();
    for len in [0, 15, 17, 24, 31, 33] {
        let error = provider
            .aes_gcm_encrypt(&vec![0; len], &[0; 12], b"", b"")
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::CredentialInvalid);
    }
}

#[test]
fn fill_random_accepts_empty_buffers_and_returns_fresh_bytes() -> Result<()> {
    let provider = default_provider();
    provider.fill_random(&mut [])?;
    let mut first = [0; 32];
    let mut second = [0; 32];
    provider.fill_random(&mut first)?;
    provider.fill_random(&mut second)?;
    assert_ne!(first, [0; 32]);
    assert_ne!(second, [0; 32]);
    assert_ne!(second, first);
    Ok(())
}
