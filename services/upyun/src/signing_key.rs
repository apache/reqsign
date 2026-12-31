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

use zeroize::Zeroizing;

// Upyun requires the lowercase hex MD5 of the operator password as the HMAC key.
// Keep RFC 1321 local to this transformation. Never hash request bodies here.
pub(super) fn derive(password: &str) -> Zeroizing<[u8; 32]> {
    let mut state = Zeroizing::new([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]);
    let (blocks, rest) = password.as_bytes().as_chunks::<64>();
    for block in blocks {
        compress(&mut state, block);
    }

    // Reserve the final eight bytes for the original bit length (RFC 1321 §3.1–2).
    let mut tail = Zeroizing::new([0u8; 64]);
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    if rest.len() >= 56 {
        compress(&mut state, &tail);
        tail.fill(0);
    }
    tail[56..].copy_from_slice(&(password.len() as u64).wrapping_mul(8).to_le_bytes());
    compress(&mut state, &tail);

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut key = Zeroizing::new([0; 32]);
    for (i, pair) in key.as_chunks_mut::<2>().0.iter_mut().enumerate() {
        let byte = (state[i / 4] >> (8 * (i % 4))) as u8;
        pair[0] = HEX[(byte >> 4) as usize];
        pair[1] = HEX[(byte & 15) as usize];
    }
    key
}

fn compress(state: &mut [u32; 4], block: &[u8; 64]) {
    // RFC 1321 §3.4, in step order.
    const T: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    const SHIFT: [[u32; 4]; 4] = [
        [7, 12, 17, 22],
        [5, 9, 14, 20],
        [4, 11, 16, 23],
        [6, 10, 15, 21],
    ];
    let mut words = Zeroizing::new([0u32; 16]);
    for (word, bytes) in words.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    let mut work = Zeroizing::new(*state);
    for (i, t) in T.into_iter().enumerate() {
        let [a, b, c, d] = *work;
        let (f, index) = match i {
            0..=15 => ((b & c) | (!b & d), i),
            16..=31 => ((b & d) | (c & !d), (5 * i + 1) % 16),
            32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
            _ => (c ^ (b | !d), (7 * i) % 16),
        };
        let sum = a.wrapping_add(f).wrapping_add(words[index]).wrapping_add(t);
        *work = [
            d,
            b.wrapping_add(sum.rotate_left(SHIFT[i / 16][i % 4])),
            b,
            c,
        ];
    }
    for (word, value) in state.iter_mut().zip(work.iter()) {
        *word = word.wrapping_add(*value);
    }
}

#[cfg(test)]
mod tests {
    use super::derive;

    #[test]
    fn rfc_1321_vectors() {
        for (input, expected) in [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ] {
            assert_eq!(&*derive(input), expected.as_bytes());
        }
    }

    #[test]
    fn padding_boundaries() {
        for (len, expected) in [
            (55, "ef1772b6dff9a122358552954ad0df65"),
            (56, "3b0c8ac703f828b04c6c197006d17218"),
            (63, "b06521f39153d618550606be297466d5"),
            (64, "014842d480b571495a4a0363793f7367"),
            (65, "c743a45e0d2e6a95cb859adae0248435"),
            (120, "5f61c0ccad4cac44c75ff505e1f1e537"),
        ] {
            assert_eq!(
                &*derive(&"a".repeat(len)),
                expected.as_bytes(),
                "length {len}"
            );
        }
    }
}
