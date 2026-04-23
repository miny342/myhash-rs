const K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

const H0: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];

#[inline]
const fn load_bigendian(data: &[u8], offset: usize) -> u64 {
    let v1 = data[0 + offset] as u64;
    let v2 = data[1 + offset] as u64;
    let v3 = data[2 + offset] as u64;
    let v4 = data[3 + offset] as u64;
    let v5 = data[4 + offset] as u64;
    let v6 = data[5 + offset] as u64;
    let v7 = data[6 + offset] as u64;
    let v8 = data[7 + offset] as u64;
    v1 << 56 | v2 << 48 | v3 << 40 | v4 << 32 | v5 << 24 | v6 << 16 | v7 << 8 | v8
}

#[inline]
const fn ch(x: u64, y: u64, z: u64) -> u64 {
    (x & y) ^ (!x & z)
}

#[inline]
const fn maj(x: u64, y: u64, z: u64) -> u64 {
    (x & y) ^ (x & z) ^ (y & z)
}

#[inline]
const fn large_sigma0(x: u64) -> u64 {
    x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
}

#[inline]
const fn large_sigma1(x: u64) -> u64 {
    x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
}

#[inline]
const fn small_sigma0(x: u64) -> u64 {
    x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
}

#[inline]
const fn small_sigma1(x: u64) -> u64 {
    x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
}

#[inline]
const fn update_w(w: &mut [u64; 16]) {
    let mut i = 0;
    while i < 16 {
        w[i] = small_sigma1(w[(i + 14) & 0xf])
            .wrapping_add(w[(i + 9) & 0xf])
            .wrapping_add(small_sigma0(w[(i + 1) & 0xf]))
            .wrapping_add(w[i]);
        i += 1;
    }
}

const fn sha512_internal(h: &mut [u64; 8], msg: &[u8]) {
    let mut w = [0; 16];

    let mut i = 0;
    while 128 * i + 127 < msg.len() {
        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut hh = h[7];

        let mut ii = 0;
        while ii < 16 {
            w[ii] = load_bigendian(msg, 128 * i + ii * 8);
            ii += 1;
        }

        let mut t = 0;
        while t < 16 {
            let t1 = hh
                .wrapping_add(large_sigma1(e))
                .wrapping_add(ch(e, f, g))
                .wrapping_add(K[t])
                .wrapping_add(w[t]);
            let t2 = large_sigma0(a)
                .wrapping_add(maj(a, b, c));

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);

            t += 1;
        }
        update_w(&mut w);
        while t < 32 {
            let t1 = hh
                .wrapping_add(large_sigma1(e))
                .wrapping_add(ch(e, f, g))
                .wrapping_add(K[t])
                .wrapping_add(w[t - 16]);
            let t2 = large_sigma0(a)
                .wrapping_add(maj(a, b, c));

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);

            t += 1;
        }
        update_w(&mut w);
        while t < 48 {
            let t1 = hh
                .wrapping_add(large_sigma1(e))
                .wrapping_add(ch(e, f, g))
                .wrapping_add(K[t])
                .wrapping_add(w[t - 32]);
            let t2 = large_sigma0(a)
                .wrapping_add(maj(a, b, c));

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);

            t += 1;
        }
        update_w(&mut w);
        while t < 64 {
            let t1 = hh
                .wrapping_add(large_sigma1(e))
                .wrapping_add(ch(e, f, g))
                .wrapping_add(K[t])
                .wrapping_add(w[t - 48]);
            let t2 = large_sigma0(a)
                .wrapping_add(maj(a, b, c));

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);

            t += 1;
        }
        update_w(&mut w);
        while t < 80 {
            let t1 = hh
                .wrapping_add(large_sigma1(e))
                .wrapping_add(ch(e, f, g))
                .wrapping_add(K[t])
                .wrapping_add(w[t - 64]);
            let t2 = large_sigma0(a)
                .wrapping_add(maj(a, b, c));

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);

            t += 1;
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);

        i += 1;
    }
}

pub const fn sha512(msg: &[u8]) -> [u8; 64] {
    let mut h = H0;
    let mut padding = [0; 256];

    let msg_len = msg.len();
    let remain = msg_len & 127;

    let (data, pad) = msg.split_at(msg_len - remain);

    {
        let (tmp, tmp2) = padding.split_at_mut(pad.len());
        tmp.copy_from_slice(pad);
        tmp2[0] = 0x80;
    }

    let pad_slice;
    if remain > 111 {
        // bigendianで格納
        // usizeは64bitしかないのと、128bit長さのファイルは現実的に扱えないので8bytesのみ処理
        let mut i = 0;
        while i < 8 {
            padding[255 - i] = (msg_len << 3 >> (8 * i)) as u8;
            i += 1;
        }

        let (tmp, _) = padding.split_at(256);
        pad_slice = tmp;
    } else {
        // bigendianで格納
        let mut i = 0;
        while i < 8 {
            padding[127 - i] = (msg_len << 3 >> (8 * i)) as u8;
            i += 1;
        }

        let (tmp, _) = padding.split_at(128);
        pad_slice = tmp;
    }

    sha512_internal(&mut h, data);
    sha512_internal(&mut h, pad_slice);

    let mut g = [0; 64];
    let mut i = 0;
    while i < 8 {
        let v = h[i];
        // bigendianで格納
        g[8 * i + 7] = v as u8;
        g[8 * i + 6] = (v >> 8) as u8;
        g[8 * i + 5] = (v >> 16) as u8;
        g[8 * i + 4] = (v >> 24) as u8;
        g[8 * i + 3] = (v >> 32) as u8;
        g[8 * i + 2] = (v >> 40) as u8;
        g[8 * i + 1] = (v >> 48) as u8;
        g[8 * i] = (v >> 56) as u8;
        i += 1;
    }

    g
}

#[cfg(test)]
mod tests {
    use crate::sha512::sha512;

    #[test]
    fn test0() {
        // 56bytes未満の場合
        let res1 = [
            0x87, 0x56, 0x00, 0xa9, 0x82, 0x7c, 0xbd, 0x87,
            0x16, 0xb6, 0x25, 0x59, 0x5e, 0x52, 0xaf, 0x76,
            0x79, 0xdc, 0x6b, 0x66, 0x73, 0x17, 0x23, 0x0e,
            0x3a, 0x4f, 0x2c, 0x8c, 0x18, 0xa7, 0xb0, 0x78,
            0x47, 0x34, 0x86, 0x90, 0xbf, 0x75, 0xe3, 0xd6,
            0xd4, 0xb3, 0x4e, 0x7f, 0xbc, 0x3d, 0xc4, 0x4c,
            0xe3, 0x5d, 0xdb, 0xc8, 0x71, 0x31, 0xb1, 0xa6,
            0xfc, 0x2d, 0x5a, 0xef, 0xbb, 0xfc, 0x54, 0xed,
        ];
        let mut tmp = [0; 30];
        for i in 0..tmp.len() {
            tmp[i] = (i * 13) as u8;
        }
        assert_eq!(sha512(&tmp), res1);
    }

    #[test]
    fn test1() {
        let res1 = [
            0x1c, 0x27, 0x56, 0xb9, 0x0b, 0x2b, 0x19, 0x9b,
            0xc8, 0x4b, 0x6f, 0xb6, 0xd9, 0xc1, 0x88, 0x96,
            0x42, 0x38, 0x92, 0xae, 0xa6, 0xd0, 0x5f, 0x4b,
            0x5c, 0x2f, 0x03, 0x64, 0x11, 0x67, 0x45, 0xd5,
            0x73, 0x40, 0xc3, 0x3e, 0xe3, 0x28, 0xe2, 0x87,
            0x11, 0x62, 0x29, 0x25, 0x13, 0x17, 0xa7, 0x49,
            0xdf, 0xa3, 0xd8, 0x64, 0x3f, 0xbe, 0xa8, 0x9b,
            0x96, 0x7c, 0xc7, 0x39, 0x12, 0x97, 0x87, 0x70,
        ];
        let mut tmp = [0; 128];
        for i in 0..tmp.len() {
            tmp[i] = (i * 13) as u8;
        }
        assert_eq!(sha512(&tmp), res1);
    }

    #[test]
    fn test2() {
        let res1 = [
            0x54, 0x20, 0xdc, 0xad, 0xae, 0x3c, 0x62, 0xa0,
            0x90, 0xc4, 0x1b, 0xb4, 0x14, 0x8f, 0xb0, 0x63,
            0xed, 0x2c, 0x3c, 0xe2, 0xc9, 0x17, 0xac, 0x48,
            0xf8, 0x85, 0xfc, 0x85, 0xfd, 0x90, 0x62, 0x31,
            0x76, 0x1f, 0xf5, 0x1f, 0xde, 0xd0, 0x10, 0x61,
            0x39, 0xfe, 0x27, 0x27, 0x84, 0xf8, 0x42, 0x81,
            0x20, 0x81, 0x45, 0xee, 0xd8, 0x52, 0x1c, 0x5f,
            0x0b, 0xcd, 0x65, 0x23, 0x00, 0x44, 0xa1, 0x36,
        ];
        let mut tmp = [0; 253];
        for i in 0..tmp.len() {
            tmp[i] = (i * 13) as u8;
        }
        assert_eq!(sha512(&tmp), res1);
    }

    #[test]
    fn test3() {
        let res1 = [
            0xa7, 0x04, 0x63, 0xfd, 0x74, 0x05, 0x34, 0x2c,
            0x2b, 0x75, 0xe7, 0xba, 0x80, 0x4a, 0x08, 0x86,
            0xf6, 0xcb, 0x67, 0xf6, 0x61, 0xf7, 0x60, 0xa3,
            0x84, 0xad, 0x47, 0xcb, 0xd5, 0x78, 0xde, 0xf7,
            0xf9, 0xa8, 0x91, 0x61, 0x7a, 0xa1, 0xc3, 0xaf,
            0xd7, 0xce, 0x1f, 0x60, 0x67, 0xf1, 0x69, 0x4b,
            0x69, 0x18, 0x66, 0xf2, 0xff, 0x6e, 0x70, 0x93,
            0x0c, 0x31, 0x6e, 0xb3, 0xbc, 0x60, 0xf1, 0x66,
        ];
        let mut tmp = [0; 192];
        for i in 0..tmp.len() {
            tmp[i] = (i * 13) as u8;
        }
        assert_eq!(sha512(&tmp), res1);
    }

    #[test]
    fn test4() {
        let res1 = [
            0xcf, 0x83, 0xe1, 0x35, 0x7e, 0xef, 0xb8, 0xbd,
            0xf1, 0x54, 0x28, 0x50, 0xd6, 0x6d, 0x80, 0x07,
            0xd6, 0x20, 0xe4, 0x05, 0x0b, 0x57, 0x15, 0xdc,
            0x83, 0xf4, 0xa9, 0x21, 0xd3, 0x6c, 0xe9, 0xce,
            0x47, 0xd0, 0xd1, 0x3c, 0x5d, 0x85, 0xf2, 0xb0,
            0xff, 0x83, 0x18, 0xd2, 0x87, 0x7e, 0xec, 0x2f,
            0x63, 0xb9, 0x31, 0xbd, 0x47, 0x41, 0x7a, 0x81,
            0xa5, 0x38, 0x32, 0x7a, 0xf9, 0x27, 0xda, 0x3e,
        ];
        assert_eq!(sha512(b""), res1);
    }

    #[test]
    fn test5() {
        let res1 = [
            0xa2, 0x51, 0x7e, 0x34, 0x8f, 0x90, 0xc9, 0x4a,
            0xea, 0xb0, 0x42, 0xe7, 0x53, 0x40, 0xa4, 0x4a,
            0xc8, 0xd3, 0xc2, 0x36, 0xf3, 0x07, 0xc5, 0x32,
            0x8c, 0xf1, 0x65, 0x18, 0x7a, 0xe5, 0x1d, 0x1c,
            0x74, 0x07, 0x00, 0x18, 0xcd, 0xf4, 0x8c, 0x08,
            0x62, 0x68, 0xfa, 0xcc, 0x0f, 0x6a, 0x1c, 0x58,
            0xfe, 0xf0, 0xa6, 0x4c, 0x78, 0x0c, 0x9d, 0xee,
            0xf3, 0xa9, 0xe7, 0x01, 0x6b, 0xf3, 0x7c, 0xed,
        ];
        let mut tmp = [0; 465];
        for i in 0..tmp.len() {
            tmp[i] = (i * 13) as u8;
        }
        assert_eq!(sha512(&tmp), res1);
    }
}
