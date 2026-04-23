const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
];

#[inline]
const fn load_bigendian(data: &[u8], offset: usize) -> u32 {
    let v1 = data[0 + offset] as u32;
    let v2 = data[1 + offset] as u32;
    let v3 = data[2 + offset] as u32;
    let v4 = data[3 + offset] as u32;
    v1 << 24 | v2 << 16 | v3 << 8 | v4
}

#[inline]
const fn ch(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ ((!x) & z)
}

#[inline]
const fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (x & z) ^ (y & z)
}

#[inline]
const fn large_sigma0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

#[inline]
const fn large_sigma1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

#[inline]
const fn small_sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

#[inline]
const fn small_sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

#[inline]
const fn update_w(w: &mut [u32; 16]) {
    let mut i = 0;
    while i < 16 {
        w[i] = small_sigma1(w[(i + 14) & 0xf])
            .wrapping_add(w[(i + 9) & 0xf])
            .wrapping_add(small_sigma0(w[(i + 1) & 0xf]))
            .wrapping_add(w[i]);
        i += 1;
    }
}

const fn sha256_internal(h: &mut [u32; 8], msg: &[u8]) {
    let mut w = [0; 16];

    let mut i = 0;
    while 64 * i + 63 < msg.len() {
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
            w[ii] = load_bigendian(msg, 64 * i + ii * 4);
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

pub const fn sha256(msg: &[u8]) -> [u8; 32] {
    let mut h = H0;
    let mut padding = [0; 128];

    let msg_len = msg.len();
    let remain = msg_len & 63;

    let (data, pad) = msg.split_at(msg_len - remain);

    {
        let (tmp, tmp2) = padding.split_at_mut(pad.len());
        tmp.copy_from_slice(pad);
        tmp2[0] = 0x80;
    }

    let pad_slice;
    if remain > 55 {
        // bigendianで格納
        let mut i = 0;
        while i < 8 {
            padding[127 - i] = (msg_len << 3 >> (8 * i)) as u8;
            i += 1;
        }

        let (tmp, _) = padding.split_at(128);
        pad_slice = tmp;
    } else {
        // bigendianで格納
        let mut i = 0;
        while i < 8 {
            padding[63 - i] = (msg_len << 3 >> (8 * i)) as u8;
            i += 1;
        }

        let (tmp, _) = padding.split_at(64);
        pad_slice = tmp;
    }

    sha256_internal(&mut h, data);
    sha256_internal(&mut h, pad_slice);

    let mut g = [0; 32];
    let mut i = 0;
    while i < 8 {
        let v = h[i];
        // bigendianで格納
        g[4 * i + 3] = v as u8;
        g[4 * i + 2] = (v >> 8) as u8;
        g[4 * i + 1] = (v >> 16) as u8;
        g[4 * i] = (v >> 24) as u8;
        i += 1;
    }

    g
}

#[cfg(test)]
mod tests {
    use crate::sha256::sha256;

    #[test]
    fn test0() {
        // 56bytes未満の場合
        let res1 = [
            0x23, 0x78, 0xd3, 0x14, 0xa9, 0x8e, 0x23, 0x94,
            0xfe, 0xc9, 0x7b, 0x78, 0x0a, 0xa5, 0x87, 0x04,
            0xa6, 0x67, 0xb7, 0xdb, 0xa1, 0x76, 0x94, 0x73,
            0xc4, 0x94, 0xf4, 0xab, 0x3f, 0x67, 0xe2, 0x36
        ];
        assert_eq!(sha256(b"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz"), res1);
    }

    #[test]
    fn test1() {
        // 56bytes以上64bytes未満の場合
        let res1 = [
            0x69, 0x0c, 0x19, 0x71, 0x64, 0xb3, 0xba, 0xfc,
            0x3a, 0x2b, 0x94, 0x83, 0x4a, 0x96, 0x07, 0xed,
            0xbe, 0xc7, 0xb3, 0x2b, 0xb7, 0x7e, 0x33, 0xc1,
            0x15, 0xf7, 0xa3, 0xe0, 0x3f, 0xbc, 0x90, 0xa7
        ];
        assert_eq!(sha256(b"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdef"), res1);
    }

    #[test]
    fn test2() {
        // 64bytes以上かつ余りが56bytes未満の場合
        let res1 = [
            0x92, 0x90, 0x1c, 0x85, 0x82, 0xe3, 0x1c, 0x05,
            0x69, 0xb5, 0x36, 0x26, 0x9c, 0xe2, 0x2c, 0xc8,
            0x30, 0x8b, 0xa4, 0x17, 0xab, 0x36, 0xc1, 0xbb,
            0xaf, 0x08, 0x4f, 0xf5, 0x8b, 0x18, 0xdc, 0x6a
        ];
        assert_eq!(sha256(b"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmn"), res1);
    }

    #[test]
    fn test3() {
        // 64bytes以上かつ余りが56bytes以上の場合
        let res1 = [
            0xc9, 0x50, 0x33, 0xf1, 0x9b, 0x1c, 0x59, 0x1f,
            0x37, 0x64, 0x6f, 0xcb, 0x2a, 0x45, 0xa8, 0x4e,
            0x7a, 0xff, 0x57, 0xc9, 0x42, 0xaf, 0x89, 0x04,
            0x2a, 0x0c, 0x6f, 0x28, 0xfc, 0x1b, 0x95, 0x6c
        ];
        assert_eq!(sha256(b"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcde"), res1);
    }

    #[test]
    fn test4() {
        let res1 = [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
            0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
            0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
            0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
        ];
        assert_eq!(sha256(b""), res1);
    }

    #[test]
    fn test5() {
        let res1 = [
            0xb9, 0xfd, 0x8c, 0x5e, 0xe4, 0x75, 0x11, 0xdf,
            0x49, 0x36, 0x15, 0xa7, 0x77, 0x99, 0xbb, 0x06,
            0xbd, 0x56, 0xe6, 0xe1, 0x31, 0x75, 0x64, 0x16,
            0xc5, 0x7b, 0x37, 0x8a, 0xaa, 0x42, 0x3b, 0x29
        ];
        let mut tmp = [0; 465];
        for i in 0..tmp.len() {
            tmp[i] = (i * 13) as u8;
        }
        assert_eq!(sha256(&tmp), res1);
    }
}
