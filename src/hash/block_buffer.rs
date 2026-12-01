//! Block buffering and Merkle-Damgard padding shared by MD5, RIPEMD and SHA.
//! The caller supplies compression and the encoded length, keeping each
//! algorithm's byte order, counter width and chaining value explicit.

pub(super) fn update<const N: usize>(
    block: &mut [u8; N],
    pos: &mut usize,
    mut data: &[u8],
    mut compress: impl FnMut(&[u8; N]),
) {
    while !data.is_empty() {
        let take = (N - *pos).min(data.len());
        block[*pos..*pos + take].copy_from_slice(&data[..take]);
        *pos += take;
        data = &data[take..];
        if *pos == N {
            compress(block);
            *block = [0; N];
            *pos = 0;
        }
    }
}

pub(super) fn pad<const N: usize>(
    block: &mut [u8; N],
    pos: &mut usize,
    length: &[u8],
    mut compress: impl FnMut(&[u8; N]),
) {
    let offset = N - length.len();
    block[*pos] = 0x80;
    *pos += 1;
    if *pos > offset {
        block[*pos..].fill(0);
        compress(block);
        *block = [0; N];
        *pos = 0;
    }
    block[*pos..offset].fill(0);
    block[offset..].copy_from_slice(length);
    compress(block);
}

pub(super) fn zeroize<T: crate::ct::Zeroable, L: crate::ct::Zeroable>(
    state: &mut [T],
    block: &mut [u8],
    pos: &mut usize,
    bit_len: &mut L,
) {
    crate::ct::zeroize_slice(state);
    crate::ct::zeroize_slice(block);
    *pos = 0;
    *bit_len = L::ZERO;
}
