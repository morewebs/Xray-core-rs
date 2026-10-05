//! XHTTP tokenish padding, following pinned splithttp/xpadding.go.
use rand::Rng;

// RFC 7541 Appendix B, code lengths indexed by the input octet.
const HUFFMAN_BITS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

pub(super) fn huffman_length(input: &[u8]) -> usize {
    input
        .iter()
        .map(|byte| usize::from(HUFFMAN_BITS[usize::from(*byte)]))
        .sum::<usize>()
        .div_ceil(8)
}

pub(super) fn tokenish(target: usize) -> String {
    if target == 0 {
        return String::new();
    }
    const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let length = target.saturating_mul(5).div_ceil(4).max(1);
    let mut rng = rand::rngs::OsRng;
    let mut output: Vec<u8> = (0..length)
        .map(|_| BASE62[rng.gen_range(0..BASE62.len())])
        .collect();
    let mut append = b'X';
    for _ in 0..150 {
        let encoded = huffman_length(&output);
        if encoded.abs_diff(target) <= 2 {
            break;
        }
        if encoded < target {
            output.push(append);
            append = if append == b'X' { b'Z' } else { b'X' };
        } else if output.len() > 1 {
            output.pop();
        } else {
            break;
        }
    }
    String::from_utf8(output).expect("Base62 and X/Z are ASCII")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_huffman_lengths_and_tokenish_targets() {
        assert_eq!(huffman_length(b"www.example.com"), 12);
        assert_eq!(huffman_length(b"no-cache"), 6);
        for target in [0, 1, 2, 3, 5, 16, 100, 999, 1000, 4096] {
            for _ in 0..8 {
                let padding = tokenish(target);
                assert!(padding.bytes().all(|byte| byte.is_ascii_alphanumeric()));
                assert!(huffman_length(padding.as_bytes()).abs_diff(target) <= 2);
            }
        }
    }
}
