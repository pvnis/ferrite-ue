//! Small dense complex matrices for MIMO reception: up to four layers or
//! receive antennas, stored in fixed `4 × 4` arrays (no allocation per RE)
//! with the used dimension passed alongside.

use num_complex::Complex32;

/// The largest number of layers / antennas the helpers handle.
pub const MAX_DIM: usize = 4;

/// A square complex matrix of dimension `n ≤ MAX_DIM` in the top-left
/// corner of a `MAX_DIM × MAX_DIM` array (row major).
pub type Mat = [[Complex32; MAX_DIM]; MAX_DIM];

const ZERO: Complex32 = Complex32::new(0.0, 0.0);
const ONE: Complex32 = Complex32::new(1.0, 0.0);

/// The zero matrix.
pub fn zeros() -> Mat {
    [[ZERO; MAX_DIM]; MAX_DIM]
}

/// Invert the leading `n × n` block of `m` by Gauss–Jordan elimination with
/// partial pivoting. `None` when `n` is 0 or above [`MAX_DIM`], or the block
/// is (numerically) singular.
pub fn inverse(m: &Mat, n: usize) -> Option<Mat> {
    if n == 0 || n > MAX_DIM {
        return None;
    }
    let scale = (0..n)
        .flat_map(|i| (0..n).map(move |j| (i, j)))
        .map(|(i, j)| m[i][j].norm_sqr())
        .fold(0.0f32, f32::max);
    if scale <= 0.0 {
        return None;
    }
    let mut a = *m;
    let mut inv = zeros();
    for (i, row) in inv.iter_mut().enumerate().take(n) {
        row[i] = ONE;
    }
    for col in 0..n {
        let pivot =
            (col..n).max_by(|&x, &y| a[x][col].norm_sqr().total_cmp(&a[y][col].norm_sqr()))?;
        if a[pivot][col].norm_sqr() < scale * 1e-12 {
            return None;
        }
        a.swap(col, pivot);
        inv.swap(col, pivot);
        let d = ONE / a[col][col];
        for j in 0..n {
            a[col][j] *= d;
            inv[col][j] *= d;
        }
        for r in (0..n).filter(|&r| r != col) {
            let f = a[r][col];
            if f == ZERO {
                continue;
            }
            for j in 0..n {
                let (ac, ic) = (a[col][j], inv[col][j]);
                a[r][j] -= f * ac;
                inv[r][j] -= f * ic;
            }
        }
    }
    Some(inv)
}

/// Per-layer post-MMSE SINR of the `n_ant × n_lay` channel `g(a, l)` at
/// noise variance `noise` (unit-power layers): `1 / [(I + GᴴG/σ²)⁻¹]_ll − 1`.
/// `None` if the matrix cannot be inverted.
pub fn mmse_sinrs(
    g: impl Fn(usize, usize) -> Complex32,
    n_ant: usize,
    n_lay: usize,
    noise: f32,
) -> Option<[f32; MAX_DIM]> {
    let mut m = zeros();
    for l in 0..n_lay {
        for k in 0..n_lay {
            m[l][k] = (0..n_ant)
                .map(|a| g(a, l).conj() * g(a, k))
                .sum::<Complex32>()
                / noise;
        }
        m[l][l] += ONE;
    }
    let inv = inverse(&m, n_lay)?;
    let mut out = [0.0f32; MAX_DIM];
    for (l, o) in out.iter_mut().enumerate().take(n_lay) {
        *o = (1.0 / inv[l][l].re.max(1e-9) - 1.0).max(0.0);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(re: f32, im: f32) -> Complex32 {
        Complex32::new(re, im)
    }

    fn mul(a: &Mat, b: &Mat, n: usize) -> Mat {
        let mut out = zeros();
        for i in 0..n {
            for j in 0..n {
                out[i][j] = (0..n).map(|k| a[i][k] * b[k][j]).sum();
            }
        }
        out
    }

    #[test]
    fn inverse_of_every_size() {
        // A well-conditioned matrix with a zero in the first pivot position
        // (needs a row swap) and complex entries.
        let mut m = zeros();
        let vals = [
            [c(0.0, 0.0), c(2.0, 1.0), c(0.5, -1.0), c(1.0, 0.0)],
            [c(1.0, 1.0), c(0.0, 1.0), c(3.0, 0.0), c(-1.0, 2.0)],
            [c(2.0, 0.0), c(1.0, -1.0), c(1.0, 1.0), c(0.0, 0.5)],
            [c(-1.0, 0.5), c(0.5, 0.5), c(0.0, -2.0), c(4.0, 0.0)],
        ];
        for (row, v) in m.iter_mut().zip(vals) {
            *row = v;
        }
        for n in 1..=4 {
            let mut a = m;
            if n == 1 {
                a[0][0] = c(2.0, -1.0);
            }
            let inv = inverse(&a, n).unwrap();
            let p = mul(&a, &inv, n);
            for (i, row) in p.iter().enumerate().take(n) {
                for (j, x) in row.iter().enumerate().take(n) {
                    let want = if i == j { 1.0 } else { 0.0 };
                    assert!((x - c(want, 0.0)).norm() < 1e-4, "n {n} ({i},{j}): {x}");
                }
            }
        }
        // Singular: two equal rows.
        let mut s = m;
        s[1] = s[0];
        assert!(inverse(&s, 4).is_none());
        assert!(inverse(&m, 0).is_none());
        assert!(inverse(&m, 5).is_none());
    }

    /// An orthogonal channel: every layer gets its own antenna's SNR.
    #[test]
    fn mmse_sinr_of_an_orthogonal_channel() {
        let gains = [4.0f32, 2.0, 1.0, 0.5];
        let s = mmse_sinrs(
            |a, l| {
                if a == l {
                    c(gains[l].sqrt(), 0.0)
                } else {
                    c(0.0, 0.0)
                }
            },
            4,
            4,
            0.1,
        )
        .unwrap();
        for (got, g) in s.iter().zip(gains) {
            assert!((got - g / 0.1).abs() < 1e-2 * g / 0.1, "{s:?}");
        }
    }
}
