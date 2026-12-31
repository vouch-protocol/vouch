//! The Fourier transform for `sonic.rs`, at powers of two.
//!
//! A sound is a list of numbers over time. The Fourier transform turns it into
//! a list over pitch: how much of each pitch the sound holds. The mark in
//! `sonic.rs` needs it twice: to hear how loud a sound is near a pitch, and to
//! find where the opening sweep of a mark starts.
//!
//! This is the plain textbook method (radix 2, Cooley and Tukey), written here
//! so the core needs no outside package. It works in 64-bit numbers inside and
//! takes lengths that are a power of two only. Any other length is refused.

#[allow(unused_imports)]
use crate::prelude::*;

/// The fixed numbers for one length: the turning factors and the order the
/// input is read in. Made once, used for every transform of that length.
pub(crate) struct Plan {
    n: usize,
    /// cos and sin of 2 pi k / n, for k below n / 2.
    cos: Vec<f64>,
    sin: Vec<f64>,
    /// The bit-reversed position of each index.
    reversed: Vec<usize>,
}

impl Plan {
    /// The plan for `n` numbers. None when `n` is not a power of two.
    pub(crate) fn new(n: usize) -> Option<Plan> {
        if n == 0 || !n.is_power_of_two() {
            return None;
        }
        let bits = n.trailing_zeros();
        let half = n / 2;
        let mut cos = Vec::with_capacity(half);
        let mut sin = Vec::with_capacity(half);
        for k in 0..half {
            let angle = 2.0 * core::f64::consts::PI * k as f64 / n as f64;
            // Exact, not the system's, so every machine gets the same plan.
            cos.push(crate::steady_math::cos(angle));
            sin.push(crate::steady_math::sin(angle));
        }
        let reversed = (0..n)
            .map(|i| {
                if bits == 0 {
                    0
                } else {
                    i.reverse_bits() >> (usize::BITS - bits)
                }
            })
            .collect();
        Some(Plan {
            n,
            cos,
            sin,
            reversed,
        })
    }

    /// How many numbers this plan transforms.
    pub(crate) fn len(&self) -> usize {
        self.n
    }

    /// The forward transform, in place: X[k] = sum of x[j] e^(-2 pi i j k / n).
    /// False, and nothing changed, when the lists are not `n` long.
    pub(crate) fn forward(&self, re: &mut [f64], im: &mut [f64]) -> bool {
        self.run(re, im, -1.0)
    }

    /// The inverse transform, in place, not divided by n:
    /// x[j] = sum of X[k] e^(+2 pi i j k / n).
    pub(crate) fn inverse(&self, re: &mut [f64], im: &mut [f64]) -> bool {
        self.run(re, im, 1.0)
    }

    fn run(&self, re: &mut [f64], im: &mut [f64], sign: f64) -> bool {
        let n = self.n;
        if re.len() != n || im.len() != n {
            return false;
        }
        for i in 0..n {
            let j = self.reversed[i];
            if j > i {
                re.swap(i, j);
                im.swap(i, j);
            }
        }
        let mut size = 2;
        while size <= n {
            let half = size / 2;
            let step = n / size;
            let mut start = 0;
            while start < n {
                for j in 0..half {
                    let wr = self.cos[j * step];
                    let wi = sign * self.sin[j * step];
                    let a = start + j;
                    let b = a + half;
                    let tr = re[b] * wr - im[b] * wi;
                    let ti = re[b] * wi + im[b] * wr;
                    re[b] = re[a] - tr;
                    im[b] = im[a] - ti;
                    re[a] += tr;
                    im[a] += ti;
                }
                start += size;
            }
            size *= 2;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The slow direct sum, the definition itself.
    fn direct(re: &[f64], im: &[f64], sign: f64) -> (Vec<f64>, Vec<f64>) {
        let n = re.len();
        let mut out_re = vec![0.0; n];
        let mut out_im = vec![0.0; n];
        for k in 0..n {
            for j in 0..n {
                let angle = sign * 2.0 * core::f64::consts::PI * ((j * k) % n) as f64 / n as f64;
                let (s, c) = angle.sin_cos();
                out_re[k] += re[j] * c - im[j] * s;
                out_im[k] += re[j] * s + im[j] * c;
            }
        }
        (out_re, out_im)
    }

    /// A small repeatable stream of numbers between -1 and 1.
    fn numbers(seed: u64, n: usize) -> Vec<f64> {
        let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 11) as f64 / (1u64 << 53) as f64 * 2.0 - 1.0
            })
            .collect()
    }

    #[test]
    fn only_powers_of_two() {
        for n in [0usize, 3, 5, 6, 7, 12, 100, 1000, 2047, 2049] {
            assert!(Plan::new(n).is_none(), "{n}");
        }
        for bits in 0..20 {
            assert_eq!(Plan::new(1 << bits).unwrap().len(), 1 << bits);
        }
    }

    #[test]
    fn a_wrong_length_changes_nothing() {
        let plan = Plan::new(8).unwrap();
        let mut re = vec![1.0; 4];
        let mut im = vec![0.0; 4];
        assert!(!plan.forward(&mut re, &mut im));
        assert_eq!(re, vec![1.0; 4]);
        let mut re = vec![1.0; 8];
        let mut im = vec![0.0; 7];
        assert!(!plan.inverse(&mut re, &mut im));
        assert_eq!(re, vec![1.0; 8]);
    }

    #[test]
    fn matches_the_direct_sum() {
        for bits in 0..=9 {
            let n = 1usize << bits;
            for seed in 0..4u64 {
                let re0 = numbers(seed * 31 + bits as u64, n);
                let im0 = numbers(seed * 37 + 1000 + bits as u64, n);
                for sign in [-1.0, 1.0] {
                    let (want_re, want_im) = direct(&re0, &im0, sign);
                    let (mut re, mut im) = (re0.clone(), im0.clone());
                    let plan = Plan::new(n).unwrap();
                    if sign < 0.0 {
                        assert!(plan.forward(&mut re, &mut im));
                    } else {
                        assert!(plan.inverse(&mut re, &mut im));
                    }
                    for k in 0..n {
                        assert!((re[k] - want_re[k]).abs() < 1e-9, "n={n} k={k}");
                        assert!((im[k] - want_im[k]).abs() < 1e-9, "n={n} k={k}");
                    }
                }
            }
        }
    }

    #[test]
    fn there_and_back_gives_n_times_the_input() {
        for bits in [10usize, 14, 18] {
            let n = 1usize << bits;
            let plan = Plan::new(n).unwrap();
            let re0 = numbers(bits as u64, n);
            let im0 = numbers(bits as u64 + 99, n);
            let (mut re, mut im) = (re0.clone(), im0.clone());
            assert!(plan.forward(&mut re, &mut im));
            assert!(plan.inverse(&mut re, &mut im));
            for j in 0..n {
                assert!((re[j] / n as f64 - re0[j]).abs() < 1e-11, "n={n} j={j}");
                assert!((im[j] / n as f64 - im0[j]).abs() < 1e-11, "n={n} j={j}");
            }
        }
    }

    #[test]
    fn energy_is_kept() {
        // Parseval: the sum of squares before is the sum after, divided by n.
        let n = 1usize << 12;
        let plan = Plan::new(n).unwrap();
        let re0 = numbers(5, n);
        let before: f64 = re0.iter().map(|x| x * x).sum();
        let (mut re, mut im) = (re0, vec![0.0; n]);
        assert!(plan.forward(&mut re, &mut im));
        let after: f64 = re.iter().zip(&im).map(|(r, i)| r * r + i * i).sum::<f64>() / n as f64;
        assert!((before - after).abs() < 1e-8 * before);
    }

    #[test]
    fn a_pure_tone_lands_in_its_own_place() {
        let n = 1024usize;
        let plan = Plan::new(n).unwrap();
        let bin = 37usize;
        let mut re: Vec<f64> = (0..n)
            .map(|j| (2.0 * core::f64::consts::PI * (bin * j) as f64 / n as f64).cos())
            .collect();
        let mut im = vec![0.0; n];
        assert!(plan.forward(&mut re, &mut im));
        for k in 0..n {
            let size = (re[k] * re[k] + im[k] * im[k]).sqrt();
            if k == bin || k == n - bin {
                assert!((size - n as f64 / 2.0).abs() < 1e-8, "k={k}");
            } else {
                assert!(size < 1e-8, "k={k} {size}");
            }
        }
    }
}
