// Resampling kernel tests: the edge cases (odd sizes, one-pixel planes,
// exotic ratios) where an off-by-one would read past the buffer. Split out of
// reject_tests.rs to keep both files under the 400-line target.

#[cfg(test)]
mod upsample_units {
    use crate::jpeg::decode::upsample::{crop, upsample};


    #[test]
    fn crop_takes_the_leftmost_columns() {
        // 3-pixel-wide rows padded to 4
        let plane: Vec<u8> = vec![1, 2, 3, 9, 4, 5, 6, 9];
        assert_eq!(crop(&plane, 4, 3, 2), vec![1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn zero_sampling_factors_are_refused() {
        assert!(upsample(&[0u8; 16], 4, 4, 0, 1, 1, 1, 4, 4).is_none());
        assert!(upsample(&[0u8; 16], 4, 4, 1, 0, 1, 1, 4, 4).is_none());
    }

    #[test]
    fn h2v2_doubles_a_plane() {
        // 2x2 plane → 4x4 output; a constant plane must stay constant
        let plane: Vec<u8> = vec![50u8; 4];
        let out: Vec<u8> = upsample(&plane, 2, 2, 1, 1, 2, 2, 4, 4).expect("h2v2");
        assert_eq!(out.len(), 16);
        assert!(out.iter().all(|&v| v == 50), "a flat plane must resample flat, got {out:?}");
    }

    #[test]
    fn h2v2_handles_an_odd_output_width() {
        // w=3 exercises the `i*2+1 < w` guard on the last column
        let plane: Vec<u8> = vec![10u8; 4];
        let out: Vec<u8> = upsample(&plane, 2, 2, 1, 1, 2, 2, 3, 4).expect("h2v2 odd");
        assert_eq!(out.len(), 12);
        assert!(out.iter().all(|&v| v == 10));
    }

    #[test]
    fn h2v2_handles_an_odd_output_height() {
        // oh=3 takes the dy=0 branch on the final row
        let plane: Vec<u8> = vec![20u8; 4];
        let out: Vec<u8> = upsample(&plane, 2, 2, 1, 1, 2, 2, 4, 3).expect("h2v2 odd h");
        assert_eq!(out.len(), 12);
        assert!(out.iter().all(|&v| v == 20));
    }

    #[test]
    fn h2v1_doubles_width_only() {
        let plane: Vec<u8> = vec![80u8; 4];
        let out: Vec<u8> = upsample(&plane, 2, 2, 1, 1, 2, 1, 4, 2).expect("h2v1");
        assert_eq!(out.len(), 8);
        assert!(out.iter().all(|&v| v == 80));
    }

    #[test]
    fn h2v1_handles_a_one_pixel_wide_plane() {
        // pw=1 makes every `min(pw - 1)` clamp hit the same byte
        let plane: Vec<u8> = vec![33u8; 1];
        let out: Vec<u8> = upsample(&plane, 1, 1, 1, 1, 2, 1, 2, 1).expect("h2v1 narrow");
        assert_eq!(out, vec![33, 33]);
    }

    #[test]
    fn h2v1_handles_an_odd_width() {
        let plane: Vec<u8> = vec![60u8; 3];
        let out: Vec<u8> = upsample(&plane, 3, 1, 1, 1, 2, 1, 5, 1).expect("h2v1 odd");
        assert_eq!(out.len(), 5);
        assert!(out.iter().all(|&v| v == 60));
    }

    #[test]
    fn plain_kernel_replicates_for_exotic_ratios() {
        // 4:1 horizontal, 1:1 vertical — neither fancy kernel applies
        let plane: Vec<u8> = vec![1, 2, 3, 4];
        let out: Vec<u8> = upsample(&plane, 4, 1, 1, 1, 4, 1, 16, 1).expect("plain");
        assert_eq!(out.len(), 16);
        // nearest neighbour: each source pixel repeated four times
        assert_eq!(out, vec![1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4]);
    }

    #[test]
    fn plain_kernel_handles_vertical_replication() {
        // 1:2 vertical
        let plane: Vec<u8> = vec![7, 8];
        let out: Vec<u8> = upsample(&plane, 2, 1, 1, 1, 1, 2, 2, 2).expect("plain vertical");
        assert_eq!(out.len(), 4);
        assert_eq!(out, vec![7, 8, 7, 8], "rows repeat, columns stay");
    }
}
