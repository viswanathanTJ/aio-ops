//! Fixed-size packed chunks: f32 little-endian, NaN = missing.

/// Raw samples per chunk.
pub const RAW_SLOTS: usize = 60;
/// Seconds between raw samples.
pub const RAW_STEP_S: i64 = 10;
/// Seconds covered by one raw chunk.
pub const CHUNK_S: i64 = 600;
/// Bytes per packed [`Agg`] (avg, min, max).
pub const AGG_BYTES: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChunkError {
    #[error("chunk has {got} bytes, expected {want}")]
    Length { got: usize, want: usize },
}

/// One rollup slot. NaN fields mean the slot has no data.
#[derive(Debug, Clone, Copy)]
pub struct Agg {
    pub avg: f32,
    pub min: f32,
    pub max: f32,
}

impl Agg {
    pub const MISSING: Agg = Agg {
        avg: f32::NAN,
        min: f32::NAN,
        max: f32::NAN,
    };
}

/// Packs 60 raw samples into 240 bytes.
pub fn pack_raw(v: &[f32; RAW_SLOTS]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

pub fn unpack_raw(b: &[u8]) -> Result<[f32; RAW_SLOTS], ChunkError> {
    let want = RAW_SLOTS * 4;
    if b.len() != want {
        return Err(ChunkError::Length { got: b.len(), want });
    }
    let mut out = [f32::NAN; RAW_SLOTS];
    for (o, c) in out.iter_mut().zip(b.as_chunks::<4>().0) {
        *o = f32::from_le_bytes(*c);
    }
    Ok(out)
}

pub fn pack_aggs(v: &[Agg]) -> Vec<u8> {
    v.iter()
        .flat_map(|a| [a.avg, a.min, a.max])
        .flat_map(f32::to_le_bytes)
        .collect()
}

pub fn unpack_aggs(b: &[u8], n: usize) -> Result<Vec<Agg>, ChunkError> {
    let want = n * AGG_BYTES;
    if b.len() != want {
        return Err(ChunkError::Length { got: b.len(), want });
    }
    let f = |c: &[u8]| f32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    Ok(b.as_chunks::<AGG_BYTES>()
        .0
        .iter()
        .map(|c| Agg {
            avg: f(&c[0..4]),
            min: f(&c[4..8]),
            max: f(&c[8..12]),
        })
        .collect())
}

/// Floors `ts` to the start of its 600 s chunk.
pub fn chunk_start(ts: i64) -> i64 {
    ts.div_euclid(CHUNK_S) * CHUNK_S
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_roundtrip_keeps_nan() {
        let mut v = [0.0f32; RAW_SLOTS];
        for (i, x) in v.iter_mut().enumerate() {
            *x = i as f32 * 1.5;
        }
        v[7] = f32::NAN;
        let b = pack_raw(&v);
        assert_eq!(b.len(), 240);
        let u = unpack_raw(&b).unwrap();
        assert!(u[7].is_nan());
        assert_eq!(u[8], 12.0);
        assert_eq!(u[59], 88.5);
    }

    #[test]
    fn aggs_roundtrip_1m_and_1h() {
        for n in [60usize, 24] {
            let v: Vec<Agg> = (0..n)
                .map(|i| {
                    if i == 3 {
                        Agg::MISSING
                    } else {
                        Agg {
                            avg: i as f32,
                            min: i as f32 - 1.0,
                            max: i as f32 + 1.0,
                        }
                    }
                })
                .collect();
            let b = pack_aggs(&v);
            assert_eq!(b.len(), n * 12);
            let u = unpack_aggs(&b, n).unwrap();
            assert_eq!(u.len(), n);
            assert!(u[3].avg.is_nan() && u[3].min.is_nan() && u[3].max.is_nan());
            assert_eq!((u[5].avg, u[5].min, u[5].max), (5.0, 4.0, 6.0));
        }
    }

    #[test]
    fn unpack_rejects_wrong_length() {
        assert_eq!(
            unpack_raw(&[0u8; 239]),
            Err(ChunkError::Length {
                got: 239,
                want: 240
            })
        );
        assert!(unpack_aggs(&[0u8; 719], 60).is_err());
        assert!(unpack_aggs(&[0u8; 720], 24).is_err());
    }

    #[test]
    fn chunk_start_floors_to_600() {
        assert_eq!(chunk_start(0), 0);
        assert_eq!(chunk_start(599), 0);
        assert_eq!(chunk_start(600), 600);
        assert_eq!(
            chunk_start(1_700_000_123),
            1_700_000_123 - 1_700_000_123 % 600
        );
    }
}
