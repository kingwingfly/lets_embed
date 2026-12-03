#![feature(portable_simd)]

use std::{
    io::{BufReader, Read, Seek},
    path::Path,
    simd::{StdFloat, f32x16, num::SimdFloat},
};

use anyhow::{anyhow, bail};
use fast_image_resize::{FilterType, PixelType, ResizeAlg, ResizeOptions, Resizer, images::Image};
use ort::{
    environment::Environment,
    ep, inputs,
    session::{Session, SessionOutputs},
    value::Tensor,
};
use tokenizers::{EncodeInput, PaddingParams, PaddingStrategy, Tokenizer, TruncationParams};

pub const EMBED_DIM: usize = 1152;

pub const TOEKN_DIM: usize = 64;

pub const IMAGE_CHANNEL: usize = 3;
pub const IMAGE_WIDTH: usize = 384;
pub const IMAGE_HEIGHT: usize = 384;

pub const MEAN: [f64; 3] = [0.5, 0.5, 0.5];
pub const STD: [f64; 3] = [0.5, 0.5, 0.5];

pub fn configure_tokenizer(tokenizer: &mut Tokenizer) -> anyhow::Result<()> {
    let mut truncation = tokenizer
        .get_truncation()
        .cloned()
        .unwrap_or_else(TruncationParams::default);
    truncation.max_length = TOEKN_DIM;
    truncation.stride = 0;
    tokenizer
        .with_truncation(Some(truncation))
        .map_err(|e| anyhow!("{e}"))?;

    let mut padding = tokenizer.get_padding().cloned().unwrap_or_else(|| {
        let mut params = PaddingParams::default();
        for candidate in ["<pad>", "[PAD]", "<eos>"] {
            if let Some(pad_id) = tokenizer.token_to_id(candidate) {
                params.pad_id = pad_id;
                params.pad_token = candidate.to_string();
                break;
            }
        }
        params
    });
    padding.strategy = PaddingStrategy::Fixed(TOEKN_DIM);
    padding.pad_to_multiple_of = None;
    tokenizer.with_padding(Some(padding));

    Ok(())
}

pub fn tokenizer(config: impl AsRef<Path>) -> anyhow::Result<Tokenizer> {
    let mut tokenizer = Tokenizer::from_file(config).map_err(|e| anyhow!("{e}"))?;
    configure_tokenizer(&mut tokenizer)?;
    Ok(tokenizer)
}

pub fn model(model_path: impl AsRef<Path>) -> ort::Result<Session> {
    let env = ort::init().build()?;
    model_with_env(&env, model_path)
}

pub fn model_with_env(env: &Environment, model_path: impl AsRef<Path>) -> ort::Result<Session> {
    let session = Session::builder(env)?
        .with_execution_providers([
            #[cfg(not(target_os = "macos"))]
            ep::CUDA::default().build(),
            #[cfg(target_os = "macos")]
            ep::WebGPU::default().build(),
        ])
        .unwrap()
        .commit_from_file(model_path)?;

    Ok(session)
}

fn encode_text_batch<'s>(
    tokenizer: &Tokenizer,
    batch_input: impl IntoIterator<Item = impl Into<EncodeInput<'s>> + Send + 's>,
) -> anyhow::Result<(usize, Vec<i64>)> {
    let inputs: Vec<EncodeInput<'s>> = batch_input.into_iter().map(Into::into).collect();
    let batch_size = inputs.len();
    if batch_size == 0 {
        bail!("empty batch")
    }

    let encodings = tokenizer
        .encode_batch(inputs, true)
        .map_err(|e| anyhow!("{e}"))?;
    if encodings.len() != batch_size {
        bail!(
            "tokenizer returned {} encodings for batch size {batch_size}",
            encodings.len()
        );
    }

    let mut input_ids = Vec::with_capacity(batch_size * TOEKN_DIM);
    for (idx, encoding) in encodings.iter().enumerate() {
        let ids = encoding.get_ids();
        if ids.len() != TOEKN_DIM {
            bail!(
                "tokenized sequence {idx} has length {}, expected {TOEKN_DIM}",
                ids.len()
            );
        }
        input_ids.extend(ids.iter().map(|&x| x as i64));
    }

    Ok((batch_size, input_ids))
}

pub fn infer_text<'s>(
    tokenizer: &Tokenizer,
    session: &mut Session,
    batch_input: impl IntoIterator<Item = impl Into<EncodeInput<'s>> + Send + 's>,
) -> anyhow::Result<Vec<Vec<f32>>>
where
{
    let (batch_size, input_ids) = encode_text_batch(tokenizer, batch_input)?;

    let output = session.run(inputs![
        "input_ids" => Tensor::from_array(([batch_size, TOEKN_DIM], input_ids))?,
    ])?;

    normalized_embeddings(&output, batch_size)
}

pub fn infer_vision(
    session: &mut Session,
    batch_input: Vec<Vec<f32>>,
) -> anyhow::Result<Vec<Vec<f32>>>
where
{
    if batch_input
        .iter()
        .any(|i| i.len() != IMAGE_CHANNEL * IMAGE_HEIGHT * IMAGE_WIDTH)
    {
        bail!("invalid input image size")
    }

    let batch_size = batch_input.len();
    let pixel_values = batch_input.into_iter().flatten().collect::<Vec<_>>();

    let output = session.run(inputs![
        "pixel_values" => Tensor::from_array(([batch_size, IMAGE_CHANNEL, IMAGE_HEIGHT, IMAGE_WIDTH], pixel_values))?,
    ])?;

    normalized_embeddings(&output, batch_size)
}

fn normalized_embeddings(
    output: &SessionOutputs<'_>,
    batch_size: usize,
) -> anyhow::Result<Vec<Vec<f32>>> {
    let rows = model_output::rows::<EMBED_DIM>("SigLIP2", output.get("pooler_output"), batch_size)?;
    Ok(rows
        .iter()
        .map(|chunk| {
            let mut chunk = chunk.to_vec();
            l2_normalize_inplace_simd(&mut chunk);
            chunk
        })
        .collect())
}

/// Returns normalized CHW (black padded if ratio not match).
pub fn convert_image<R: Read + Seek>(r: R) -> anyhow::Result<Vec<f32>> {
    let src_image = image::ImageReader::new(BufReader::new(r))
        .with_guessed_format()?
        .decode()?
        .to_rgb8();

    let mut dst_image = Image::new(IMAGE_WIDTH as u32, IMAGE_HEIGHT as u32, PixelType::U8x3);

    let mut resizer = Resizer::new();
    resizer.resize(
        &src_image,
        &mut dst_image,
        &ResizeOptions::new().resize_alg(ResizeAlg::Convolution(FilterType::Bilinear)),
    )?;

    let hwc = dst_image.buffer();

    let mut chw = vec![0.0f32; hwc.len()];
    const HW: usize = IMAGE_HEIGHT * IMAGE_WIDTH;
    for h in 0..IMAGE_HEIGHT {
        for w in 0..IMAGE_WIDTH {
            let src = (h * IMAGE_WIDTH + w) * 3;
            for c in 0..3usize {
                chw[c * HW + h * IMAGE_WIDTH + w] =
                    ((hwc[src + c] as f64 / 255.0 - MEAN[c]) / STD[c]) as f32;
            }
        }
    }

    Ok(chw)
}

#[cfg(test)]
fn l2_normalize_inplace(data: &mut [f32]) {
    let sum_sq: f32 = data.iter().map(|x| x * x).sum();
    let norm = sum_sq.sqrt().max(1e-12);
    let inv = 1.0 / norm;
    for x in data.iter_mut() {
        *x *= inv;
    }
}

fn l2_normalize_inplace_simd(data: &mut [f32]) {
    debug_assert!(data.len().is_multiple_of(16));

    let mut acc0 = f32x16::splat(0.0);
    let mut acc1 = f32x16::splat(0.0);
    let mut acc2 = f32x16::splat(0.0);
    let mut acc3 = f32x16::splat(0.0);
    let (chunks, remainder) = data.as_chunks::<64>(); // 4 * 16
    for c in chunks {
        let v0 = f32x16::from_slice(&c[0..16]);
        let v1 = f32x16::from_slice(&c[16..32]);
        let v2 = f32x16::from_slice(&c[32..48]);
        let v3 = f32x16::from_slice(&c[48..64]);
        acc0 = v0.mul_add(v0, acc0);
        acc1 = v1.mul_add(v1, acc1);
        acc2 = v2.mul_add(v2, acc2);
        acc3 = v3.mul_add(v3, acc3);
    }
    for c in remainder.as_chunks::<16>().0 {
        let v = f32x16::from_slice(c);
        acc0 = v.mul_add(v, acc0);
    }
    let sum_sq = (acc0 + acc1 + acc2 + acc3).reduce_sum();
    let inv = 1.0 / sum_sq.sqrt().max(1e-12);
    let inv_v = f32x16::splat(inv);

    for c in data.as_chunks_mut::<16>().0 {
        let v = f32x16::from_slice(c) * inv_v;
        c.copy_from_slice(v.as_array());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    const TEST_TOKENIZER_JSON: &str = r#"{
        "version": "1.0",
        "truncation": null,
        "padding": null,
        "added_tokens": [
            {"id": 0, "content": "<pad>", "single_word": false, "lstrip": false, "rstrip": false, "normalized": false, "special": true},
            {"id": 1, "content": "<eos>", "single_word": false, "lstrip": false, "rstrip": false, "normalized": false, "special": true},
            {"id": 2, "content": "<unk>", "single_word": false, "lstrip": false, "rstrip": false, "normalized": false, "special": true}
        ],
        "normalizer": null,
        "pre_tokenizer": {"type": "Whitespace"},
        "post_processor": {
            "type": "TemplateProcessing",
            "single": [
                {"Sequence": {"id": "A", "type_id": 0}},
                {"SpecialToken": {"id": "<eos>", "type_id": 0}}
            ],
            "pair": [
                {"Sequence": {"id": "A", "type_id": 0}},
                {"SpecialToken": {"id": "<eos>", "type_id": 0}},
                {"Sequence": {"id": "B", "type_id": 1}},
                {"SpecialToken": {"id": "<eos>", "type_id": 1}}
            ],
            "special_tokens": {
                "<eos>": {"id": "<eos>", "ids": [1], "tokens": ["<eos>"]}
            }
        },
        "decoder": null,
        "model": {
            "type": "WordLevel",
            "vocab": {
                "<pad>": 0,
                "<eos>": 1,
                "<unk>": 2,
                "word": 3,
                "hello": 4,
                "world": 5
            },
            "unk_token": "<unk>"
        }
    }"#;

    #[test]
    fn l2_normalize_inplace_simd_test() {
        let mut data1 = (0..128).map(|i| i as f32).collect::<Vec<_>>();
        let mut data2 = data1.clone();
        l2_normalize_inplace(&mut data1);
        l2_normalize_inplace_simd(&mut data2);
        assert_eq!(data1, data2);
        assert!((data1.into_iter().map(|i| i * i).sum::<f32>() - 1.0).abs() <= 1e-5);
        assert!((data2.into_iter().map(|i| i * i).sum::<f32>() - 1.0).abs() <= 1e-5);
    }

    #[test]
    fn configure_tokenizer_truncates_long_queries_pads_short_ones_and_keeps_eos() {
        let mut tok = Tokenizer::from_str(TEST_TOKENIZER_JSON).expect("parse synthetic tokenizer");
        configure_tokenizer(&mut tok).expect("configure tokenizer");

        assert_eq!(
            tok.get_truncation().map(|t| t.max_length),
            Some(TOEKN_DIM)
        );
        assert!(matches!(
            tok.get_padding(),
            Some(p) if matches!(p.strategy, PaddingStrategy::Fixed(TOEKN_DIM)) && p.pad_id == 0
        ));

        let long_2000_byte_query = "word ".repeat(400);
        assert_eq!(long_2000_byte_query.len(), 2000);

        let (batch_size, input_ids) =
            encode_text_batch(&tok, ["hello world", "", long_2000_byte_query.as_str()])
                .expect("encode configured batch");
        assert_eq!(batch_size, 3);
        assert_eq!(input_ids.len(), batch_size * TOEKN_DIM);

        let rows: Vec<&[i64]> = input_ids.chunks_exact(TOEKN_DIM).collect();
        // Short query: [hello=4, world=5, <eos>=1, <pad>=0 ...]
        assert_eq!(&rows[0][..4], &[4, 5, 1, 0]);
        assert!(rows[0][3..].iter().all(|&id| id == 0));

        // Empty query: [<eos>=1, <pad>=0 ...]
        assert_eq!(rows[1][0], 1);
        assert!(rows[1][1..].iter().all(|&id| id == 0));

        // 2000-byte query (>64 tokens): truncated to 63 content tokens + trailing <eos>=1.
        assert!(rows[2][..TOEKN_DIM - 1].iter().all(|&id| id == 3));
        assert_eq!(rows[2][TOEKN_DIM - 1], 1);

        // Overriding pre-existing non-64 truncation/padding settings also enforces TOEKN_DIM.
        tok.with_truncation(Some(TruncationParams {
            max_length: 256,
            stride: 8,
            ..TruncationParams::default()
        }))
        .expect("set oversized truncation");
        tok.with_padding(Some(PaddingParams {
            strategy: PaddingStrategy::BatchLongest,
            pad_to_multiple_of: Some(8),
            pad_id: 0,
            pad_token: "<pad>".to_string(),
            ..PaddingParams::default()
        }));
        configure_tokenizer(&mut tok).expect("re-configure tokenizer");
        assert_eq!(
            tok.get_truncation().map(|t| (t.max_length, t.stride)),
            Some((TOEKN_DIM, 0))
        );
        assert!(matches!(
            tok.get_padding(),
            Some(p) if matches!(p.strategy, PaddingStrategy::Fixed(TOEKN_DIM))
                && p.pad_to_multiple_of.is_none()
        ));
    }

    #[test]
    fn encode_text_batch_rejects_empty_batch_and_wrong_row_lengths() {
        let unconfigured =
            Tokenizer::from_str(TEST_TOKENIZER_JSON).expect("parse synthetic tokenizer");

        assert!(encode_text_batch(&unconfigured, Vec::<&str>::new()).is_err());

        // Short unpadded row (3 tokens != 64) must be rejected before Tensor::from_array.
        let short_err = encode_text_batch(&unconfigured, ["hello world"]).unwrap_err();
        assert!(
            short_err.to_string().contains("expected 64"),
            "unexpected error: {short_err}"
        );

        // Overlong untruncated row (101 tokens != 64) must also be rejected cleanly.
        let long_query = "word ".repeat(100);
        let long_err = encode_text_batch(&unconfigured, [long_query.as_str()]).unwrap_err();
        assert!(
            long_err.to_string().contains("expected 64"),
            "unexpected error: {long_err}"
        );
    }

    #[test]
    fn real_siglip2_tokenizer_file_enforces_fixed_64_with_eos_when_present() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../models/siglip2-so400m-patch14-384/tokenizer.json");
        if !path.exists() {
            return;
        }
        let tok = tokenizer(&path).expect("load and configure SigLIP2 tokenizer");
        let eos_id = tok.token_to_id("<eos>").expect("SigLIP2 has <eos>") as i64;
        let pad_id = tok.token_to_id("<pad>").expect("SigLIP2 has <pad>") as i64;
        let long_query = "a ".repeat(1000);
        assert_eq!(long_query.len(), 2000);

        let (batch_size, input_ids) =
            encode_text_batch(&tok, ["sunset over the ocean", long_query.as_str()])
                .expect("encode with real SigLIP2 tokenizer");
        assert_eq!(batch_size, 2);
        assert_eq!(input_ids.len(), batch_size * TOEKN_DIM);
        let rows: Vec<&[i64]> = input_ids.chunks_exact(TOEKN_DIM).collect();
        assert!(rows[0].contains(&eos_id), "short query must contain <eos>");
        assert_eq!(rows[0][TOEKN_DIM - 1], pad_id, "short query must be padded");
        assert_eq!(
            rows[1][TOEKN_DIM - 1],
            eos_id,
            "truncated 2000-byte query must end with <eos>"
        );
    }
}
