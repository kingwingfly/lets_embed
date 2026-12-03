use std::fmt;

use ort::value::DynValue;

/// The model returned an unusable output. Retrying individual images cannot repair it.
#[derive(Debug)]
pub struct InvalidOutput(String);

impl fmt::Display for InvalidOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for InvalidOutput {}

/// Read a required f32 output as one complete, fixed-width row per input.
pub fn rows<'a, const WIDTH: usize>(
    model: &str,
    output: Option<&'a DynValue>,
    batch_size: usize,
) -> Result<&'a [[f32; WIDTH]], InvalidOutput> {
    let output =
        output.ok_or_else(|| InvalidOutput(format!("{model} output tensor is missing")))?;
    let (shape, values) = output
        .try_extract_tensor::<f32>()
        .map_err(|err| InvalidOutput(format!("invalid {model} output tensor: {err}")))?;
    checked_rows(model, shape, values, batch_size)
}

fn checked_rows<'a, const WIDTH: usize>(
    model: &str,
    shape: &[i64],
    values: &'a [f32],
    batch_size: usize,
) -> Result<&'a [[f32; WIDTH]], InvalidOutput> {
    const { assert!(WIDTH > 0) };
    let (rows, remainder) = values.as_chunks::<WIDTH>();
    if shape != [batch_size as i64, WIDTH as i64]
        || rows.len() != batch_size
        || !remainder.is_empty()
    {
        return Err(InvalidOutput(format!(
            "{model} returned shape {shape:?} with {} values, expected [{batch_size}, {WIDTH}]",
            values.len()
        )));
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_outputs_are_errors() {
        let error = rows::<3>("WD-Tagger", None, 2).unwrap_err();
        assert!(error.to_string().contains("WD-Tagger"));
    }

    #[test]
    fn requires_exact_rank_batch_width_and_value_count() {
        let values = [1., 2., 3., 4., 5., 6.];
        for shape in [
            &[][..],
            &[6],
            &[2, 3, 1],
            &[1, 3],
            &[3, 2],
            &[2, 2],
            &[2, -1],
        ] {
            assert!(
                checked_rows::<3>("model", shape, &values, 2).is_err(),
                "{shape:?}"
            );
        }
        for len in [0, 3, 5, 7, 9] {
            assert!(checked_rows::<3>("model", &[2, 3], &vec![0.; len], 2).is_err());
        }
        assert_eq!(
            checked_rows::<3>("model", &[2, 3], &values, 2).unwrap(),
            &[[1., 2., 3.], [4., 5., 6.]]
        );
    }
}
