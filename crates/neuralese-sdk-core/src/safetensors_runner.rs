//! Zero-Dependency Native Rust HuggingFace `.safetensors` Parser (`F32` & `BF16`)
//! and Sub-Millisecond Gated-SiLU Cross-Family Neuralese Bridge / Relay Executor.

use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct SafeTensorEntry {
    pub name: String,
    pub dtype: String,
    pub shape: Vec<usize>,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug)]
pub struct SafeTensorsFile {
    pub entries: Vec<SafeTensorEntry>,
    pub data_blob: Vec<u8>,
}

#[derive(Debug, Clone)]
enum JVal {
    Obj(Vec<(String, JVal)>),
    Arr(Vec<JVal>),
    Str(String),
    Int(u64),
    Other,
}

struct JParser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> JParser<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\r' | b'\n') {
            self.i += 1;
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        self.skip_ws();
        if self.i >= self.b.len() || self.b[self.i] != b'"' {
            return Err("Expected '\"' in JSON".to_string());
        }
        self.i += 1;
        let mut out = Vec::new();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            self.i += 1;
            if c == b'"' {
                return String::from_utf8(out).map_err(|e| e.to_string());
            } else if c == b'\\' && self.i < self.b.len() {
                let esc = self.b[self.i];
                self.i += 1;
                out.push(match esc {
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    other => other,
                });
            } else {
                out.push(c);
            }
        }
        Err("Unterminated JSON string".to_string())
    }

    fn parse_val(&mut self) -> Result<JVal, String> {
        self.skip_ws();
        if self.i >= self.b.len() {
            return Err("Unexpected EOF in JSON".to_string());
        }
        match self.b[self.i] {
            b'"' => Ok(JVal::Str(self.parse_str()?)),
            b'{' => {
                self.i += 1;
                let mut pairs = Vec::new();
                self.skip_ws();
                if self.i < self.b.len() && self.b[self.i] == b'}' {
                    self.i += 1;
                    return Ok(JVal::Obj(pairs));
                }
                loop {
                    let k = self.parse_str()?;
                    self.skip_ws();
                    if self.i >= self.b.len() || self.b[self.i] != b':' {
                        return Err("Expected ':' in JSON object".to_string());
                    }
                    self.i += 1;
                    let v = self.parse_val()?;
                    pairs.push((k, v));
                    self.skip_ws();
                    if self.i < self.b.len() && self.b[self.i] == b',' {
                        self.i += 1;
                    } else if self.i < self.b.len() && self.b[self.i] == b'}' {
                        self.i += 1;
                        break;
                    } else {
                        return Err("Expected ',' or '}' in JSON object".to_string());
                    }
                }
                Ok(JVal::Obj(pairs))
            }
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.i < self.b.len() && self.b[self.i] == b']' {
                    self.i += 1;
                    return Ok(JVal::Arr(items));
                }
                loop {
                    items.push(self.parse_val()?);
                    self.skip_ws();
                    if self.i < self.b.len() && self.b[self.i] == b',' {
                        self.i += 1;
                    } else if self.i < self.b.len() && self.b[self.i] == b']' {
                        self.i += 1;
                        break;
                    } else {
                        return Err("Expected ',' or ']' in JSON array".to_string());
                    }
                }
                Ok(JVal::Arr(items))
            }
            c if c.is_ascii_digit() || c == b'-' => {
                let start = self.i;
                self.i += 1;
                while self.i < self.b.len()
                    && (self.b[self.i].is_ascii_digit() || matches!(self.b[self.i], b'.' | b'e' | b'E' | b'+' | b'-'))
                {
                    self.i += 1;
                }
                let s = std::str::from_utf8(&self.b[start..self.i]).map_err(|e| e.to_string())?;
                if let Ok(u) = s.parse::<u64>() {
                    Ok(JVal::Int(u))
                } else {
                    Ok(JVal::Other)
                }
            }
            _ => {
                while self.i < self.b.len() && !matches!(self.b[self.i], b',' | b'}' | b']' | b' ' | b'\n' | b'\r' | b'\t') {
                    self.i += 1;
                }
                Ok(JVal::Other)
            }
        }
    }
}

impl SafeTensorsFile {
    /// Parses a binary HuggingFace `.safetensors` buffer in 100% zero-dependency Rust.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < 8 {
            return Err("Buffer too small for 8-byte safetensors header".to_string());
        }
        let hlen = u64::from_le_bytes([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]) as usize;
        if raw.len() < 8 + hlen {
            return Err("Truncated safetensors JSON header".to_string());
        }
        let mut parser = JParser {
            b: &raw[8..8 + hlen],
            i: 0,
        };
        let root = parser.parse_val()?;
        let pairs = match root {
            JVal::Obj(p) => p,
            _ => return Err("Safetensors header root must be JSON object".to_string()),
        };

        let mut entries = Vec::new();
        let data_len = raw.len() - (8 + hlen);
        for (name, val) in pairs {
            if name == "__metadata__" {
                continue;
            }
            if let JVal::Obj(fields) = val {
                let mut dtype = String::new();
                let mut shape = Vec::new();
                let mut start = 0usize;
                let mut end = 0usize;
                for (fk, fv) in fields {
                    match (fk.as_str(), fv) {
                        ("dtype", JVal::Str(s)) => dtype = s,
                        ("shape", JVal::Arr(arr)) => {
                            for x in arr {
                                if let JVal::Int(u) = x {
                                    shape.push(u as usize);
                                }
                            }
                        }
                        ("data_offsets", JVal::Arr(arr)) if arr.len() == 2 => {
                            if let (JVal::Int(a), JVal::Int(b)) = (&arr[0], &arr[1]) {
                                start = *a as usize;
                                end = *b as usize;
                            }
                        }
                        _ => {}
                    }
                }
                if dtype.is_empty() || start > end || end > data_len {
                    return Err(format!("Invalid safetensors metadata for tensor '{name}'"));
                }
                let element_size = match dtype.as_str() {
                    "I8" | "U8" | "BOOL" | "F8_E4M3" | "F8_E5M2" | "F8_E8M0" | "F8_E4M3FN"
                    | "F8_E4M3FNUZ" | "F8_E5M2FNUZ" => 1usize,
                    "I16" | "U16" | "F16" | "BF16" => 2usize,
                    "I32" | "U32" | "F32" => 4usize,
                    "I64" | "U64" | "F64" => 8usize,
                    _ => return Err(format!("Unsupported safetensors dtype '{dtype}' for tensor '{name}'")),
                };
                let elements = shape.iter().try_fold(1usize, |acc, &n| acc.checked_mul(n))
                    .ok_or_else(|| format!("Tensor '{name}' shape overflows usize"))?;
                let expected_bytes = elements.checked_mul(element_size)
                    .ok_or_else(|| format!("Tensor '{name}' byte size overflows usize"))?;
                if expected_bytes != end - start {
                    return Err(format!("Tensor '{name}' shape does not match data_offsets"));
                }
                entries.push(SafeTensorEntry {
                    name,
                    dtype,
                    shape,
                    start,
                    end,
                });
            }
        }
        let data_blob = raw[8 + hlen..].to_vec();
        Ok(Self { entries, data_blob })
    }

    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let raw = fs::read(path).map_err(|e| e.to_string())?;
        Self::from_bytes(&raw)
    }

    /// Reads a tensor by name as `Vec<f32>`, supporting both `F32` and `BF16` dtypes natively.
    pub fn tensor_f32(&self, target_name: &str) -> Result<(Vec<usize>, Vec<f32>), String> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.name == target_name)
            .ok_or_else(|| format!("Tensor '{target_name}' not found"))?;
        if entry.end > self.data_blob.len() || entry.start > entry.end {
            return Err("Invalid tensor data_offsets".to_string());
        }
        let slice = &self.data_blob[entry.start..entry.end];
        match entry.dtype.as_str() {
            "F32" => {
                if slice.len() % 4 != 0 {
                    return Err("F32 tensor byte slice not divisible by 4".to_string());
                }
                let mut out = Vec::with_capacity(slice.len() / 4);
                for ch in slice.chunks_exact(4) {
                    out.push(f32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]));
                }
                Ok((entry.shape.clone(), out))
            }
            "BF16" => {
                if slice.len() % 2 != 0 {
                    return Err("BF16 tensor byte slice not divisible by 2".to_string());
                }
                let mut out = Vec::with_capacity(slice.len() / 2);
                for ch in slice.chunks_exact(2) {
                    let bits16 = u16::from_le_bytes([ch[0], ch[1]]) as u32;
                    out.push(f32::from_bits(bits16 << 16));
                }
                Ok((entry.shape.clone(), out))
            }
            other => Err(format!("Unsupported dtype '{other}' (expected F32 or BF16)")),
        }
    }

    /// Executes a Gated-SiLU Residual Neuralese Relay or Bridge forward pass directly from `.safetensors`!
    /// Supports both `qwen_to_smollm2_30L_relay.safetensors` (`relay.*`) and
    /// `cross_family_3llm_bridge_v3.safetensors` (`qwen_to_smol.*` or `q2s.*`).
    pub fn execute_neuralese_forward(&self, input_opt: Option<&[f32]>) -> Result<(String, usize, usize, Vec<f32>), String> {
        // Detect prefix family in checkpoint
        let (arch, w_base_name, u1_name, u2_name, w_out_name) = if self.entries.iter().any(|e| e.name == "relay.W_base") {
            ("CrossFamily30LayerRelay", "relay.W_base", "relay.U1", "relay.U2", "relay.W_out")
        } else if self.entries.iter().any(|e| e.name == "qwen_to_smol.W0") {
            ("CrossFamily3LLMBridgeV3", "qwen_to_smol.W0", "qwen_to_smol.U1", "qwen_to_smol.U2", "qwen_to_smol.W2")
        } else if let Some(first_2d) = self.entries.iter().find(|e| e.shape.len() == 2) {
            // Generic linear projection fallback for any 2D tensor (e.g. latent_thought_smollm2_30L.safetensors `W_proj`)
            let (sh, w) = self.tensor_f32(&first_2d.name)?;
            let (d_in, d_out) = (sh[0], sh[1]);
            let x: Vec<f32> = match input_opt {
                Some(v) if v.len() == d_in => v.to_vec(),
                _ => (0..d_in).map(|i| ((i as f32) * 0.13).cos() * 0.05).collect(),
            };
            let y = matvec_row_major(&x, &w, d_in, d_out);
            return Ok((format!("LinearTensor({})", first_2d.name), d_in, d_out, y));
        } else {
            return Err("No compatible 2D neuralese weight matrix found in safetensors".to_string());
        };

        let (sh_w, w_base) = self.tensor_f32(w_base_name)?;
        let (sh_u1, u1) = self.tensor_f32(u1_name)?;
        let (_, u2) = self.tensor_f32(u2_name)?;
        let (_, w_out) = self.tensor_f32(w_out_name)?;
        let (d_in, d_out) = (sh_w[0], sh_w[1]);
        let hid = sh_u1[1];

        let x: Vec<f32> = match input_opt {
            Some(v) if v.len() == d_in => v.to_vec(),
            _ => {
                let mut v: Vec<f32> = (0..d_in).map(|i| ((i as f32) * 0.17 + 0.3).sin()).collect();
                let nrm = v.iter().map(|a| a * a).sum::<f32>().sqrt().max(1e-7);
                for a in &mut v {
                    *a /= nrm;
                }
                v
            }
        };

        let a1 = matvec_row_major(&x, &u1, d_in, hid);
        let a2 = matvec_row_major(&x, &u2, d_in, hid);
        let mut z = vec![0.0_f32; hid];
        for i in 0..hid {
            let v = a1[i].clamp(-18.0, 18.0);
            let sig = 1.0 / (1.0 + (-v).exp());
            z[i] = (a1[i] * sig) * a2[i];
        }
        let base_y = matvec_row_major(&x, &w_base, d_in, d_out);
        let res_y = matvec_row_major(&z, &w_out, hid, d_out);
        let mut y_dir: Vec<f32> = base_y.iter().zip(res_y.iter()).map(|(a, b)| a + b).collect();
        let nrm = y_dir.iter().map(|a| a * a).sum::<f32>().sqrt().max(1e-7);
        for a in &mut y_dir {
            *a /= nrm;
        }

        if arch == "CrossFamily30LayerRelay" {
            let base_norm = self
                .tensor_f32("relay.base_norm")
                .map(|(_, v)| v[0])
                .unwrap_or(1.0);
            let log_scale = self
                .tensor_f32("relay.log_scale")
                .map(|(_, v)| v[0])
                .unwrap_or(0.0);
            let mult = base_norm * log_scale.clamp(-1.2, 1.2).exp();
            for a in &mut y_dir {
                *a *= mult;
            }
            if let Ok((_, b_off)) = self.tensor_f32("relay.b_offset") {
                for (a, b) in y_dir.iter_mut().zip(b_off.iter()) {
                    *a += *b;
                }
            }
        }
        Ok((arch.to_string(), d_in, d_out, y_dir))
    }
}

fn matvec_row_major(x: &[f32], w: &[f32], d_in: usize, d_out: usize) -> Vec<f32> {
    let mut out = vec![0.0_f32; d_out];
    for i in 0..d_in {
        let xi = x[i];
        let row = &w[i * d_out..(i + 1) * d_out];
        for j in 0..d_out {
            out[j] += xi * row[j];
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zero_dep_safetensors_parse_and_forward() {
        // Build a synthetic spec-compliant .safetensors buffer with F32 relay weights
        let hdr = br#"{"__metadata__":{"fmt":"test"},"relay.W_base":{"dtype":"F32","shape":[4,3],"data_offsets":[0,48]},"relay.U1":{"dtype":"F32","shape":[4,2],"data_offsets":[48,80]},"relay.U2":{"dtype":"F32","shape":[4,2],"data_offsets":[80,112]},"relay.W_out":{"dtype":"F32","shape":[2,3],"data_offsets":[112,136]}}"#;
        let mut buf = Vec::new();
        buf.extend_from_slice(&(hdr.len() as u64).to_le_bytes());
        buf.extend_from_slice(hdr);
        for k in 0..34 {
            buf.extend_from_slice(&(((k as f32) * 0.05) - 0.3).to_le_bytes());
        }
        let st = SafeTensorsFile::from_bytes(&buf).expect("valid safetensors");
        assert_eq!(st.entries.len(), 4);
        let (arch, d_in, d_out, y) = st.execute_neuralese_forward(Some(&[0.5, -0.5, 0.5, 0.5])).unwrap();
        assert_eq!(arch, "CrossFamily30LayerRelay");
        assert_eq!((d_in, d_out, y.len()), (4, 3, 3));
        let norm: f32 = y.iter().map(|v| v * v).sum::<f32>().sqrt();
        assert!((norm - 1.0).abs() < 1e-5);
    }

    #[test]
    fn test_rejects_shape_offset_mismatch() {
        let hdr = br#"{"bad":{"dtype":"F32","shape":[4,3],"data_offsets":[0,4]}}"#;
        let mut buf = Vec::new();
        buf.extend_from_slice(&(hdr.len() as u64).to_le_bytes());
        buf.extend_from_slice(hdr);
        buf.extend_from_slice(&0.0f32.to_le_bytes());
        let err = SafeTensorsFile::from_bytes(&buf).unwrap_err();
        assert!(err.contains("shape does not match data_offsets"));
    }

    #[test]
    fn test_rejects_shape_offset_mismatch_for_f64() {
        let hdr = br#"{"bad":{"dtype":"F64","shape":[2],"data_offsets":[0,4]}}"#;
        let mut buf = Vec::new();
        buf.extend_from_slice(&(hdr.len() as u64).to_le_bytes());
        buf.extend_from_slice(hdr);
        buf.extend_from_slice(&0.0f32.to_le_bytes());
        let err = SafeTensorsFile::from_bytes(&buf).unwrap_err();
        assert!(err.contains("shape does not match data_offsets"));
    }
}
