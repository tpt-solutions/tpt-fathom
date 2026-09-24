//! Interprets a validated [`fathom_schema::Schema`] against raw bytes, producing a
//! [`DecodedField`] tree. Assumes the schema already passed `fathom_schema::validate` (so
//! references are structurally sound); still never panics or indexes out of bounds on
//! malformed *bytes*, since those aren't checked until decode time.

use std::collections::HashMap;

use fathom_schema::{
    BitRange, BitSpec, BytesValue, Condition, ConditionOp, ConditionValue, Dispatch, ElementSchema,
    Endianness, Field, FieldKind, IntType, Length, OffsetByte, Repeat, Schema, StringEncoding,
    UntilKind, Validate, VariantCase,
};
use zerocopy::FromBytes;
use zerocopy::byteorder::{BigEndian, LittleEndian, U16, U32, U64};

use crate::cursor::BitCursor;
use crate::error::EngineError;
use crate::registry::SchemaRegistry;
use crate::value::{ChecksumResult, DecodedField, FieldValue};

/// A previously-decoded field's value, kept around so later fields can resolve
/// `length_ref`/`count_ref`/`when`/`variant.on`/`dispatch.on` references against it.
#[derive(Debug, Clone)]
enum Scalar {
    UInt(u64),
    Int(i64),
    Bool(bool),
    Enum { raw: u64, name: String },
}

impl Scalar {
    fn as_u64(&self) -> Option<u64> {
        match self {
            Scalar::UInt(v) => Some(*v),
            Scalar::Int(v) => u64::try_from(*v).ok(),
            Scalar::Bool(b) => Some(*b as u64),
            Scalar::Enum { raw, .. } => Some(*raw),
        }
    }

    fn matches(&self, cond: &ConditionValue) -> bool {
        match (self, cond) {
            (Scalar::Bool(b), ConditionValue::Bool(c)) => b == c,
            (Scalar::Enum { name, .. }, ConditionValue::Str(s)) => name == s,
            (_, ConditionValue::Int(i)) => self.as_u64().is_some_and(|v| v as i64 == *i),
            _ => false,
        }
    }

    fn matches_condition(&self, cond: &Condition) -> bool {
        match &cond.op {
            ConditionOp::Equals { equals } => self.matches(equals),
            ConditionOp::NotEquals { not_equals } => !self.matches(not_equals),
        }
    }

    /// The key used to look this field up in a `dispatch.map`/`variant.cases` table: the
    /// enum's display name where there is one, otherwise the decimal value.
    fn dispatch_key(&self) -> String {
        match self {
            Scalar::Enum { name, .. } => name.clone(),
            other => other.as_u64().unwrap_or_default().to_string(),
        }
    }
}

struct Ctx<'r> {
    registry: &'r SchemaRegistry,
    scalars: HashMap<String, Scalar>,
    /// (bit_offset, bit_length) of every decoded field, addressed the same way as `scalars`.
    /// Used to resolve checksum `from`/`to` byte ranges. Always relative to the *current*
    /// frame — never inherited across `protocol_ref` boundaries.
    positions: HashMap<String, (u64, u64)>,
    /// Raw bytes of `bytes`-typed fields (addressed like `scalars`), used by pseudo-header
    /// checksum recipes that need e.g. IPv4 `src_addr`/`dst_addr` from an enclosing layer.
    blobs: HashMap<String, Vec<u8>>,
}

impl Ctx<'_> {
    fn lookup_uint(&self, name: &str, field: &str) -> Result<u64, EngineError> {
        self.scalars
            .get(name)
            .and_then(Scalar::as_u64)
            .ok_or_else(|| EngineError::Internal {
                field: field.to_string(),
                reason: format!("reference '{name}' was not found or is not integer-valued"),
            })
    }

    /// Seed a child `protocol_ref` decode with this layer's scalars and byte blobs so
    /// cross-layer recipes (IPv4 pseudo-header for TCP/UDP checksums) can see enclosing
    /// fields. Positions are intentionally not copied — they refer to this frame.
    fn child_ctx_for<'s>(&'s self, registry: &'s SchemaRegistry) -> Ctx<'s> {
        Ctx {
            registry,
            scalars: self.scalars.clone(),
            positions: HashMap::new(),
            blobs: self.blobs.clone(),
        }
    }
}

fn path_of(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}.{name}")
    }
}

fn apply_adjust(raw: u64, scale: u64, adjust: i64, field: &str) -> Result<u64, EngineError> {
    let scaled = raw
        .checked_mul(scale)
        .ok_or_else(|| EngineError::InvalidLength {
            field: field.to_string(),
        })?;
    let adjusted = scaled as i128 + adjust as i128;
    if adjusted < 0 {
        return Err(EngineError::InvalidLength {
            field: field.to_string(),
        });
    }
    u64::try_from(adjusted).map_err(|_| EngineError::InvalidLength {
        field: field.to_string(),
    })
}

fn sign_extend(raw: u64, bits: u32) -> i64 {
    if bits == 0 || bits >= 64 {
        return raw as i64;
    }
    let shift = 64 - bits;
    ((raw << shift) as i64) >> shift
}

fn parse_enum_key(key: &str) -> Option<u64> {
    if let Some(hex) = key.strip_prefix("0x").or_else(|| key.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        key.parse::<u64>().ok()
    }
}

/// Assemble bytes already known to be exactly `bytes.len()` long into an unsigned integer,
/// honoring endianness. Uses `zerocopy` for the common fixed widths and falls back to a
/// manual (still panic-free) fold for widths a dynamic `length_ref` can produce.
fn read_uint_bytes(bytes: &[u8], endian: Endianness) -> u64 {
    match (bytes.len(), endian) {
        (1, _) => bytes[0] as u64,
        (2, Endianness::Big) => U16::<BigEndian>::read_from_bytes(bytes)
            .map(|v| v.get() as u64)
            .unwrap_or(0),
        (2, Endianness::Little) => U16::<LittleEndian>::read_from_bytes(bytes)
            .map(|v| v.get() as u64)
            .unwrap_or(0),
        (4, Endianness::Big) => U32::<BigEndian>::read_from_bytes(bytes)
            .map(|v| v.get() as u64)
            .unwrap_or(0),
        (4, Endianness::Little) => U32::<LittleEndian>::read_from_bytes(bytes)
            .map(|v| v.get() as u64)
            .unwrap_or(0),
        (8, Endianness::Big) => U64::<BigEndian>::read_from_bytes(bytes)
            .map(|v| v.get())
            .unwrap_or(0),
        (8, Endianness::Little) => U64::<LittleEndian>::read_from_bytes(bytes)
            .map(|v| v.get())
            .unwrap_or(0),
        (_, Endianness::Big) => bytes.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64),
        (_, Endianness::Little) => bytes
            .iter()
            .rev()
            .fold(0u64, |acc, &b| (acc << 8) | b as u64),
    }
}

/// Resolve a scalar field's length in bits, defaulting to `width_bits` when unset.
fn resolve_int_length_bits(
    length: &Option<Length>,
    width_bits: u32,
    field: &str,
    cursor: &BitCursor,
    ctx: &Ctx,
) -> Result<u32, EngineError> {
    match length {
        None => Ok(width_bits),
        Some(Length::Bits { bits }) => Ok(*bits),
        Some(Length::Bytes {
            bytes: BytesValue::Fixed(n),
        }) => Ok(n * 8),
        Some(Length::Bytes { .. }) => Err(EngineError::InvalidLength {
            field: field.to_string(),
        }),
        Some(Length::LengthRef {
            length_ref,
            length_scale,
            length_adjust,
        }) => {
            let raw = ctx.lookup_uint(length_ref, field)?;
            let bytes = apply_adjust(raw, *length_scale, *length_adjust, field)?;
            let bits = bytes
                .checked_mul(8)
                .ok_or_else(|| EngineError::InvalidLength {
                    field: field.to_string(),
                })?;
            u32::try_from(bits).map_err(|_| EngineError::InvalidLength {
                field: field.to_string(),
            })
        }
        Some(Length::UntilRef { until_ref }) => {
            let end_byte = ctx.lookup_uint(until_ref, field)?;
            let n = resolve_until_ref_bytes(end_byte, field, cursor)?;
            u32::try_from(n * 8).map_err(|_| EngineError::InvalidLength {
                field: field.to_string(),
            })
        }
    }
}

/// Resolve a length that must be present (no scalar-width default): `flags` containers and
/// `array.repeat.until: end_of_field`.
fn resolve_required_bits(
    length: &Option<Length>,
    field: &str,
    cursor: &BitCursor,
    ctx: &Ctx,
) -> Result<u64, EngineError> {
    match length {
        None => Err(EngineError::InvalidLength {
            field: field.to_string(),
        }),
        Some(Length::Bits { bits }) => Ok(*bits as u64),
        Some(Length::Bytes {
            bytes: BytesValue::Fixed(n),
        }) => Ok(*n as u64 * 8),
        Some(Length::Bytes {
            bytes: BytesValue::Symbol(s),
        }) if s == "until_end" => {
            if !cursor.is_byte_aligned() {
                return Err(EngineError::Misaligned {
                    field: field.to_string(),
                });
            }
            Ok(cursor.remaining_bits())
        }
        Some(Length::Bytes { .. }) => Err(EngineError::InvalidLength {
            field: field.to_string(),
        }),
        Some(Length::LengthRef {
            length_ref,
            length_scale,
            length_adjust,
        }) => {
            let raw = ctx.lookup_uint(length_ref, field)?;
            let bytes = apply_adjust(raw, *length_scale, *length_adjust, field)?;
            bytes
                .checked_mul(8)
                .ok_or_else(|| EngineError::InvalidLength {
                    field: field.to_string(),
                })
        }
        Some(Length::UntilRef { until_ref }) => {
            let end_byte = ctx.lookup_uint(until_ref, field)?;
            let n = resolve_until_ref_bytes(end_byte, field, cursor)?;
            (n as u64)
                .checked_mul(8)
                .ok_or_else(|| EngineError::InvalidLength {
                    field: field.to_string(),
                })
        }
    }
}

/// Resolve a byte count for `bytes`/`string`/`protocol_ref` fields, where `until_end` means
/// "everything left in the current frame".
fn resolve_byte_length(
    length: &Option<Length>,
    field: &str,
    cursor: &BitCursor,
    ctx: &Ctx,
) -> Result<usize, EngineError> {
    match length {
        None => Err(EngineError::InvalidLength {
            field: field.to_string(),
        }),
        Some(Length::Bytes {
            bytes: BytesValue::Fixed(n),
        }) => Ok(*n as usize),
        Some(Length::Bytes {
            bytes: BytesValue::Symbol(s),
        }) if s == "until_end" => {
            if !cursor.is_byte_aligned() {
                return Err(EngineError::Misaligned {
                    field: field.to_string(),
                });
            }
            Ok((cursor.remaining_bits() / 8) as usize)
        }
        Some(Length::Bytes { .. }) => Err(EngineError::InvalidLength {
            field: field.to_string(),
        }),
        Some(Length::Bits { bits }) => {
            if bits % 8 != 0 {
                return Err(EngineError::InvalidLength {
                    field: field.to_string(),
                });
            }
            Ok((*bits / 8) as usize)
        }
        Some(Length::LengthRef {
            length_ref,
            length_scale,
            length_adjust,
        }) => {
            let raw = ctx.lookup_uint(length_ref, field)?;
            let bytes = apply_adjust(raw, *length_scale, *length_adjust, field)?;
            Ok(bytes as usize)
        }
        Some(Length::UntilRef { until_ref }) => {
            let end_byte = ctx.lookup_uint(until_ref, field)?;
            resolve_until_ref_bytes(end_byte, field, cursor)
        }
    }
}

/// Bytes from the cursor to absolute byte offset `end_byte` (from the frame start).
fn resolve_until_ref_bytes(
    end_byte: u64,
    field: &str,
    cursor: &BitCursor,
) -> Result<usize, EngineError> {
    if !cursor.is_byte_aligned() {
        return Err(EngineError::Misaligned {
            field: field.to_string(),
        });
    }
    let end_bit = end_byte
        .checked_mul(8)
        .ok_or_else(|| EngineError::InvalidLength {
            field: field.to_string(),
        })?;
    let cur = cursor.bit_pos();
    if end_bit < cur {
        return Err(EngineError::InvalidLength {
            field: field.to_string(),
        });
    }
    if end_bit > cursor.total_bits() {
        return Err(EngineError::Truncated {
            field: field.to_string(),
            needed_bits: end_bit,
            available_bits: cursor.total_bits(),
        });
    }
    Ok(((end_bit - cur) / 8) as usize)
}

fn decode_uint(
    length: &Option<Length>,
    width_bits: u32,
    endian: Endianness,
    field: &str,
    cursor: &mut BitCursor,
    ctx: &Ctx,
) -> Result<u64, EngineError> {
    let n_bits = resolve_int_length_bits(length, width_bits, field, cursor, ctx)?;
    if n_bits == 0 {
        return Err(EngineError::InvalidLength {
            field: field.to_string(),
        });
    }
    if n_bits % 8 == 0 && n_bits > 8 && cursor.is_byte_aligned() {
        let bytes = cursor.read_bytes(field, (n_bits / 8) as usize)?;
        Ok(read_uint_bytes(bytes, endian))
    } else {
        cursor.read_bits(field, n_bits)
    }
}

/// Read a `flags` container's raw value and its bit width.
fn decode_container(
    length: &Option<Length>,
    endian: Endianness,
    field: &str,
    cursor: &mut BitCursor,
    ctx: &Ctx,
) -> Result<(u64, u64), EngineError> {
    let n_bits = resolve_required_bits(length, field, cursor, ctx)?;
    if n_bits == 0 || n_bits > 64 {
        return Err(EngineError::InvalidLength {
            field: field.to_string(),
        });
    }
    let raw = if n_bits % 8 == 0 && n_bits > 8 && cursor.is_byte_aligned() {
        let bytes = cursor.read_bytes(field, (n_bits / 8) as usize)?;
        read_uint_bytes(bytes, endian)
    } else {
        cursor.read_bits(field, n_bits as u32)?
    };
    Ok((raw, n_bits))
}

fn decode_string(
    encoding: &Option<StringEncoding>,
    null_terminated: bool,
    length: &Option<Length>,
    field: &str,
    cursor: &mut BitCursor,
    ctx: &Ctx,
) -> Result<FieldValue, EngineError> {
    let enc = encoding.unwrap_or(StringEncoding::Utf8);
    let bytes: Vec<u8> = if null_terminated {
        if !cursor.is_byte_aligned() {
            return Err(EngineError::Misaligned {
                field: field.to_string(),
            });
        }
        let data = cursor.data();
        let start = (cursor.bit_pos() / 8) as usize;
        let mut end = start;
        match enc {
            StringEncoding::Utf16Le | StringEncoding::Utf16Be => {
                // NUL is a 16-bit 0x0000 code unit (two zero bytes).
                while end + 1 < data.len() && !(data[end] == 0 && data[end + 1] == 0) {
                    end += 2;
                }
                if end + 1 >= data.len() {
                    return Err(EngineError::UnterminatedString {
                        field: field.to_string(),
                    });
                }
                let s = data[start..end].to_vec();
                cursor.seek_bits(field, ((end + 2) * 8) as u64)?;
                s
            }
            _ => {
                while end < data.len() && data[end] != 0 {
                    end += 1;
                }
                if end == data.len() {
                    return Err(EngineError::UnterminatedString {
                        field: field.to_string(),
                    });
                }
                let s = data[start..end].to_vec();
                cursor.seek_bits(field, ((end + 1) * 8) as u64)?;
                s
            }
        }
    } else {
        let n = resolve_byte_length(length, field, cursor, ctx)?;
        cursor.read_bytes(field, n)?.to_vec()
    };

    let text = match enc {
        StringEncoding::Utf8 => String::from_utf8(bytes).map_err(|_| EngineError::InvalidText {
            field: field.to_string(),
        })?,
        StringEncoding::Ascii => {
            if bytes.iter().any(|b| *b > 0x7f) {
                return Err(EngineError::InvalidText {
                    field: field.to_string(),
                });
            }
            bytes.iter().map(|b| *b as char).collect()
        }
        StringEncoding::Utf16Le => decode_utf16(bytes.as_slice(), true, field)?,
        StringEncoding::Utf16Be => decode_utf16(bytes.as_slice(), false, field)?,
    };
    Ok(FieldValue::String { value: text })
}

fn decode_utf16(bytes: &[u8], little_endian: bool, field: &str) -> Result<String, EngineError> {
    if bytes.len() % 2 != 0 {
        return Err(EngineError::InvalidText {
            field: field.to_string(),
        });
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| {
            if little_endian {
                u16::from_le_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], c[1]])
            }
        })
        .collect();
    String::from_utf16(&units).map_err(|_| EngineError::InvalidText {
        field: field.to_string(),
    })
}

#[allow(clippy::too_many_arguments)]
fn decode_enum(
    base_type: IntType,
    values: &HashMap<fathom_schema::EnumKey, String>,
    default: &Option<String>,
    length: &Option<Length>,
    endian: Endianness,
    field: &str,
    cursor: &mut BitCursor,
    ctx: &Ctx,
) -> Result<FieldValue, EngineError> {
    let width_bits = match base_type {
        IntType::U8 => 8,
        IntType::U16 => 16,
        IntType::U32 => 32,
        IntType::U64 => 64,
    };
    let raw = decode_uint(length, width_bits, endian, field, cursor, ctx)?;
    let name = values
        .iter()
        .find_map(|(k, v)| {
            let parsed = match k {
                fathom_schema::EnumKey::Int(i) => Some(*i),
                fathom_schema::EnumKey::Str(s) => parse_enum_key(s),
            };
            (parsed == Some(raw)).then(|| v.clone())
        })
        .or_else(|| default.clone())
        .unwrap_or_else(|| format!("Unknown(0x{raw:x})"));
    Ok(FieldValue::Enum { raw, name })
}

fn decode_flags(
    bits: &[BitSpec],
    length: &Option<Length>,
    endian: Endianness,
    field: &str,
    cursor: &mut BitCursor,
    ctx: &mut Ctx,
) -> Result<FieldValue, EngineError> {
    let (raw, _width) = decode_container(length, endian, field, cursor, ctx)?;
    let mut decoded_bits = Vec::with_capacity(bits.len());
    for spec in bits {
        let bit_path = path_of(field, &spec.name);
        match spec.range {
            BitRange::Single { bit } => {
                let v = bit < 64 && (raw >> bit) & 1 != 0;
                ctx.scalars.insert(bit_path, Scalar::Bool(v));
                decoded_bits.push(DecodedField {
                    name: spec.name.clone(),
                    value: FieldValue::Bool { value: v },
                    bit_offset: bit as u64,
                    bit_length: 1,
                    checksum: None,
                });
            }
            BitRange::Range { bits: (lo, hi) } => {
                if lo > hi || hi >= 64 {
                    return Err(EngineError::InvalidLength { field: bit_path });
                }
                let width = hi - lo + 1;
                let mask = if width >= 64 {
                    u64::MAX
                } else {
                    (1u64 << width) - 1
                };
                let v = (raw >> lo) & mask;
                ctx.scalars.insert(bit_path.clone(), Scalar::UInt(v));
                decoded_bits.push(DecodedField {
                    name: spec.name.clone(),
                    value: FieldValue::UInt { value: v },
                    bit_offset: lo as u64,
                    bit_length: width as u64,
                    checksum: None,
                });
            }
        }
    }
    Ok(FieldValue::Flags {
        raw,
        bits: decoded_bits,
    })
}

fn decode_element(
    element: &ElementSchema,
    default_endian: Endianness,
    name: String,
    err_path: &str,
    cursor: &mut BitCursor,
    ctx: &mut Ctx,
) -> Result<DecodedField, EngineError> {
    let endian = element.endianness.unwrap_or(default_endian);
    let start = cursor.bit_pos();
    let value = decode_field_kind(
        &element.kind,
        &element.length,
        endian,
        err_path,
        cursor,
        ctx,
    )?;
    let bit_length = cursor.bit_pos() - start;
    Ok(DecodedField {
        name,
        value,
        bit_offset: start,
        bit_length,
        checksum: None,
    })
}

fn decode_array(
    element: &ElementSchema,
    repeat: &Repeat,
    length: &Option<Length>,
    endian: Endianness,
    field: &str,
    cursor: &mut BitCursor,
    ctx: &mut Ctx,
) -> Result<FieldValue, EngineError> {
    // Element-internal field paths use `<array>.element.<name>` (matching the validator's
    // symbol table) rather than indexed paths, so `length_ref`/`when` inside an element
    // resolve. Only one element's scalars are live at a time during the loop.
    let elem_path = format!("{field}.element");
    let mut elements = Vec::new();
    match repeat {
        Repeat::Count { count } => {
            for i in 0..*count {
                elements.push(decode_element(
                    element,
                    endian,
                    i.to_string(),
                    &elem_path,
                    cursor,
                    ctx,
                )?);
            }
        }
        Repeat::CountRef { count_ref } => {
            let count = ctx.lookup_uint(count_ref, field)?;
            for i in 0..count {
                elements.push(decode_element(
                    element,
                    endian,
                    i.to_string(),
                    &elem_path,
                    cursor,
                    ctx,
                )?);
            }
        }
        Repeat::Until {
            until: UntilKind::EndOfField,
            stop_when,
        } => {
            let total_bits = resolve_required_bits(length, field, cursor, ctx)?;
            let end_bit = cursor.bit_pos().checked_add(total_bits).ok_or_else(|| {
                EngineError::InvalidLength {
                    field: field.to_string(),
                }
            })?;
            if end_bit > cursor.total_bits() {
                return Err(EngineError::Truncated {
                    field: field.to_string(),
                    needed_bits: end_bit,
                    available_bits: cursor.total_bits(),
                });
            }
            let mut i = 0u64;
            while cursor.bit_pos() < end_bit {
                let el = decode_element(element, endian, i.to_string(), &elem_path, cursor, ctx)?;
                elements.push(el);
                i += 1;
                if let Some(cond) = stop_when {
                    if element_matches(&elements[elements.len() - 1], cond) {
                        // Consume any trailing bytes of the declared length as pad.
                        cursor.seek_bits(field, end_bit)?;
                        break;
                    }
                }
            }
            if cursor.bit_pos() != end_bit {
                return Err(EngineError::InvalidLength {
                    field: field.to_string(),
                });
            }
        }
        Repeat::UntilStop { stop_when } => {
            let mut i = 0u64;
            while cursor.remaining_bits() > 0 {
                let el = decode_element(element, endian, i.to_string(), &elem_path, cursor, ctx)?;
                let done = element_matches(&el, stop_when);
                elements.push(el);
                i += 1;
                if done {
                    break;
                }
            }
        }
    }
    Ok(FieldValue::Array { elements })
}

/// Match a `stop_when` condition against a decoded array element. `field` is the local
/// name of a subfield of a struct element (or the element itself when it is a scalar).
fn element_matches(el: &DecodedField, cond: &Condition) -> bool {
    let scalar = match &el.value {
        FieldValue::Struct { fields } => fields
            .iter()
            .find(|f| f.name == cond.field)
            .and_then(|f| scalar_from_value(&f.value)),
        // Bare scalar element: the condition's `field` is ignored / must match the element path.
        _ if cond.field.is_empty() || cond.field == el.name => scalar_from_value(&el.value),
        _ => None,
    };
    scalar.is_some_and(|s| s.matches_condition(cond))
}

fn scalar_from_value(value: &FieldValue) -> Option<Scalar> {
    match value {
        FieldValue::UInt { value } => Some(Scalar::UInt(*value)),
        FieldValue::Int { value } => Some(Scalar::Int(*value)),
        FieldValue::Bool { value } => Some(Scalar::Bool(*value)),
        FieldValue::Enum { raw, name } => Some(Scalar::Enum {
            raw: *raw,
            name: name.clone(),
        }),
        _ => None,
    }
}

fn decode_protocol_ref(
    dispatch: &Dispatch,
    length: &Option<Length>,
    field: &str,
    cursor: &mut BitCursor,
    ctx: &mut Ctx,
) -> Result<FieldValue, EngineError> {
    let key = dispatch_key_for(dispatch, ctx, field)?;
    let target = dispatch
        .map
        .get(&key)
        .cloned()
        .or_else(|| dispatch.default.clone());

    let n = resolve_byte_length(length, field, cursor, ctx)?;
    let bytes = cursor.read_bytes(field, n)?;

    match target {
        None => Ok(FieldValue::raw(None, bytes)),
        Some(name) if name == "raw" || name == "unknown" => Ok(FieldValue::raw(Some(name), bytes)),
        Some(name) => match ctx.registry.get(&name) {
            Some(_) => {
                // Clone so we don't hold a reference into `ctx.registry` while using `ctx`.
                let child_schema = ctx.registry.get(&name).unwrap().clone();
                let mut child = ctx.child_ctx_for(ctx.registry);
                let fields = decode_fields(
                    &child_schema.fields,
                    "",
                    child_schema.endianness.unwrap_or_default(),
                    &mut BitCursor::new(bytes),
                    &mut child,
                )?;
                Ok(FieldValue::ProtocolRef {
                    schema: name,
                    fields,
                })
            }
            None => Ok(FieldValue::raw(
                Some(format!("{name} (unregistered)")),
                bytes,
            )),
        },
    }
}

/// Resolve a `protocol_ref` dispatch key by probing `dispatch.on` fields in order against
/// `dispatch.map` (first hit wins). Returns the matched key, or the first field's key when
/// nothing matched so `default` selection still has a stable key for error messages.
fn dispatch_key_for(dispatch: &Dispatch, ctx: &Ctx, field: &str) -> Result<String, EngineError> {
    let mut first_key = None;
    for name in dispatch.on.fields() {
        let scalar = ctx
            .scalars
            .get(name)
            .cloned()
            .ok_or_else(|| EngineError::Internal {
                field: field.to_string(),
                reason: format!("dispatch.on references unknown field '{name}'"),
            })?;
        let key = scalar.dispatch_key();
        if dispatch.map.contains_key(&key) {
            return Ok(key);
        }
        first_key.get_or_insert(key);
    }
    first_key.ok_or_else(|| EngineError::Internal {
        field: field.to_string(),
        reason: "dispatch.on is empty".to_string(),
    })
}

fn decode_variant(
    on: &str,
    cases: &HashMap<String, VariantCase>,
    default: &Option<VariantCase>,
    endian: Endianness,
    field: &str,
    cursor: &mut BitCursor,
    ctx: &mut Ctx,
) -> Result<FieldValue, EngineError> {
    let scalar = ctx
        .scalars
        .get(on)
        .cloned()
        .ok_or_else(|| EngineError::Internal {
            field: field.to_string(),
            reason: format!("variant.on references unknown field '{on}'"),
        })?;
    let key = scalar.dispatch_key();
    if let Some(case) = cases.get(&key) {
        let fields = decode_fields(&case.fields, field, endian, cursor, ctx)?;
        return Ok(FieldValue::Variant { case: key, fields });
    }
    if let Some(default_case) = default {
        let fields = decode_fields(&default_case.fields, field, endian, cursor, ctx)?;
        return Ok(FieldValue::Variant {
            case: "default".to_string(),
            fields,
        });
    }
    Err(EngineError::VariantNoMatch {
        field: field.to_string(),
        value: key,
    })
}

fn decode_field_kind(
    kind: &FieldKind,
    length: &Option<Length>,
    endian: Endianness,
    field: &str,
    cursor: &mut BitCursor,
    ctx: &mut Ctx,
) -> Result<FieldValue, EngineError> {
    match kind {
        FieldKind::U8 => decode_uint(length, 8, endian, field, cursor, ctx)
            .map(|value| FieldValue::UInt { value }),
        FieldKind::U16 => decode_uint(length, 16, endian, field, cursor, ctx)
            .map(|value| FieldValue::UInt { value }),
        FieldKind::U32 => decode_uint(length, 32, endian, field, cursor, ctx)
            .map(|value| FieldValue::UInt { value }),
        FieldKind::U64 => decode_uint(length, 64, endian, field, cursor, ctx)
            .map(|value| FieldValue::UInt { value }),
        FieldKind::I8 => {
            decode_uint(length, 8, endian, field, cursor, ctx).map(|raw| FieldValue::Int {
                value: sign_extend(raw, 8),
            })
        }
        FieldKind::I16 => {
            decode_uint(length, 16, endian, field, cursor, ctx).map(|raw| FieldValue::Int {
                value: sign_extend(raw, 16),
            })
        }
        FieldKind::I32 => {
            decode_uint(length, 32, endian, field, cursor, ctx).map(|raw| FieldValue::Int {
                value: sign_extend(raw, 32),
            })
        }
        FieldKind::I64 => {
            decode_uint(length, 64, endian, field, cursor, ctx).map(|raw| FieldValue::Int {
                value: sign_extend(raw, 64),
            })
        }
        FieldKind::Bytes => {
            let n = resolve_byte_length(length, field, cursor, ctx)?;
            let bytes = cursor.read_bytes(field, n)?;
            ctx.blobs.insert(field.to_string(), bytes.to_vec());
            Ok(FieldValue::bytes(bytes))
        }
        FieldKind::String {
            encoding,
            null_terminated,
        } => decode_string(encoding, *null_terminated, length, field, cursor, ctx),
        FieldKind::Enum {
            base_type,
            values,
            default,
        } => decode_enum(
            *base_type, values, default, length, endian, field, cursor, ctx,
        ),
        FieldKind::Flags { bits } => decode_flags(bits, length, endian, field, cursor, ctx),
        FieldKind::Struct { fields } => {
            let sub = decode_fields(fields, field, endian, cursor, ctx)?;
            Ok(FieldValue::Struct { fields: sub })
        }
        FieldKind::Array { element, repeat } => {
            decode_array(element, repeat, length, endian, field, cursor, ctx)
        }
        FieldKind::ProtocolRef { dispatch } => {
            decode_protocol_ref(dispatch, length, field, cursor, ctx)
        }
        FieldKind::Variant { on, cases, default } => {
            decode_variant(on, cases, default, endian, field, cursor, ctx)
        }
    }
}

fn register_scalar(path: &str, value: &FieldValue, ctx: &mut Ctx) {
    let scalar = match value {
        FieldValue::UInt { value } => Scalar::UInt(*value),
        FieldValue::Int { value } => Scalar::Int(*value),
        FieldValue::Enum { raw, name } => Scalar::Enum {
            raw: *raw,
            name: name.clone(),
        },
        FieldValue::Bool { value } => Scalar::Bool(*value),
        _ => return,
    };
    ctx.scalars.insert(path.to_string(), scalar);
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// CRC-32 (IEEE 802.3, reflected) as used by Ethernet FCS and many file formats.
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Build the IPv4 TCP/UDP pseudo-header (RFC 792/768) prepended to the transport
/// segment for checksum computation. Returns `None` when enclosing-layer fields
/// aren't in scope (e.g. TCP decoded standalone).
fn ipv4_tcp_udp_pseudo_header(frame_len: usize, ctx: &Ctx) -> Option<Vec<u8>> {
    let src = ctx.blobs.get("src_addr")?;
    let dst = ctx.blobs.get("dst_addr")?;
    if src.len() != 4 || dst.len() != 4 {
        return None;
    }
    let protocol = ctx.scalars.get("protocol")?.as_u64()?;
    let seg_len = u16::try_from(frame_len).ok()?;
    let mut ph = Vec::with_capacity(12);
    ph.extend_from_slice(src);
    ph.extend_from_slice(dst);
    ph.push(0);
    ph.push(protocol as u8);
    ph.extend_from_slice(&seg_len.to_be_bytes());
    Some(ph)
}

fn compute_checksum(
    validate: &Validate,
    field: &str,
    this_raw: u64,
    frame: &[u8],
    ctx: &Ctx,
) -> Result<Option<ChecksumResult>, EngineError> {
    let algorithm = validate
        .algorithm
        .clone()
        .unwrap_or_else(|| "none".to_string());
    if algorithm == "none" {
        return Ok(None);
    }
    // UDP over IPv4 may transmit an all-zero checksum meaning "not computed" (RFC 768).
    if validate.allow_zero_checksum && this_raw == 0 {
        return Ok(None);
    }

    let (from_bit, _) = *ctx
        .positions
        .get(&validate.over.from.field)
        .ok_or_else(|| EngineError::Internal {
            field: field.to_string(),
            reason: "validate.over.from did not resolve to a decoded position".to_string(),
        })?;
    let (to_bit, to_len) =
        *ctx.positions
            .get(&validate.over.to.field)
            .ok_or_else(|| EngineError::Internal {
                field: field.to_string(),
                reason: "validate.over.to did not resolve to a decoded position".to_string(),
            })?;

    if from_bit % 8 != 0 || to_bit % 8 != 0 {
        return Ok(None);
    }
    let start = (from_bit / 8) as usize;
    let end_bit = if validate.over.to.exclusive {
        to_bit
    } else {
        to_bit + to_len
    };
    let end = (end_bit / 8) as usize;
    if end > frame.len() || start > end {
        return Err(EngineError::Internal {
            field: field.to_string(),
            reason: "checksum range fell outside the decoded frame".to_string(),
        });
    }
    // If the checksum field itself lies inside the validated range (ICMP-style: the
    // checksum covers the whole message including its own bytes), zero those bytes so
    // the field doesn't contribute to its own computation. Schemas that exclude the
    // field via `to: { exclusive: true }` never hit this path.
    let range = &frame[start..end];
    let mut range_buf = range.to_vec();
    if let Some(&(cs_bit, cs_len)) = ctx.positions.get(field) {
        if cs_bit % 8 == 0 && cs_len % 8 == 0 {
            let cs_rel_start = (cs_bit / 8) as i64 - start as i64;
            let cs_rel_end = ((cs_bit + cs_len) / 8) as i64 - start as i64;
            if cs_rel_start >= 0 && cs_rel_end <= range_buf.len() as i64 {
                for b in &mut range_buf[cs_rel_start as usize..cs_rel_end as usize] {
                    *b = 0;
                }
            }
        }
    }
    let range = range_buf.as_slice();
    let mut owned: Vec<u8>;

    match algorithm.as_str() {
        "internet_checksum" => {
            let data: &[u8] = if let Some(recipe) = validate.pseudo_header.as_deref() {
                match recipe {
                    "ipv4_tcp_udp" => {
                        let Some(ph) = ipv4_tcp_udp_pseudo_header(frame.len(), ctx) else {
                            // Standalone transport decode (no enclosing IPv4) — can't verify.
                            return Ok(None);
                        };
                        owned = ph;
                        owned.extend_from_slice(range);
                        owned.as_slice()
                    }
                    _ => return Ok(None),
                }
            } else {
                range
            };
            let computed = internet_checksum(data) as u64;
            Ok(Some(ChecksumResult {
                algorithm,
                computed,
                expected: this_raw,
                valid: computed == this_raw,
            }))
        }
        "crc32" => {
            if validate.pseudo_header.is_some() {
                return Ok(None);
            }
            let computed = crc32_ieee(range) as u64;
            Ok(Some(ChecksumResult {
                algorithm,
                computed,
                expected: this_raw,
                valid: computed == this_raw,
            }))
        }
        // Unknown algorithm name: surface nothing rather than a false pass/fail.
        _ => Ok(None),
    }
}

fn decode_fields(
    fields: &[Field],
    prefix: &str,
    default_endian: Endianness,
    cursor: &mut BitCursor,
    ctx: &mut Ctx,
) -> Result<Vec<DecodedField>, EngineError> {
    let mut out = Vec::with_capacity(fields.len());
    // `validate.over.to` is allowed to name a field later in the same scope (e.g. a header
    // checksum covering address fields decoded after it), so checksums can't be computed
    // inline — defer them until every field in this scope has a recorded position.
    let mut pending_checksums = Vec::new();

    for f in fields {
        let path = path_of(prefix, &f.name);

        if let Some(when) = &f.when {
            let scalar = ctx
                .scalars
                .get(&when.field)
                .ok_or_else(|| EngineError::Internal {
                    field: path.clone(),
                    reason: format!("when references unknown field '{}'", when.field),
                })?;
            if !scalar.matches_condition(when) {
                continue;
            }
        }

        if let Some(offset) = &f.offset {
            let byte = match &offset.byte {
                OffsetByte::Literal(b) => *b,
                OffsetByte::Field { field: offset_ref } => ctx.lookup_uint(offset_ref, &path)?,
            };
            cursor.seek_bits(&path, byte * 8 + offset.bit as u64)?;
        }

        let endian = f.endianness.unwrap_or(default_endian);
        let start_bit = cursor.bit_pos();
        let value = decode_field_kind(&f.kind, &f.length, endian, &path, cursor, ctx)?;
        let bit_length = cursor.bit_pos() - start_bit;

        ctx.positions.insert(path.clone(), (start_bit, bit_length));
        register_scalar(&path, &value, ctx);

        if let Some(v) = &f.validate {
            pending_checksums.push((
                out.len(),
                path.clone(),
                v.clone(),
                value.as_u64().unwrap_or(0),
            ));
        }

        out.push(DecodedField {
            name: f.name.clone(),
            value,
            bit_offset: start_bit,
            bit_length,
            checksum: None,
        });
    }

    for (idx, path, validate, this_raw) in pending_checksums {
        out[idx].checksum = compute_checksum(&validate, &path, this_raw, cursor.data(), ctx)?;
    }

    Ok(out)
}

/// Decode `data` as an instance of `schema`'s top-level `fields` list, using `registry` to
/// resolve any `protocol_ref` children.
pub fn decode(
    schema: &Schema,
    data: &[u8],
    registry: &SchemaRegistry,
) -> Result<Vec<DecodedField>, EngineError> {
    decode_schema_bytes(schema, data, registry)
}

fn decode_schema_bytes(
    schema: &Schema,
    data: &[u8],
    registry: &SchemaRegistry,
) -> Result<Vec<DecodedField>, EngineError> {
    let mut cursor = BitCursor::new(data);
    let mut ctx = Ctx {
        registry,
        scalars: HashMap::new(),
        positions: HashMap::new(),
        blobs: HashMap::new(),
    };
    decode_fields(
        &schema.fields,
        "",
        schema.endianness.unwrap_or_default(),
        &mut cursor,
        &mut ctx,
    )
}
