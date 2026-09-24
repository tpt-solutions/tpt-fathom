//! Static (schema-shape) validation, run once at load time.
//!
//! This never inspects packet bytes — it only checks that the schema is internally
//! consistent: no duplicate names, every reference (`length_ref`, `when.field`, `variant.on`,
//! checksum `from`/`to`) points at a field that exists, is in scope, and has a compatible
//! type. See "Validation performed at load time" in `docs/SCHEMA.md`.

use std::collections::HashMap;

use crate::error::ValidationError;
use crate::types::{
    BitRange, BytesValue, Condition, EnumKey, Field, FieldKind, Length, OffsetByte, Repeat, Schema,
    UntilKind,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TypeInfo {
    UnsignedInt,
    SignedInt,
    Bool,
    Enum,
    Other,
}

impl TypeInfo {
    fn is_integer_like(self) -> bool {
        matches!(
            self,
            TypeInfo::UnsignedInt | TypeInfo::SignedInt | TypeInfo::Enum
        )
    }
}

#[derive(Debug, Clone)]
struct Symbol {
    order: usize,
    type_info: TypeInfo,
}

/// Validate a fully-parsed [`Schema`], collecting every violation rather than stopping at
/// the first one.
pub fn validate(schema: &Schema) -> Result<(), Vec<ValidationError>> {
    let mut errors = Vec::new();
    let mut symbols: HashMap<String, Symbol> = HashMap::new();
    let mut order = 0usize;

    collect_symbols(&schema.fields, "", &mut order, &mut symbols, &mut errors);
    check_fields(&schema.fields, "", &symbols, &mut errors);

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn path_of(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}.{name}")
    }
}

/// Pass 1: walk the whole tree recording every addressable field's declaration order and
/// type, and flagging duplicate names within each scope. Nested `struct`/`flags` fields are
/// addressable via dotted paths (`tcp_flags.urg`); `array` elements and `variant` cases are
/// not (nothing in the format currently needs to reference into them from outside).
fn collect_symbols(
    fields: &[Field],
    prefix: &str,
    order: &mut usize,
    symbols: &mut HashMap<String, Symbol>,
    errors: &mut Vec<ValidationError>,
) {
    let scope_label = if prefix.is_empty() {
        "the top-level `fields` list".to_string()
    } else {
        format!("struct '{prefix}'")
    };
    let mut seen = std::collections::HashSet::new();

    for field in fields {
        if !seen.insert(field.name.clone()) {
            errors.push(ValidationError::DuplicateField {
                scope: scope_label.clone(),
                name: field.name.clone(),
            });
        }

        let path = path_of(prefix, &field.name);
        let this_order = *order;
        *order += 1;

        let type_info = match &field.kind {
            FieldKind::U8 | FieldKind::U16 | FieldKind::U32 | FieldKind::U64 => {
                TypeInfo::UnsignedInt
            }
            FieldKind::I8 | FieldKind::I16 | FieldKind::I32 | FieldKind::I64 => TypeInfo::SignedInt,
            FieldKind::Enum { .. } => TypeInfo::Enum,
            FieldKind::Bytes | FieldKind::String { .. } => TypeInfo::Other,
            FieldKind::Flags { bits } => {
                for bit in bits {
                    let bit_path = path_of(&path, &bit.name);
                    let bit_type = match bit.range {
                        BitRange::Single { .. } => TypeInfo::Bool,
                        BitRange::Range { .. } => TypeInfo::UnsignedInt,
                    };
                    symbols.insert(
                        bit_path,
                        Symbol {
                            order: this_order,
                            type_info: bit_type,
                        },
                    );
                }
                TypeInfo::Other
            }
            FieldKind::Struct { fields } => {
                collect_symbols(fields, &path, order, symbols, errors);
                TypeInfo::Other
            }
            FieldKind::Array { element, .. } => {
                // Element struct fields are addressable as `<array>.element.<name>` for
                // `length_ref`/`when`/`stop_when` made from inside the element.
                if let FieldKind::Struct {
                    fields: element_fields,
                } = &element.kind
                {
                    let elem_path = path_of(&path, "element");
                    collect_symbols(element_fields, &elem_path, order, symbols, errors);
                }
                TypeInfo::Other
            }
            FieldKind::ProtocolRef { .. } => TypeInfo::Other,
            FieldKind::Variant { cases, default, .. } => {
                for case in cases.values() {
                    collect_symbols(&case.fields, &path, order, symbols, errors);
                }
                if let Some(default) = default {
                    collect_symbols(&default.fields, &path, order, symbols, errors);
                }
                TypeInfo::Other
            }
        };

        symbols.insert(
            path,
            Symbol {
                order: this_order,
                type_info,
            },
        );
    }
}

fn resolve<'a>(symbols: &'a HashMap<String, Symbol>, reference: &str) -> Option<&'a Symbol> {
    symbols.get(reference)
}

fn require_earlier_integer(
    field_path: &str,
    reference: &str,
    field_order: usize,
    symbols: &HashMap<String, Symbol>,
    errors: &mut Vec<ValidationError>,
) {
    match resolve(symbols, reference) {
        None => errors.push(ValidationError::UnknownFieldRef {
            field: field_path.to_string(),
            reference: reference.to_string(),
        }),
        Some(sym) if sym.order >= field_order => errors.push(ValidationError::UnknownFieldRef {
            field: field_path.to_string(),
            reference: reference.to_string(),
        }),
        Some(sym) if !sym.type_info.is_integer_like() => {
            errors.push(ValidationError::NonIntegerFieldRef {
                field: field_path.to_string(),
                reference: reference.to_string(),
            })
        }
        Some(_) => {}
    }
}

fn require_exists(
    field_path: &str,
    reference: &str,
    symbols: &HashMap<String, Symbol>,
    errors: &mut Vec<ValidationError>,
) {
    if resolve(symbols, reference).is_none() {
        errors.push(ValidationError::UnknownFieldRef {
            field: field_path.to_string(),
            reference: reference.to_string(),
        });
    }
}

fn check_length(
    field_path: &str,
    field_order: usize,
    length: &Length,
    symbols: &HashMap<String, Symbol>,
    errors: &mut Vec<ValidationError>,
) {
    match length {
        Length::Bits { bits } => {
            if *bits == 0 {
                errors.push(ValidationError::ZeroLength {
                    field: field_path.to_string(),
                    kind: "bits",
                });
            }
        }
        Length::Bytes { bytes } => match bytes {
            BytesValue::Fixed(0) => errors.push(ValidationError::ZeroLength {
                field: field_path.to_string(),
                kind: "bytes",
            }),
            BytesValue::Fixed(_) => {}
            BytesValue::Symbol(s) if s == "until_end" => {}
            BytesValue::Symbol(_) => errors.push(ValidationError::InvalidBytesLength {
                field: field_path.to_string(),
            }),
        },
        Length::LengthRef { length_ref, .. }
        | Length::UntilRef {
            until_ref: length_ref,
        } => {
            require_earlier_integer(field_path, length_ref, field_order, symbols, errors);
        }
    }
}

fn is_until_end(length: &Length) -> bool {
    matches!(
        length,
        Length::Bytes {
            bytes: BytesValue::Symbol(s)
        } if s == "until_end"
    )
}

/// `stop_when` names a field of the array's *element* (local name), not a schema-root path.
fn check_element_condition(
    array_path: &str,
    element: &crate::types::ElementSchema,
    cond: &Condition,
    symbols: &HashMap<String, Symbol>,
    errors: &mut Vec<ValidationError>,
) {
    let FieldKind::Struct { fields } = &element.kind else {
        // Scalar/non-struct elements have no named subfields to match against.
        return;
    };
    let elem_path = path_of(array_path, "element");
    let full = path_of(&elem_path, &cond.field);
    if !symbols.contains_key(&full) && !fields.iter().any(|f| f.name == cond.field) {
        errors.push(ValidationError::UnknownFieldRef {
            field: array_path.to_string(),
            reference: cond.field.clone(),
        });
    }
}

fn check_bit_ranges(
    field_path: &str,
    bits: &[crate::types::BitSpec],
    errors: &mut Vec<ValidationError>,
) {
    let mut used = Vec::new();
    let mut invalid = false;
    for bit in bits {
        let (lo, hi) = match bit.range {
            BitRange::Single { bit } => (bit, bit),
            BitRange::Range { bits: (a, b) } => {
                if a > b {
                    invalid = true;
                    continue;
                }
                (a, b)
            }
        };
        for &(existing_lo, existing_hi) in &used {
            if lo <= existing_hi && existing_lo <= hi {
                invalid = true;
            }
        }
        used.push((lo, hi));
    }
    if invalid {
        errors.push(ValidationError::InvalidBitRanges {
            field: field_path.to_string(),
        });
    }
}

fn parse_enum_key(key: &str) -> Option<u64> {
    if let Some(hex) = key.strip_prefix("0x").or_else(|| key.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        key.parse::<u64>().ok()
    }
}

fn check_enum_values(
    field_path: &str,
    values: &HashMap<EnumKey, String>,
    errors: &mut Vec<ValidationError>,
) {
    let mut seen = std::collections::HashSet::new();
    for key in values.keys() {
        let parsed = match key {
            EnumKey::Int(v) => Some(*v),
            EnumKey::Str(s) => parse_enum_key(s),
        };
        match parsed {
            None => errors.push(ValidationError::InvalidEnumKey {
                field: field_path.to_string(),
                key: match key {
                    EnumKey::Int(v) => v.to_string(),
                    EnumKey::Str(s) => s.clone(),
                },
            }),
            Some(v) => {
                if !seen.insert(v) {
                    errors.push(ValidationError::DuplicateEnumValue {
                        field: field_path.to_string(),
                        value: v,
                    });
                }
            }
        }
    }
}

/// Pass 2: walk the tree again, checking every field's own constraints and references
/// against the symbol table built in pass 1.
fn check_fields(
    fields: &[Field],
    prefix: &str,
    symbols: &HashMap<String, Symbol>,
    errors: &mut Vec<ValidationError>,
) {
    for (idx, field) in fields.iter().enumerate() {
        let path = path_of(prefix, &field.name);
        let field_order = symbols.get(&path).map(|s| s.order).unwrap_or(usize::MAX);
        let is_last = idx + 1 == fields.len();

        if let Some(length) = &field.length {
            check_length(&path, field_order, length, symbols, errors);
            if is_until_end(length) && !is_last {
                errors.push(ValidationError::UntilEndNotLast {
                    field: path.clone(),
                });
            }
        }

        if let Some(when) = &field.when {
            require_exists(&path, &when.field, symbols, errors);
        }

        if let Some(offset) = &field.offset {
            if let OffsetByte::Field { field: offset_ref } = &offset.byte {
                require_earlier_integer(&path, offset_ref, field_order, symbols, errors);
            }
        }

        if let Some(validate) = &field.validate {
            require_exists(&path, &validate.over.from.field, symbols, errors);
            require_exists(&path, &validate.over.to.field, symbols, errors);
        }

        match &field.kind {
            FieldKind::Flags { bits } => {
                check_bit_ranges(&path, bits, errors);
            }
            FieldKind::Enum { values, .. } => {
                check_enum_values(&path, values, errors);
            }
            FieldKind::Struct { fields } => {
                check_fields(fields, &path, symbols, errors);
            }
            FieldKind::Array { element, repeat } => {
                match repeat {
                    Repeat::CountRef { count_ref } => {
                        require_earlier_integer(&path, count_ref, field_order, symbols, errors);
                    }
                    Repeat::Until {
                        until: UntilKind::EndOfField,
                        stop_when,
                    } => {
                        if field.length.is_none() {
                            errors.push(ValidationError::UntilEndOfFieldWithoutLength {
                                field: path.clone(),
                            });
                        }
                        if let Some(cond) = stop_when {
                            check_element_condition(&path, element, cond, symbols, errors);
                        }
                    }
                    Repeat::UntilStop { stop_when } => {
                        check_element_condition(&path, element, stop_when, symbols, errors);
                    }
                    Repeat::Count { .. } => {}
                }
                if let Some(element_length) = &element.length {
                    check_length(
                        &format!("{path}.element"),
                        field_order,
                        element_length,
                        symbols,
                        errors,
                    );
                }
                if let FieldKind::Struct {
                    fields: element_fields,
                } = &element.kind
                {
                    let elem_path = path_of(&path, "element");
                    check_fields(element_fields, &elem_path, symbols, errors);
                }
            }
            FieldKind::ProtocolRef { dispatch } => {
                for on in dispatch.on.fields() {
                    require_earlier_integer(&path, on, field_order, symbols, errors);
                }
                if dispatch.map.is_empty() {
                    errors.push(ValidationError::EmptyDispatchMap {
                        field: path.clone(),
                    });
                }
            }
            FieldKind::Variant { on, cases, default } => {
                require_earlier_integer(&path, on, field_order, symbols, errors);
                if cases.is_empty() {
                    errors.push(ValidationError::EmptyCases {
                        field: path.clone(),
                    });
                }
                for case in cases.values() {
                    check_fields(&case.fields, &path, symbols, errors);
                }
                if let Some(default) = default {
                    check_fields(&default.fields, &path, symbols, errors);
                }
            }
            FieldKind::U8
            | FieldKind::U16
            | FieldKind::U32
            | FieldKind::U64
            | FieldKind::I8
            | FieldKind::I16
            | FieldKind::I32
            | FieldKind::I64
            | FieldKind::Bytes
            | FieldKind::String { .. } => {}
        }
    }
}
