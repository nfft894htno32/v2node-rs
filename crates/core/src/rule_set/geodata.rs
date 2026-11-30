use std::io::{self, BufRead, Seek, SeekFrom};

use prost::Message;
use prost::encoding::{WireType, decode_key, decode_varint};

use super::MAX_INPUT;
use crate::rules::{Compiler, Expression, IpRanges, MAX_ENTRIES, MAX_STRING_BYTES, invalid};

// Minimal bindings for Xray common/geodata/geodat.proto. Unknown enums remain
// numeric until validation; absent enum values keep the proto3 substring default.
#[derive(Clone, PartialEq, Message)]
struct Domain {
    #[prost(int32, tag = "1")]
    kind: i32,
    #[prost(string, tag = "2")]
    value: String,
    #[prost(message, repeated, tag = "3")]
    attributes: Vec<Attribute>,
}

#[derive(Clone, PartialEq, Message)]
struct Attribute {
    #[prost(string, tag = "1")]
    key: String,
    #[prost(oneof = "attribute::Value", tags = "2, 3")]
    value: Option<attribute::Value>,
}

mod attribute {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Value {
        #[prost(bool, tag = "2")]
        Bool(bool),
        #[prost(int64, tag = "3")]
        Integer(i64),
    }
}

#[derive(Clone, PartialEq, Message)]
struct Cidr {
    #[prost(bytes = "vec", tag = "1")]
    ip: Vec<u8>,
    #[prost(uint32, tag = "2")]
    prefix: u32,
}

enum Field<'a> {
    Bytes(&'a [u8]),
    Number(u64),
}

// Scan framing with Prost's wire primitives, borrowing unselected categories.
// Strict field checks happen before Message::decode can discard unknown fields.
fn fields<'a>(
    mut bytes: &'a [u8],
    mut visit: impl FnMut(u32, Field<'a>) -> io::Result<()>,
) -> io::Result<()> {
    while !bytes.is_empty() {
        let (tag, wire) = decode_key(&mut bytes).map_err(|e| invalid(e.to_string()))?;
        let value = match wire {
            WireType::Varint => {
                Field::Number(decode_varint(&mut bytes).map_err(|e| invalid(e.to_string()))?)
            }
            WireType::LengthDelimited => {
                let len = decode_varint(&mut bytes).map_err(|e| invalid(e.to_string()))?;
                let len = usize::try_from(len).map_err(|_| invalid("DAT length overflow"))?;
                if len > bytes.len() {
                    return Err(invalid("truncated DAT field"));
                }
                let (value, remaining) = bytes.split_at(len);
                bytes = remaining;
                Field::Bytes(value)
            }
            _ => return Err(invalid("unsupported DAT wire type")),
        };
        visit(tag, value)?;
    }
    Ok(())
}

fn selector(value: &str, category: bool) -> io::Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_') || (category && b == b'!')
        })
        || value.starts_with('!')
    {
        return Err(invalid(
            "invalid DAT selector; use a literal category code and separate boolean attributes",
        ));
    }
    Ok(())
}

struct StreamCursor<'a, R> {
    reader: &'a mut R,
    remaining: u64,
}

impl<'a, R: BufRead + Seek> StreamCursor<'a, R> {
    fn new(reader: &'a mut R, remaining: u64) -> Self {
        Self { reader, remaining }
    }

    fn read_byte(&mut self) -> io::Result<u8> {
        if self.remaining == 0 {
            return Err(invalid("truncated DAT field"));
        }
        let buf = self.reader.fill_buf()?;
        if buf.is_empty() {
            return Err(invalid("truncated DAT field"));
        }
        let b = buf[0];
        self.reader.consume(1);
        self.remaining -= 1;
        Ok(b)
    }

    fn read_varint(&mut self) -> io::Result<u64> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.read_byte()?;
            if shift == 63 && b > 1 {
                return Err(invalid("invalid DAT varint"));
            }
            value |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(invalid("invalid DAT varint"))
    }

    fn read_key(&mut self) -> io::Result<Option<(u32, WireType)>> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let raw = self.read_varint()?;
        let wire = match raw & 0x07 {
            0 => WireType::Varint,
            2 => WireType::LengthDelimited,
            1 | 3 | 4 | 5 => return Err(invalid("unsupported DAT wire type")),
            _ => return Err(invalid("invalid DAT wire type")),
        };
        let tag = u32::try_from(raw >> 3).map_err(|_| invalid("invalid DAT field tag"))?;
        if tag == 0 {
            return Err(invalid("invalid DAT field tag"));
        }
        Ok(Some((tag, wire)))
    }

    fn skip_bytes(&mut self, len: u64) -> io::Result<()> {
        if len > self.remaining {
            return Err(invalid("truncated DAT field"));
        }
        let mut rem = len;
        while rem > 0 {
            let step = rem.min(i64::MAX as u64) as i64;
            self.reader.seek_relative(step)?;
            rem -= step as u64;
        }
        self.remaining -= len;
        Ok(())
    }

    fn read_into(&mut self, len: u64, max_len: usize, buf: &mut Vec<u8>) -> io::Result<()> {
        if len > self.remaining {
            return Err(invalid("truncated DAT field"));
        }
        let len = usize::try_from(len).map_err(|_| invalid("DAT length overflow"))?;
        if len > max_len {
            return Err(invalid("DAT field exceeds maximum size"));
        }
        buf.clear();
        buf.resize(len, 0);
        self.reader.read_exact(buf).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                invalid("truncated DAT field")
            } else {
                e
            }
        })?;
        self.remaining -= len as u64;
        Ok(())
    }
}

pub(super) fn decode(
    bytes: &[u8],
    geoip: bool,
    code: &str,
    attributes: &[String],
    budget: &mut Compiler,
) -> io::Result<Expression> {
    let mut cursor = io::Cursor::new(bytes);
    decode_reader(&mut cursor, bytes.len() as u64, geoip, code, attributes, budget)
}

pub(super) fn decode_reader<R: BufRead + Seek>(
    reader: &mut R,
    total_len: u64,
    geoip: bool,
    code: &str,
    attributes: &[String],
    budget: &mut Compiler,
) -> io::Result<Expression> {
    selector(code, true)?;
    for attr in attributes {
        selector(attr, false)?;
    }
    if geoip && !attributes.is_empty() {
        return Err(invalid("GeoIP has no attribute filters"));
    }

    let mut selected: Option<Expression> = None;
    let mut file_cursor = StreamCursor::new(reader, total_len);
    let mut code_buf = Vec::with_capacity(128);
    let mut item_buf = Vec::with_capacity(1024);

    while let Some((tag, wire)) = file_cursor.read_key()? {
        if (tag, wire) != (1, WireType::LengthDelimited) {
            return Err(invalid("unsupported DAT list field"));
        }
        let cat_len = file_cursor.read_varint()?;
        if cat_len > file_cursor.remaining {
            return Err(invalid("truncated DAT field"));
        }
        file_cursor.remaining -= cat_len;
        let cat_start = file_cursor.reader.stream_position()?;

        let cat_expr = scan_category(
            file_cursor.reader,
            cat_start,
            cat_len,
            geoip,
            code,
            attributes,
            budget,
            selected.is_some(),
            &mut code_buf,
            &mut item_buf,
        )?;
        if let Some(expr) = cat_expr {
            selected = Some(expr);
        }
    }

    selected.ok_or_else(|| invalid(format!("DAT category {code:?} not found")))
}

#[allow(clippy::too_many_arguments)]
fn scan_category<R: BufRead + Seek>(
    reader: &mut R,
    cat_start: u64,
    cat_len: u64,
    geoip: bool,
    target_code: &str,
    attributes: &[String],
    budget: &mut Compiler,
    already_selected: bool,
    code_buf: &mut Vec<u8>,
    item_buf: &mut Vec<u8>,
) -> io::Result<Option<Expression>> {
    let mut cat_cursor = StreamCursor::new(reader, cat_len);
    let mut code_seen = false;
    let mut matched: Option<bool> = None;
    let mut saw_early_meta = false;

    let mut count = 0usize;
    let mut rules = Vec::new();
    let mut ips = IpRanges::default();
    let mut invert: Option<bool> = None;

    while let Some((tag, wire)) = cat_cursor.read_key()? {
        match (tag, wire) {
            (1, WireType::LengthDelimited) if !code_seen => {
                code_seen = true;
                let len = cat_cursor.read_varint()?;
                cat_cursor.read_into(len, MAX_STRING_BYTES, code_buf)?;
                let cat_code =
                    std::str::from_utf8(code_buf).map_err(|_| invalid("invalid DAT category code"))?;
                let is_match = cat_code.eq_ignore_ascii_case(target_code);
                if is_match && already_selected {
                    return Err(invalid("duplicate selected DAT category"));
                }
                matched = Some(is_match);
                if is_match && saw_early_meta {
                    // Non-canonical protobuf field order (items/reverse before code):
                    // rewind and parse the matched category from the beginning.
                    reader.seek(SeekFrom::Start(cat_start))?;
                    let expr = parse_selected_category(
                        reader, cat_len, geoip, attributes, budget, code_buf, item_buf,
                    )?;
                    return Ok(Some(expr));
                }
            }
            (2, WireType::LengthDelimited) => {
                let item_len = cat_cursor.read_varint()?;
                match matched {
                    Some(true) => {
                        count += 1;
                        if count > MAX_ENTRIES {
                            return Err(invalid("DAT entry limit exceeded"));
                        }
                        let item_usize = usize::try_from(item_len)
                            .map_err(|_| invalid("DAT length overflow"))?;
                        budget.charge(item_usize.saturating_mul(8).saturating_add(256), 1)?;
                        cat_cursor.read_into(item_len, MAX_INPUT, item_buf)?;
                        if geoip {
                            cidr(item_buf, &mut ips)?;
                        } else if let Some(rule) = domain(item_buf, attributes, budget)? {
                            rules.push(rule);
                        }
                    }
                    Some(false) => {
                        cat_cursor.skip_bytes(item_len)?;
                    }
                    None => {
                        saw_early_meta = true;
                        cat_cursor.skip_bytes(item_len)?;
                    }
                }
            }
            (3, WireType::Varint) if geoip => {
                let value = cat_cursor.read_varint()?;
                if value > 1 {
                    return Err(invalid("unsupported or duplicate DAT category field"));
                }
                match matched {
                    Some(true) => {
                        if invert.is_some() {
                            return Err(invalid("duplicate or unsupported DAT category field"));
                        }
                        invert = Some(value != 0);
                    }
                    Some(false) => {}
                    None => {
                        saw_early_meta = true;
                    }
                }
            }
            _ => {
                return Err(invalid("unsupported or duplicate DAT category field"));
            }
        }
    }

    if !code_seen {
        return Err(invalid("DAT category has no code"));
    }
    if matched == Some(true) {
        Ok(Some(if geoip {
            Expression::Ranges(ips, false).inverted(invert.unwrap_or(false))
        } else {
            Expression::or(rules)
        }))
    } else {
        Ok(None)
    }
}

fn parse_selected_category<R: BufRead + Seek>(
    reader: &mut R,
    cat_len: u64,
    geoip: bool,
    attributes: &[String],
    budget: &mut Compiler,
    code_buf: &mut Vec<u8>,
    item_buf: &mut Vec<u8>,
) -> io::Result<Expression> {
    let mut cat_cursor = StreamCursor::new(reader, cat_len);
    let mut code_seen = false;
    let mut count = 0usize;
    let mut rules = Vec::new();
    let mut ips = IpRanges::default();
    let mut invert: Option<bool> = None;

    while let Some((tag, wire)) = cat_cursor.read_key()? {
        match (tag, wire) {
            (1, WireType::LengthDelimited) if !code_seen => {
                code_seen = true;
                let len = cat_cursor.read_varint()?;
                cat_cursor.read_into(len, MAX_STRING_BYTES, code_buf)?;
            }
            (3, WireType::Varint) if geoip && invert.is_none() => {
                let value = cat_cursor.read_varint()?;
                if value > 1 {
                    return Err(invalid("duplicate or unsupported DAT category field"));
                }
                invert = Some(value != 0);
            }
            (2, WireType::LengthDelimited) => {
                let item_len = cat_cursor.read_varint()?;
                count += 1;
                if count > MAX_ENTRIES {
                    return Err(invalid("DAT entry limit exceeded"));
                }
                let item_usize =
                    usize::try_from(item_len).map_err(|_| invalid("DAT length overflow"))?;
                budget.charge(item_usize.saturating_mul(8).saturating_add(256), 1)?;
                cat_cursor.read_into(item_len, MAX_INPUT, item_buf)?;
                if geoip {
                    cidr(item_buf, &mut ips)?;
                } else if let Some(rule) = domain(item_buf, attributes, budget)? {
                    rules.push(rule);
                }
            }
            _ => return Err(invalid("duplicate or unsupported DAT category field")),
        }
    }

    Ok(if geoip {
        Expression::Ranges(ips, false).inverted(invert.unwrap_or(false))
    } else {
        Expression::or(rules)
    })
}

fn domain(
    bytes: &[u8],
    attributes: &[String],
    budget: &mut Compiler,
) -> io::Result<Option<Expression>> {
    let mut kind_seen = false;
    let mut value_seen = false;
    fields(bytes, |tag, field| {
        match (tag, field) {
            (1, Field::Number(0..=3)) if !kind_seen => kind_seen = true,
            (2, Field::Bytes(value)) if !value_seen => {
                value_seen = true;
                if value.is_empty() || value.len() > MAX_STRING_BYTES {
                    return Err(invalid("invalid DAT domain value length"));
                }
            }
            (3, Field::Bytes(attr)) => {
                // Prost grows the repeated field geometrically; include old and
                // new vector storage before decoding even an empty attribute.
                budget.charge(4 * std::mem::size_of::<Attribute>(), 1)?;
                validate_attribute(attr)?;
            }
            _ => return Err(invalid("unsupported DAT domain field or enum")),
        }
        Ok(())
    })?;
    let domain = Domain::decode(bytes).map_err(|e| invalid(e.to_string()))?;
    if domain.value.is_empty() || !domain.value.is_ascii() {
        return Err(invalid(
            "DAT domains require nonempty ASCII A-label spelling",
        ));
    }
    if !attributes.iter().all(|key| {
        domain.attributes.iter().any(|a| {
            a.key.eq_ignore_ascii_case(key) && a.value == Some(attribute::Value::Bool(true))
        })
    }) {
        return Ok(None);
    }
    let v = vec![domain.value];
    Ok(Some(match domain.kind {
        0 => Expression::DomainKeyword(v),
        1 => Expression::DomainRegex(v),
        2 => Expression::DomainSuffix(v),
        3 => Expression::Domain(v),
        _ => return Err(invalid("unsupported DAT domain enum")),
    }))
}

fn validate_attribute(bytes: &[u8]) -> io::Result<()> {
    let mut key_seen = false;
    let mut value_seen = false;
    fields(bytes, |tag, field| {
        match (tag, field) {
            (1, Field::Bytes(key)) if key.len() <= 128 && !key_seen => key_seen = true,
            (2, Field::Number(0 | 1)) | (3, Field::Number(_)) if !value_seen => {
                value_seen = true;
            }
            _ => return Err(invalid("unsupported or duplicate DAT attribute field")),
        }
        Ok(())
    })
}

fn cidr(bytes: &[u8], ranges: &mut IpRanges) -> io::Result<()> {
    let mut ip_seen = false;
    let mut prefix_seen = false;
    fields(bytes, |tag, field| {
        match (tag, field) {
            (1, Field::Bytes(ip)) if matches!(ip.len(), 4 | 16) && !ip_seen => ip_seen = true,
            (2, Field::Number(0..=128)) if !prefix_seen => prefix_seen = true,
            _ => return Err(invalid("unsupported DAT CIDR field")),
        }
        Ok(())
    })?;
    let cidr = Cidr::decode(bytes).map_err(|e| invalid(e.to_string()))?;
    match cidr.ip.len() {
        4 if cidr.prefix <= 32 => {
            let ip = u32::from_be_bytes(cidr.ip.as_slice().try_into().unwrap());
            let mask = u32::MAX.checked_shl(32 - cidr.prefix).unwrap_or(0);
            ranges.add_v4(ip & mask, ip | !mask)
        }
        16 if cidr.prefix <= 128 => {
            let ip = u128::from_be_bytes(cidr.ip.as_slice().try_into().unwrap());
            let mask = u128::MAX.checked_shl(128 - cidr.prefix).unwrap_or(0);
            ranges.add_v6(ip & mask, ip | !mask)
        }
        _ => Err(invalid("invalid DAT CIDR family or prefix")),
    }
}

#[cfg(test)]
mod tests;
