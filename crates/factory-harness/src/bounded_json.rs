//! Bounded JSON parsing for untrusted sandbox input.
//!
//! [`parse_bounded_json`] builds a `serde_json::Value` DOM exactly like
//! `serde_json::from_slice`, but aborts once the document exceeds a node
//! budget. Byte caps alone do not bound worker memory: an 8 MiB body of
//! `[0,0,0,...]` is millions of tiny DOM nodes, each costing far more
//! memory than its bytes, and that DOM is built in the worker process,
//! outside the sandbox memory limit. Counting nodes while parsing bounds
//! the DOM by the budget instead of by the input shape: string bytes are
//! already covered by the caller's byte cap, so the parsed tree stays
//! within roughly `MAX_JSON_NODES` small nodes plus the input bytes.

use std::cell::Cell;
use std::rc::Rc;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

/// Maximum number of DOM nodes [`parse_bounded_json`] will build by
/// default. A legitimate 8 MiB LLM request (thousands of messages whose
/// content is a handful of large strings) needs only tens of thousands
/// of nodes; `100_000` stops the densest legal input after roughly a
/// quarter of its bytes have been parsed, keeping the DOM to a few MB.
pub const MAX_JSON_NODES: usize = 100_000;

/// Why bounded parsing failed.
#[derive(Debug)]
pub enum BoundedJsonError {
    /// The document exceeded the node budget; parsing stopped early and
    /// the partially built DOM was dropped.
    TooManyNodes,
    /// The input was not well-formed JSON (including trailing data).
    Invalid(serde_json::Error),
}

impl std::fmt::Display for BoundedJsonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyNodes => write!(f, "JSON document exceeds the node budget"),
            Self::Invalid(err) => write!(f, "invalid JSON: {err}"),
        }
    }
}

impl std::error::Error for BoundedJsonError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TooManyNodes => None,
            Self::Invalid(err) => Some(err),
        }
    }
}

/// Parse `bytes` as JSON, refusing documents with more than `max_nodes`
/// DOM nodes. Callers treat any error like malformed JSON (the existing
/// fail-closed handling for unparseable bodies), so an over-budget body
/// is never materialized.
pub fn parse_bounded_json(bytes: &[u8], max_nodes: usize) -> Result<Value, BoundedJsonError> {
    let counter = Rc::new(Cell::new(0_usize));
    let seed = NodeSeed {
        counter: Rc::clone(&counter),
        max_nodes,
    };
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = match seed.deserialize(&mut deserializer) {
        Ok(value) => value,
        Err(err) => {
            // The visitor's custom error does not carry which limit
            // fired; the counter does.
            return Err(if counter.get() > max_nodes {
                BoundedJsonError::TooManyNodes
            } else {
                BoundedJsonError::Invalid(err)
            });
        }
    };
    deserializer.end().map_err(BoundedJsonError::Invalid)?;
    debug_assert!(counter.get() <= max_nodes);
    Ok(value)
}

struct NodeSeed {
    counter: Rc<Cell<usize>>,
    max_nodes: usize,
}

impl<'de> DeserializeSeed<'de> for NodeSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(NodeVisitor {
            counter: self.counter,
            max_nodes: self.max_nodes,
        })
    }
}

struct NodeVisitor {
    counter: Rc<Cell<usize>>,
    max_nodes: usize,
}

impl NodeVisitor {
    fn tick<E: de::Error>(&self) -> Result<(), E> {
        let next = self.counter.get() + 1;
        self.counter.set(next);
        if next > self.max_nodes {
            return Err(E::custom("JSON document exceeds the node budget"));
        }
        Ok(())
    }

    fn child_seed(&self) -> NodeSeed {
        NodeSeed {
            counter: Rc::clone(&self.counter),
            max_nodes: self.max_nodes,
        }
    }
}

impl<'de> Visitor<'de> for NodeVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        self.tick()?;
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        self.tick()?;
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        self.tick()?;
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        self.tick()?;
        Ok(serde_json::Number::from_f64(v).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        self.tick()?;
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        self.tick()?;
        Ok(Value::String(v))
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.tick()?;
        Ok(Value::Null)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.tick()?;
        Ok(Value::Null)
    }

    fn visit_some<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        self.child_seed().deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        self.tick()?;
        let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
        while let Some(item) = seq.next_element_seed(self.child_seed())? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        self.tick()?;
        let mut object = serde_json::Map::with_capacity(map.size_hint().unwrap_or(0));
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(self.child_seed())?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ordinary_documents() {
        let value = parse_bounded_json(br#"{"a":[1,true,null,"s"],"b":{"c":2.5}}"#, 100).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"a":[1,true,null,"s"],"b":{"c":2.5}})
        );
    }

    #[test]
    fn densest_input_is_refused_at_the_node_budget() {
        // `[0,0,...]` in ~1 MiB would be ~500k DOM nodes; the budget
        // stops parsing instead of materializing them.
        let mut body = Vec::with_capacity(1 << 20);
        body.push(b'[');
        for _ in 0..(1 << 19) {
            body.extend_from_slice(b"0,");
        }
        body.push(b'0');
        body.push(b']');
        assert!(matches!(
            parse_bounded_json(&body, MAX_JSON_NODES),
            Err(BoundedJsonError::TooManyNodes)
        ));
    }

    #[test]
    fn rejects_trailing_data_and_malformed_json() {
        assert!(matches!(
            parse_bounded_json(b"{} {}", 100),
            Err(BoundedJsonError::Invalid(_))
        ));
        assert!(matches!(
            parse_bounded_json(b"{", 100),
            Err(BoundedJsonError::Invalid(_))
        ));
    }
}
