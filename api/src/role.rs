pub use crate::generated::v1::role::*;

#[cfg(test)]
mod tests {
    use broto::{Decode as _, Encode as _};
    use futures::{executor::block_on, io::Cursor};

    use ash_role::MAX_TEMPLATE_LEN;
    use ash_types::Role;

    use super::*;

    fn add(len: usize) -> Result<Add, broto::BoundExceeded> {
        Ok(Add {
            role: Role::from("dev".to_owned()),
            template: vec![b'x'; len].try_into()?,
        })
    }

    #[test]
    fn a_template_of_32_kib_round_trips_and_one_byte_more_does_not() {
        let mut bytes = Vec::new();
        block_on(add(MAX_TEMPLATE_LEN).unwrap().encode(&mut bytes)).unwrap();
        let decoded = block_on(Add::decode(&mut Cursor::new(bytes))).unwrap();
        assert_eq!(decoded, add(MAX_TEMPLATE_LEN).unwrap());

        assert!(add(MAX_TEMPLATE_LEN + 1).is_err());
    }

    #[test]
    fn a_peer_that_claims_more_than_it_sends_is_refused_before_anything_is_allocated() {
        let mut bytes = Vec::new();
        block_on(add(0).unwrap().encode(&mut bytes)).unwrap();
        let at = bytes.len() - 2;
        bytes[at..].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(block_on(Add::decode(&mut Cursor::new(bytes))).is_err());
    }
}
