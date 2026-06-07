use std::io::{Read, Write};

pub use proto_derive::{Decode, Encode};

pub mod v1;

mod error;
pub use error::{Error, Result};

pub trait Encode {
    fn encode<W>(&self, writer: &mut W) -> Result<usize>
    where
        W: Write;
}

pub trait Decode {
    fn decode<R>(reader: &mut R) -> Result<Self>
    where
        Self: Sized,
        R: Read;
}

#[derive(Debug, Encode, Decode)]
pub enum Request {
    V1(v1::Request),
}

#[derive(Debug, Encode, Decode)]
pub enum Response {
    V1(v1::Response),
}

pub enum Version {
    V1,
}

mod unit {
    use std::io::{Read, Write};

    use crate::{Decode, Encode, Result};

    impl Decode for () {
        fn decode<R>(_reader: &mut R) -> Result<Self>
        where
            R: Read,
        {
            Ok(())
        }
    }

    impl Encode for () {
        fn encode<W>(&self, _writer: &mut W) -> Result<usize>
        where
            W: Write,
        {
            Ok(0)
        }
    }

    impl<T> Decode for (T,)
    where
        T: Decode,
    {
        fn decode<R>(reader: &mut R) -> Result<Self>
        where
            R: Read,
        {
            let t = T::decode(reader)?;
            Ok((t,))
        }
    }

    impl<T> Encode for (T,)
    where
        T: Encode,
    {
        fn encode<W>(&self, writer: &mut W) -> Result<usize>
        where
            W: Write,
        {
            let (t,) = self;
            t.encode(writer)
        }
    }

    impl<T, U> Decode for (T, U)
    where
        T: Decode,
        U: Decode,
    {
        fn decode<R>(reader: &mut R) -> Result<Self>
        where
            R: Read,
        {
            let t = T::decode(reader)?;
            let u = U::decode(reader)?;
            Ok((t, u))
        }
    }

    impl<T, U> Encode for (T, U)
    where
        T: Encode,
        U: Encode,
    {
        fn encode<W>(&self, writer: &mut W) -> Result<usize>
        where
            W: Write,
        {
            let (t, u) = self;
            t.encode(writer)?;
            u.encode(writer)
        }
    }
}

mod ints {
    mod unsigned {
        use std::io::{Read, Write};

        use crate::{Decode, Encode, Result};

        impl Decode for u8 {
            fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: Read,
            {
                let mut buf = [0u8; 1];
                reader.read_exact(&mut buf)?;
                Ok(buf[0])
            }
        }

        impl Encode for u8 {
            fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: Write,
            {
                writer.write_all(&[*self])?;
                Ok(1)
            }
        }

        impl Decode for u16 {
            fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: Read,
            {
                let mut buf = [0u8; 2];
                reader.read_exact(&mut buf)?;
                Ok(u16::from_be_bytes(buf))
            }
        }

        impl Encode for u16 {
            fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: Write,
            {
                writer.write_all(&self.to_be_bytes())?;
                Ok(2)
            }
        }

        impl Decode for u32 {
            fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: Read,
            {
                let mut buf = [0u8; 4];
                reader.read_exact(&mut buf)?;
                Ok(u32::from_be_bytes(buf))
            }
        }

        impl Encode for u32 {
            fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: Write,
            {
                writer.write_all(&self.to_be_bytes())?;
                Ok(4)
            }
        }

        impl Decode for u64 {
            fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: Read,
            {
                let mut buf = [0u8; 8];
                reader.read_exact(&mut buf)?;
                Ok(u64::from_be_bytes(buf))
            }
        }

        impl Encode for u64 {
            fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: Write,
            {
                writer.write_all(&self.to_be_bytes())?;
                Ok(8)
            }
        }

        impl Decode for u128 {
            fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: Read,
            {
                let mut buf = [0u8; 16];
                reader.read_exact(&mut buf)?;
                Ok(u128::from_be_bytes(buf))
            }
        }

        impl Encode for u128 {
            fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: Write,
            {
                writer.write_all(&self.to_be_bytes())?;
                Ok(16)
            }
        }
    }

    mod signed {
        use std::io::{Read, Write};

        use crate::{Decode, Encode, Result};

        impl Decode for i8 {
            fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: Read,
            {
                let mut buf = [0u8; 1];
                reader.read_exact(&mut buf)?;
                Ok(buf[0] as i8)
            }
        }

        impl Encode for i8 {
            fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: Write,
            {
                writer.write_all(&[*self as u8])?;
                Ok(1)
            }
        }

        impl Decode for i16 {
            fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: Read,
            {
                let mut buf = [0u8; 2];
                reader.read_exact(&mut buf)?;
                Ok(i16::from_be_bytes(buf))
            }
        }

        impl Encode for i16 {
            fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: Write,
            {
                writer.write_all(&self.to_be_bytes())?;
                Ok(2)
            }
        }

        impl Decode for i32 {
            fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: Read,
            {
                let mut buf = [0u8; 4];
                reader.read_exact(&mut buf)?;
                Ok(i32::from_be_bytes(buf))
            }
        }

        impl Encode for i32 {
            fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: Write,
            {
                writer.write_all(&self.to_be_bytes())?;
                Ok(4)
            }
        }

        impl Decode for i64 {
            fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: Read,
            {
                let mut buf = [0u8; 8];
                reader.read_exact(&mut buf)?;
                Ok(i64::from_be_bytes(buf))
            }
        }

        impl Encode for i64 {
            fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: Write,
            {
                writer.write_all(&self.to_be_bytes())?;
                Ok(8)
            }
        }

        impl Decode for i128 {
            fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: Read,
            {
                let mut buf = [0u8; 16];
                reader.read_exact(&mut buf)?;
                Ok(i128::from_be_bytes(buf))
            }
        }

        impl Encode for i128 {
            fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: Write,
            {
                writer.write_all(&self.to_be_bytes())?;
                Ok(16)
            }
        }
    }
}

mod string {
    use std::io::{Read, Write};

    use crate::{Decode, Encode, Result};

    impl Decode for String {
        fn decode<R>(reader: &mut R) -> Result<Self>
        where
            R: Read,
        {
            let mut buf = [0u8; 2];
            reader.read_exact(&mut buf)?;
            let str_len = u16::from_be_bytes(buf) as usize;
            let mut bytes = vec![0u8; str_len];
            reader.read_exact(&mut bytes)?;
            let str = String::from_utf8_lossy(&bytes);
            Ok(str.to_string())
        }
    }

    impl Encode for String {
        fn encode<W>(&self, buf: &mut W) -> Result<usize>
        where
            W: Write,
        {
            let bytes = self.as_bytes();
            let len = (bytes.len() as u16).to_be_bytes();
            buf.write_all(&len)?;
            buf.write_all(bytes)?;
            Ok(2 + bytes.len())
        }
    }
}

mod options {
    use std::io::{Read, Write};

    use crate::{Decode, Encode, Result};

    impl<T> Decode for Option<T>
    where
        T: Decode,
    {
        fn decode<R>(reader: &mut R) -> Result<Self>
        where
            R: Read,
        {
            let mut buf = [0u8; 1];
            reader.read_exact(&mut buf)?;
            if buf[0] == 0 {
                Ok(None)
            } else {
                let value = T::decode(reader)?;
                Ok(Some(value))
            }
        }
    }

    impl<T> Encode for Option<T>
    where
        T: Encode,
    {
        fn encode<W>(&self, buf: &mut W) -> Result<usize>
        where
            W: Write,
        {
            match self {
                None => {
                    buf.write_all(&[0])?;
                    Ok(1)
                }
                Some(value) => {
                    buf.write_all(&[1])?;
                    value.encode(buf)
                }
            }
        }
    }
}

mod result {
    use std::io::{Read, Write};

    use crate::{Decode, Encode};

    impl<T, E> Decode for Result<T, E>
    where
        T: Decode,
        E: Decode,
    {
        fn decode<R>(reader: &mut R) -> crate::Result<Self>
        where
            R: Read,
        {
            let mut buf = [0u8; 1];
            reader.read_exact(&mut buf)?;
            if buf[0] == 0 {
                let value = T::decode(reader)?;
                Ok(Ok(value))
            } else {
                let value = E::decode(reader)?;
                Ok(Err(value))
            }
        }
    }

    impl<T, E> Encode for Result<T, E>
    where
        T: Encode,
        E: Encode,
    {
        fn encode<W>(&self, buf: &mut W) -> crate::Result<usize>
        where
            W: Write,
        {
            match self {
                Ok(value) => {
                    buf.write_all(&[0])?;
                    value.encode(buf)
                }
                Err(value) => {
                    buf.write_all(&[1])?;
                    value.encode(buf)
                }
            }
        }
    }
}

mod vec {
    use std::io::{Read, Write};

    use crate::{Decode, Encode};

    impl<T: Encode> Encode for Vec<T> {
        fn encode<W>(&self, writer: &mut W) -> crate::Result<usize>
        where
            W: Write,
        {
            let mut total = 0;
            total += (self.len() as u64).encode(writer)?;
            for item in self {
                total += item.encode(writer)?;
            }
            Ok(total)
        }
    }

    impl<T: Decode> Decode for Vec<T> {
        fn decode<R>(reader: &mut R) -> crate::Result<Self>
        where
            R: Read,
        {
            let len = u64::decode(reader)? as usize;
            let mut vec = Vec::with_capacity(len);
            for _ in 0..len {
                vec.push(T::decode(reader)?);
            }
            Ok(vec)
        }
    }
}
