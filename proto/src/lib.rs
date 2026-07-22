pub use proto_derive::{Decode, Encode};
use tokio::io::{AsyncRead, AsyncWrite};

pub mod v1;

mod error;
pub use error::{Error, Result};

pub trait Encode {
    fn encode<W>(&self, writer: &mut W) -> impl Future<Output = Result<usize>>
    where
        W: AsyncWrite + Unpin;
}

pub trait Decode {
    fn decode<R>(reader: &mut R) -> impl Future<Output = Result<Self>>
    where
        Self: Sized,
        R: AsyncRead + Unpin;
}

#[derive(Debug, Encode, Decode)]
pub enum Request {
    V1(v1::Request),
}

impl Request {
    pub fn correlation_id(&self) -> v1::CorrelationId {
        match self {
            Request::V1(v1) => v1.correlation_id(),
        }
    }
}

#[derive(Debug, Encode, Decode)]
pub enum Response {
    V1(v1::Response),
}

impl Response {
    pub fn correlation_id(&self) -> v1::CorrelationId {
        match self {
            Response::V1(v1) => v1.correlation_id(),
        }
    }
}

pub enum Version {
    V1,
}

mod unit {

    use tokio::io::{AsyncRead, AsyncWrite};

    use crate::{Decode, Encode, Result};

    impl Decode for () {
        async fn decode<R>(_reader: &mut R) -> Result<Self>
        where
            R: AsyncRead + Unpin,
        {
            Ok(())
        }
    }

    impl Encode for () {
        async fn encode<W>(&self, _writer: &mut W) -> Result<usize>
        where
            W: AsyncWrite + Unpin,
        {
            Ok(0)
        }
    }

    impl<T> Decode for (T,)
    where
        T: Decode,
    {
        async fn decode<R>(reader: &mut R) -> Result<Self>
        where
            R: AsyncRead + Unpin,
        {
            let t = T::decode(reader).await?;
            Ok((t,))
        }
    }

    impl<T> Encode for (T,)
    where
        T: Encode,
    {
        async fn encode<W>(&self, writer: &mut W) -> Result<usize>
        where
            W: AsyncWrite + Unpin,
        {
            let (t,) = self;
            t.encode(writer).await
        }
    }

    impl<T, U> Decode for (T, U)
    where
        T: Decode,
        U: Decode,
    {
        async fn decode<R>(reader: &mut R) -> Result<Self>
        where
            R: AsyncRead + Unpin,
        {
            let t = T::decode(reader).await?;
            let u = U::decode(reader).await?;
            Ok((t, u))
        }
    }

    impl<T, U> Encode for (T, U)
    where
        T: Encode,
        U: Encode,
    {
        async fn encode<W>(&self, writer: &mut W) -> Result<usize>
        where
            W: AsyncWrite + Unpin,
        {
            let (t, u) = self;
            t.encode(writer).await?;
            u.encode(writer).await
        }
    }
}

mod ints {
    mod unsigned {

        use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

        use crate::{Decode, Encode, Result};

        impl Decode for u8 {
            async fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: AsyncRead + Unpin,
            {
                let mut buf = [0u8; 1];
                reader.read_exact(&mut buf).await?;
                Ok(buf[0])
            }
        }

        impl Encode for u8 {
            async fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: AsyncWrite + Unpin,
            {
                writer.write_all(&[*self]).await?;
                Ok(1)
            }
        }

        impl Decode for u16 {
            async fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: AsyncRead + Unpin,
            {
                let mut buf = [0u8; 2];
                reader.read_exact(&mut buf).await?;
                Ok(u16::from_be_bytes(buf))
            }
        }

        impl Encode for u16 {
            async fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: AsyncWrite + Unpin,
            {
                writer.write_all(&self.to_be_bytes()).await?;
                Ok(2)
            }
        }

        impl Decode for u32 {
            async fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: AsyncRead + Unpin,
            {
                let mut buf = [0u8; 4];
                reader.read_exact(&mut buf).await?;
                Ok(u32::from_be_bytes(buf))
            }
        }

        impl Encode for u32 {
            async fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: AsyncWrite + Unpin,
            {
                writer.write_all(&self.to_be_bytes()).await?;
                Ok(4)
            }
        }

        impl Decode for u64 {
            async fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: AsyncRead + Unpin,
            {
                let mut buf = [0u8; 8];
                reader.read_exact(&mut buf).await?;
                Ok(u64::from_be_bytes(buf))
            }
        }

        impl Encode for u64 {
            async fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: AsyncWrite + Unpin,
            {
                writer.write_all(&self.to_be_bytes()).await?;
                Ok(8)
            }
        }

        impl Decode for u128 {
            async fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: AsyncRead + Unpin,
            {
                let mut buf = [0u8; 16];
                reader.read_exact(&mut buf).await?;
                Ok(u128::from_be_bytes(buf))
            }
        }

        impl Encode for u128 {
            async fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: AsyncWrite + Unpin,
            {
                writer.write_all(&self.to_be_bytes()).await?;
                Ok(16)
            }
        }
    }

    mod signed {

        use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

        use crate::{Decode, Encode, Result};

        impl Decode for i8 {
            async fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: AsyncRead + Unpin,
            {
                let mut buf = [0u8; 1];
                reader.read_exact(&mut buf).await?;
                Ok(buf[0] as i8)
            }
        }

        impl Encode for i8 {
            async fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: AsyncWrite + Unpin,
            {
                writer.write_all(&[*self as u8]).await?;
                Ok(1)
            }
        }

        impl Decode for i16 {
            async fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: AsyncRead + Unpin,
            {
                let mut buf = [0u8; 2];
                reader.read_exact(&mut buf).await?;
                Ok(i16::from_be_bytes(buf))
            }
        }

        impl Encode for i16 {
            async fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: AsyncWrite + Unpin,
            {
                writer.write_all(&self.to_be_bytes()).await?;
                Ok(2)
            }
        }

        impl Decode for i32 {
            async fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: AsyncRead + Unpin,
            {
                let mut buf = [0u8; 4];
                reader.read_exact(&mut buf).await?;
                Ok(i32::from_be_bytes(buf))
            }
        }

        impl Encode for i32 {
            async fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: AsyncWrite + Unpin,
            {
                writer.write_all(&self.to_be_bytes()).await?;
                Ok(4)
            }
        }

        impl Decode for i64 {
            async fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: AsyncRead + Unpin,
            {
                let mut buf = [0u8; 8];
                reader.read_exact(&mut buf).await?;
                Ok(i64::from_be_bytes(buf))
            }
        }

        impl Encode for i64 {
            async fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: AsyncWrite + Unpin,
            {
                writer.write_all(&self.to_be_bytes()).await?;
                Ok(8)
            }
        }

        impl Decode for i128 {
            async fn decode<R>(reader: &mut R) -> Result<Self>
            where
                R: AsyncRead + Unpin,
            {
                let mut buf = [0u8; 16];
                reader.read_exact(&mut buf).await?;
                Ok(i128::from_be_bytes(buf))
            }
        }

        impl Encode for i128 {
            async fn encode<W>(&self, writer: &mut W) -> Result<usize>
            where
                W: AsyncWrite + Unpin,
            {
                writer.write_all(&self.to_be_bytes()).await?;
                Ok(16)
            }
        }
    }
}

mod string {

    use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

    use crate::{Decode, Encode, Result};

    impl Decode for String {
        async fn decode<R>(reader: &mut R) -> Result<Self>
        where
            R: AsyncRead + Unpin,
        {
            let mut buf = [0u8; 2];
            reader.read_exact(&mut buf).await?;
            let str_len = u16::from_be_bytes(buf) as usize;
            let mut bytes = vec![0u8; str_len];
            reader.read_exact(&mut bytes).await?;
            let str = String::from_utf8_lossy(&bytes);
            Ok(str.to_string())
        }
    }

    impl Encode for String {
        async fn encode<W>(&self, buf: &mut W) -> Result<usize>
        where
            W: AsyncWrite + Unpin,
        {
            let bytes = self.as_bytes();
            let len = (bytes.len() as u16).to_be_bytes();
            buf.write_all(&len).await?;
            buf.write_all(bytes).await?;
            Ok(2 + bytes.len())
        }
    }
}

mod options {

    use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

    use crate::{Decode, Encode, Result};

    impl<T> Decode for Option<T>
    where
        T: Decode,
    {
        async fn decode<R>(reader: &mut R) -> Result<Self>
        where
            R: AsyncRead + Unpin,
        {
            let mut buf = [0u8; 1];
            reader.read_exact(&mut buf).await?;
            if buf[0] == 0 {
                Ok(None)
            } else {
                let value = T::decode(reader).await?;
                Ok(Some(value))
            }
        }
    }

    impl<T> Encode for Option<T>
    where
        T: Encode,
    {
        async fn encode<W>(&self, buf: &mut W) -> Result<usize>
        where
            W: AsyncWrite + Unpin,
        {
            match self {
                None => {
                    buf.write_all(&[0]).await?;
                    Ok(1)
                }
                Some(value) => {
                    buf.write_all(&[1]).await?;
                    value.encode(buf).await
                }
            }
        }
    }
}

mod result {

    use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

    use crate::{Decode, Encode};

    impl<T, E> Decode for Result<T, E>
    where
        T: Decode,
        E: Decode,
    {
        async fn decode<R>(reader: &mut R) -> crate::Result<Self>
        where
            R: AsyncRead + Unpin,
        {
            let mut buf = [0u8; 1];
            reader.read_exact(&mut buf).await?;
            if buf[0] == 0 {
                let value = T::decode(reader).await?;
                Ok(Ok(value))
            } else {
                let value = E::decode(reader).await?;
                Ok(Err(value))
            }
        }
    }

    impl<T, E> Encode for Result<T, E>
    where
        T: Encode,
        E: Encode,
    {
        async fn encode<W>(&self, buf: &mut W) -> crate::Result<usize>
        where
            W: AsyncWrite + Unpin,
        {
            match self {
                Ok(value) => {
                    buf.write_all(&[0]).await?;
                    value.encode(buf).await
                }
                Err(value) => {
                    buf.write_all(&[1]).await?;
                    value.encode(buf).await
                }
            }
        }
    }
}

mod vec {

    use tokio::io::{AsyncRead, AsyncWrite};

    use crate::{Decode, Encode};

    impl<T: Encode> Encode for Vec<T> {
        async fn encode<W>(&self, writer: &mut W) -> crate::Result<usize>
        where
            W: AsyncWrite + Unpin,
        {
            let mut total = 0;
            total += (self.len() as u64).encode(writer).await?;
            for item in self {
                total += item.encode(writer).await?;
            }
            Ok(total)
        }
    }

    impl<T: Decode> Decode for Vec<T> {
        async fn decode<R>(reader: &mut R) -> crate::Result<Self>
        where
            R: AsyncRead + Unpin,
        {
            let len = u64::decode(reader).await? as usize;
            let mut vec = Vec::with_capacity(len);
            for _ in 0..len {
                vec.push(T::decode(reader).await?);
            }
            Ok(vec)
        }
    }
}
