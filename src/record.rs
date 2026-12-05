pub const HEADER_SIZE: usize = 2 + 2 + 4;
pub const ETAG_SIZE: usize = 16;
pub const CRC_SIZE: usize = 4;
pub const MAX_KEY_LEN: usize = 1024;
pub const MAX_CONTENT_TYPE_LEN: usize = 255;
pub const MAX_DATA_LEN: usize = 64 * 1024 * 1024;

#[derive(Debug, PartialEq)]
pub struct Record {
    key: String,
    content_type: String,
    data: Vec<u8>,
    etag: [u8; 16],
}

#[derive(Debug, PartialEq)]
pub enum CodecError {
    TooShort,
    KeyTooLong,
    ContentTypeTooLong,
    DataTooLong,
    InvalidUtf8,
    BadChecksum,
}

impl Record {

    pub fn new(key: String, content_type: String, data: Vec<u8>) -> Self {
        let etag = md5::compute(&data).0;
        Self {
            key,
            content_type,
            data,
            etag
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let key = self.key.as_bytes();
        let ct = self.content_type.as_bytes();

        if key.len() > MAX_KEY_LEN {
            return Err(CodecError::KeyTooLong);
        }
        if ct.len() > MAX_CONTENT_TYPE_LEN {
            return Err(CodecError::ContentTypeTooLong);
        }
        if self.data.len() > MAX_DATA_LEN {
            return Err(CodecError::DataTooLong);
        }

        let total = HEADER_SIZE + key.len() + ct.len() + self.data.len() + ETAG_SIZE + CRC_SIZE;
        let mut buf = Vec::with_capacity(total);

        buf.extend_from_slice(&(key.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(ct.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(self.data.len() as u32).to_le_bytes());

        buf.extend_from_slice(key);
        buf.extend_from_slice(ct);
        buf.extend_from_slice(&self.data);

        buf.extend_from_slice(&(self.etag));
        let crc = crc32c::crc32c(&buf);
        buf.extend_from_slice(&crc.to_le_bytes());

        Ok(buf)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() < HEADER_SIZE + ETAG_SIZE + CRC_SIZE {
            return Err(CodecError::TooShort);
        }

        let (body, crc_bytes) = bytes.split_at(bytes.len() - CRC_SIZE);
        let actual_crc = crc32c::crc32c(body).to_le_bytes();
        if actual_crc != crc_bytes {
            return Err(CodecError::BadChecksum);
        }

        let key_len = u16::from_le_bytes([body[0], body[1]]) as usize;
        let ct_len = u16::from_le_bytes([body[2], body[3]]) as usize;
        let data_len = u32::from_le_bytes([body[4], body[5], body[6], body[7]]) as usize;

        if HEADER_SIZE + key_len + ct_len + data_len + ETAG_SIZE != body.len() {
            return Err(CodecError::TooShort);
        }

        let mut pos = HEADER_SIZE;
        let key = &body[pos..pos + key_len];
        pos+=key_len;

        let content_type = &body[pos..pos + ct_len];
        pos+=ct_len;

        let data = &body[pos..pos + data_len];
        pos+=data_len;

        let etag = &body[pos..pos + ETAG_SIZE];

        Ok(Self {
            key:  String::from_utf8(key.to_vec()).map_err(|_| CodecError::InvalidUtf8)?,
            content_type: String::from_utf8(content_type.to_vec()).map_err(|_| CodecError::InvalidUtf8)?,
            data: data.to_vec(),
            etag: etag.try_into().unwrap()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_then_decode_gives_the_same_record() {
        let record = Record::new("a.txt".to_string(), "text/plain".to_string(), b"hello".to_vec());

        let encoded = record.encode().unwrap();
        let decoded = Record::decode(&encoded).unwrap();

        assert_eq!(decoded, record);
    }
}