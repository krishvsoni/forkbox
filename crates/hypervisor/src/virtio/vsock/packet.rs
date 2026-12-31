pub(crate) const HEADER: usize = 44;
pub(crate) const HOST: u64 = 2;

pub(crate) const REQUEST: u16 = 1;
pub(crate) const RESPONSE: u16 = 2;
pub(crate) const RESET: u16 = 3;
pub(crate) const SHUTDOWN: u16 = 4;
pub(crate) const DATA: u16 = 5;
pub(crate) const CREDIT_UPDATE: u16 = 6;
pub(crate) const CREDIT_REQUEST: u16 = 7;

pub(crate) const NO_MORE_RECEIVE: u32 = 1;
pub(crate) const NO_MORE_SEND: u32 = 2;

const STREAM: u16 = 1;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Header {
    pub source: u64,
    pub target: u64,
    pub source_port: u32,
    pub target_port: u32,
    pub length: u32,
    pub operation: u16,
    pub flags: u32,
    pub window: u32,
    pub consumed: u32,
}

impl Header {
    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; HEADER] = bytes.first_chunk()?;
        let half = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        let word = |at: usize| u32::from(half(at)) | (u32::from(half(at + 2)) << 16);
        let long = |at: usize| u64::from(word(at)) | (u64::from(word(at + 4)) << 32);
        (half(28) == STREAM).then(|| Self {
            source: long(0),
            target: long(8),
            source_port: word(16),
            target_port: word(20),
            length: word(24),
            operation: half(30),
            flags: word(32),
            window: word(36),
            consumed: word(40),
        })
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER);
        bytes.extend(self.source.to_le_bytes());
        bytes.extend(self.target.to_le_bytes());
        bytes.extend(self.source_port.to_le_bytes());
        bytes.extend(self.target_port.to_le_bytes());
        bytes.extend(self.length.to_le_bytes());
        bytes.extend(STREAM.to_le_bytes());
        bytes.extend(self.operation.to_le_bytes());
        bytes.extend(self.flags.to_le_bytes());
        bytes.extend(self.window.to_le_bytes());
        bytes.extend(self.consumed.to_le_bytes());
        bytes
    }
}
