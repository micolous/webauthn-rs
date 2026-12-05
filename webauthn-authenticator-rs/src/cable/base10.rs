//! caBLE Base10 encoder.
//!
//! QR codes store arbitrary binary data very inefficiently, but it has
//! alternate modes (such as numeric and alphanumeric) which can store it more
//! efficiently.
//!
//! While [RFC 9285] presents an encoding for efficiently encoding binary data
//! in QR's alphanumeric mode, there are additional issues:
//!
//! * caBLE pairing codes must be valid URLs (for mobile intent handling)
//!
//! * QR's alphanumeric mode does not allow all [URL-safe characters][url-chars],
//!   reducing efficiency
//!
//! * QR's alphanumeric mode allows [non-URL-safe characters][url-chars],
//!   reducing efficiency
//!
//! As a result, caBLE uses a novel Base10 encoding for the payload, which
//! achieves comparable density (in QR code bits), though with longer URLs.
//!
//! In absence of a publicly-published caBLE specification, this is a port of
//! [Chromium's `BytesToDigits` and `DigitsToBytes` functions][crbase10].
//!
//! [crbase10]: https://source.chromium.org/chromium/chromium/src/+/main:device/fido/cable/v2_handshake.cc;l=471-568;drc=6767131b3528fefd866f604b32ebbb278c35d395
//! [RFC 9285]: https://www.rfc-editor.org/rfc/rfc9285.html
//! [url-chars]: https://www.rfc-editor.org/rfc/rfc3986.html#section-2.3

/// Size of a chunk of data in its original form
const CHUNK_SIZE: usize = 7;

/// Size of a chunk of data in its encoded form
const CHUNK_DIGITS: usize = 17;

/// The length of Base10 encoding a buffer of `len` bytes.
const fn encoded_size(len: usize) -> usize {
    // Length of partial chunks.
    let r = (5 * (len % CHUNK_SIZE)).div_ceil(2);

    // Length of complete chunks.
    let c = len / CHUNK_SIZE * CHUNK_DIGITS;

    c + r
}

/// Encodes binary data into Base10 format.
///
/// See Chromium's `BytesToDigits`.
pub fn encode(i: &[u8]) -> String {
    let mut o = String::with_capacity(encoded_size(i.len()));
    let (chunks, remainder) = i.as_chunks::<CHUNK_SIZE>();
    for c in chunks {
        let mut chunk = [0; 8];
        chunk[..CHUNK_SIZE].copy_from_slice(c);
        let v = format!("{:0CHUNK_DIGITS$}", u64::from_le_bytes(chunk));
        o.push_str(&v);
    }

    if !remainder.is_empty() {
        let s = encoded_size(remainder.len());
        let mut chunk = [0; 8];
        chunk[..remainder.len()].copy_from_slice(remainder);
        let v = format!("{:0s$}", u64::from_le_bytes(chunk));
        o.push_str(&v);
    }

    o
}

#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The input value contained non-ASCII-digit characters.
    ContainsNonDigitChars,
    /// The input value was not a valid length.
    InvalidLength,
    /// The input value contained a value which was out of range.
    OutOfRange,
}

/// The length of decoding a Base10-encoded buffer of `len` bytes.
///
/// Returns `None` if `len` is invalid for Base10 encoding.
const fn decoded_size(len: usize) -> Option<usize> {
    /// Each 3 bits is the length the remainder of each chunk decodes into. Invalid lengths are
    /// marked as 7.
    const PARTIAL_DIGITS_CHUNK: u64 = 0o76_757_747_377_271_770;

    // Length of the digit remainder of the chunk.
    let rd = (len % CHUNK_DIGITS) as u64;

    // Length of the remainder digit in bytes.
    let r = 0o7 & (PARTIAL_DIGITS_CHUNK >> (3 * rd));

    if r == 0o7 {
        // Invalid!
        return None;
    }

    let r = r as usize;

    // Add the length of complete chunks to the remainder.
    Some(r + (len / CHUNK_DIGITS * CHUNK_SIZE))
}

/// Decodes Base10 formatted data into binary form.
///
/// See Chromium's `DigitsToBytes`.
pub fn decode(i: &str) -> Result<Vec<u8>, DecodeError> {
    if i.is_empty() {
        return Ok(vec![]);
    }

    let s = decoded_size(i.len()).ok_or(DecodeError::InvalidLength)?;
    if i.chars().any(|c| !c.is_ascii_digit()) {
        return Err(DecodeError::ContainsNonDigitChars);
    }

    let mut o = Vec::with_capacity(s);
    let (chunks, remainder) = i.as_bytes().as_chunks::<CHUNK_DIGITS>();
    for c in chunks {
        // TODO: replace with u64::from_ascii_bytes when stable
        // https://github.com/rust-lang/rust/issues/134821
        let c = unsafe { str::from_utf8_unchecked(c) };
        let v = c
            .parse::<u64>()
            .map_err(|_| DecodeError::ContainsNonDigitChars)?;
        if v >> (CHUNK_SIZE * 8) != 0 {
            return Err(DecodeError::OutOfRange);
        }
        o.extend_from_slice(&v.to_le_bytes()[..CHUNK_SIZE]);
    }

    if !remainder.is_empty() {
        let s = decoded_size(remainder.len()).ok_or(DecodeError::InvalidLength)?;
        let c = unsafe { str::from_utf8_unchecked(remainder) };
        let v = c
            .parse::<u64>()
            .map_err(|_| DecodeError::ContainsNonDigitChars)?;
        if v >> (s * 8) != 0 {
            return Err(DecodeError::OutOfRange);
        }

        o.extend_from_slice(&v.to_le_bytes()[..s]);
    }

    Ok(o)
}

#[cfg(test)]
mod test {
    use super::*;

    fn decoder_err_test(i: &str, e: DecodeError) {
        assert_eq!(Err(e), decode(i), "decode({:?})", i);
    }

    #[test]
    fn invalid_decode() {
        use DecodeError::*;
        // Non-digit characters
        decoder_err_test("abc", ContainsNonDigitChars);
        decoder_err_test("abc12345", ContainsNonDigitChars);

        // Full-width romaji digits
        // decoder_err_test("\u{ff11}\u{ff12}\u{ff13}\u{ff14}\u{ff13}\u{ff12}\u{ff11}", ContainsNonDigitChars);

        // Digits with umlauts (decomposed combining diacriticals on digits)
        decoder_err_test("1\u{308}2\u{308}3\u{308}4", ContainsNonDigitChars);

        // Incorrect lengths
        decoder_err_test("1", InvalidLength);
        decoder_err_test("12", InvalidLength);
        decoder_err_test("abcd", InvalidLength);
        decoder_err_test("1234", InvalidLength);
        decoder_err_test("123456789012345678", InvalidLength);

        // Valid length, but results in bytes > 0xff
        decoder_err_test("999", OutOfRange);
        decoder_err_test("99999999999999999", OutOfRange);
    }

    #[test]
    fn decoding_zero() {
        let lengths = [
            (0, 0),
            (1, 3),
            (2, 5),
            (3, 8),
            (4, 10),
            (5, 13),
            (6, 15),
            (7, 17),
            (8, 20),
        ];
        for (bl, dl) in lengths {
            let bytes = vec![0; bl];
            let digits = "0".repeat(dl);

            assert_eq!(encode(bytes.as_slice()), digits);
            assert_eq!(decode(&digits), Ok(bytes));
        }
    }

    #[test]
    fn encoding_survives_roundtrips() {
        let i: Vec<u8> = (0..255).collect();

        for len in 0..i.len() {
            let i = &i[0..len];
            assert_eq!(decode(&encode(i)), Ok(i.to_vec()), "length = {}", len);
        }
    }

    #[test]
    fn encoding_should_not_change() {
        let i: [u8; 3] = [0x61, 0x62, 0xff];
        assert_eq!(encode(&i), "16736865");
        assert_eq!(decode("16736865").expect("unexpected error"), i);
    }
}
