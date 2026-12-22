/**
 * Big-endian reader over a `Uint8Array`, shared by the CBOR decoder, the
 * authenticator-data parser and the TPM structures. Every read is bounds
 * checked; the caller supplies the error to throw so each parser keeps its
 * own code and message.
 */

export class ByteReader {
  /**
   * @param {Uint8Array} bytes
   * @param {(n: number, offset: number) => Error} truncated  error for a read of
   *   `n` bytes at `offset` that runs past the end
   */
  constructor(bytes, truncated) {
    this.source = bytes;
    this.truncated = truncated;
    this.offset = 0;
    this.data = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }

  remaining() {
    return this.source.byteLength - this.offset;
  }

  /** @param {number} n */
  need(n) {
    if (n > this.remaining()) {
      throw this.truncated(n, this.offset);
    }
  }

  /** @param {number} n */
  skip(n) {
    this.need(n);
    this.offset += n;
  }

  /**
   * Claim `n` bytes and return the offset they start at.
   *
   * @param {number} n
   */
  take(n) {
    const start = this.offset;
    this.skip(n);
    return start;
  }

  u8() {
    return this.data.getUint8(this.take(1));
  }

  u16() {
    return this.data.getUint16(this.take(2));
  }

  u32() {
    return this.data.getUint32(this.take(4));
  }

  u64() {
    return this.data.getBigUint64(this.take(8));
  }

  f32() {
    return this.data.getFloat32(this.take(4));
  }

  f64() {
    return this.data.getFloat64(this.take(8));
  }

  /**
   * A copy of the next `n` bytes. Not `source.slice`: for a `Buffer` that is a
   * view over the caller's memory.
   *
   * @param {number} n
   */
  bytes(n) {
    return new Uint8Array(this.view(n));
  }

  /**
   * The next `n` bytes as a view over the input, without copying.
   *
   * @param {number} n
   */
  view(n) {
    const start = this.take(n);
    return this.source.subarray(start, start + n);
  }
}
