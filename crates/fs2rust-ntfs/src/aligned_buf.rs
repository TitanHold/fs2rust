#![deny(unsafe_op_in_unsafe_fn)]

use std::ffi::c_void;
use std::mem::{align_of, size_of};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

/// 8-byte aligned byte buffer backed by `Vec<u64>` for Win32 FFI variable-length structures.
///
/// Prevents alignment UB (`Vec<u8>` only guarantees alignment 1) and enforces checked
/// length/overflow bounds before creating references, slices, or UTF-16 copies.
#[derive(Debug, Clone)]
pub struct AlignedBuf {
    words: Vec<u64>,
    byte_len: usize,
}

impl AlignedBuf {
    /// Allocates a zero-initialized 8-byte aligned buffer covering at least `byte_len` bytes.
    pub fn zeroed(byte_len: usize) -> Self {
        let word_count = byte_len.div_ceil(size_of::<u64>());
        Self {
            words: vec![0u64; word_count],
            byte_len,
        }
    }

    /// Resizes the buffer to `new_byte_len` bytes and zero-fills all storage.
    pub fn resize_zeroed(&mut self, new_byte_len: usize) {
        let word_count = new_byte_len.div_ceil(size_of::<u64>());
        self.words.resize(word_count, 0);
        self.words.fill(0);
        self.byte_len = new_byte_len;
    }

    /// Zeroes all backing words in place without changing `byte_len`.
    pub fn zero_fill(&mut self) {
        self.words.fill(0);
    }

    /// Logical byte length requested for this buffer.
    pub fn byte_len(&self) -> usize {
        self.byte_len
    }

    /// Total backing capacity in bytes (`words.len() * 8`).
    pub fn capacity_bytes(&self) -> usize {
        self.words.len() * size_of::<u64>()
    }

    /// Returns `true` when `byte_len() == 0`.
    pub fn is_empty(&self) -> bool {
        self.byte_len == 0
    }

    /// Returns an 8-byte aligned const byte pointer to the start of the buffer.
    pub fn as_ptr(&self) -> *const u8 {
        self.words.as_ptr().cast::<u8>()
    }

    /// Returns an 8-byte aligned mutable byte pointer to the start of the buffer.
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.words.as_mut_ptr().cast::<u8>()
    }

    /// Returns a shared byte slice of length `self.byte_len()` via `zerocopy::IntoBytes`.
    pub fn as_bytes(&self) -> &[u8] {
        if self.byte_len == 0 {
            return &[];
        }
        &self.words.as_slice().as_bytes()[..self.byte_len]
    }

    /// Returns a mutable byte slice of length `self.byte_len()` via `zerocopy::IntoBytes`.
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        if self.byte_len == 0 {
            return &mut [];
        }
        &mut self.words.as_mut_slice().as_mut_bytes()[..self.byte_len]
    }

    /// Interprets bytes starting at `byte_offset` as a checked `&T` using `zerocopy` (zero `unsafe`).
    pub fn read_pod<T: FromBytes + Immutable + KnownLayout>(&self, byte_offset: usize) -> Option<&T> {
        let tail = self.as_bytes().get(byte_offset..)?;
        T::ref_from_prefix(tail).ok().map(|(val, _)| val)
    }

    /// Interprets bytes starting at `byte_offset` as a checked `&[T]` of `count` elements using `zerocopy` (zero `unsafe`).
    pub fn read_pod_slice<T: FromBytes + Immutable>(&self, byte_offset: usize, count: usize) -> Option<&[T]> {
        let tail = self.as_bytes().get(byte_offset..)?;
        if count == 0 {
            return Some(&[]);
        }
        let byte_size = count.checked_mul(size_of::<T>())?;
        let slice_bytes = tail.get(..byte_size)?;
        <[T]>::ref_from_bytes_with_elems(slice_bytes, count).ok()
    }

    /// Interprets bytes starting at `byte_offset` as a checked `&mut T` using `zerocopy` (zero `unsafe`).
    pub fn write_pod<T: FromBytes + IntoBytes + KnownLayout>(&mut self, byte_offset: usize) -> Option<&mut T> {
        let tail = self.as_bytes_mut().get_mut(byte_offset..)?;
        T::mut_from_prefix(tail).ok().map(|(val, _)| val)
    }

    /// Interprets the start of the buffer as `&T` after checking alignment and length.
    ///
    /// # Safety
    /// Caller must ensure the bytes in `0..size_of::<T>()` represent a valid initialized `T`.
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees `0..size_of::<T>()` holds a valid initialized `T`.
    pub unsafe fn as_ref<T>(&self) -> Option<&T> {
        // SAFETY: Caller upholds validity of `T`; bounds and alignment are checked by `as_ref_with_len`.
        unsafe { self.as_ref_with_len(self.byte_len) }
    }

    /// Interprets the start of the buffer as `&T`, bounded by `valid_bytes <= self.byte_len()`.
    ///
    /// # Safety
    /// Caller must ensure the bytes in `0..size_of::<T>()` represent a valid initialized `T`.
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees `0..size_of::<T>()` holds a valid initialized `T`.
    pub unsafe fn as_ref_with_len<T>(&self, valid_bytes: usize) -> Option<&T> {
        let bound = valid_bytes.min(self.byte_len);
        if align_of::<T>() > align_of::<u64>() || size_of::<T>() > bound {
            return None;
        }
        let ptr = self.words.as_ptr().cast::<T>();
        if !(ptr as usize).is_multiple_of(align_of::<T>()) {
            return None;
        }
        // SAFETY: Pointer is non-null, aligned for `T`, and `size_of::<T>() <= bound <= capacity_bytes()`.
        Some(unsafe { &*ptr })
    }

    /// Interprets the start of the buffer as `&mut T` after checking alignment and length.
    ///
    /// # Safety
    /// Caller must ensure the bytes in `0..size_of::<T>()` are valid for mutable access as `T`.
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees `0..size_of::<T>()` is valid for mutable access as `T`.
    pub unsafe fn as_mut<T>(&mut self) -> Option<&mut T> {
        // SAFETY: Delegated to `as_mut_at` at offset 0.
        unsafe { self.as_mut_at(0) }
    }

    /// Interprets bytes starting at `byte_offset` as `&mut T` after checking alignment and length.
    ///
    /// # Safety
    /// Caller must ensure the bytes in `byte_offset..byte_offset + size_of::<T>()` are valid for mutable access as `T`.
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees `byte_offset..byte_offset + size_of::<T>()` is valid for mutable access as `T`.
    pub unsafe fn as_mut_at<T>(&mut self, byte_offset: usize) -> Option<&mut T> {
        if align_of::<T>() > align_of::<u64>() || !byte_offset.is_multiple_of(align_of::<T>()) {
            return None;
        }
        let end = byte_offset.checked_add(size_of::<T>())?;
        if end > self.byte_len {
            return None;
        }
        // SAFETY: `byte_offset <= end <= self.byte_len <= self.capacity_bytes()`.
        let ptr = unsafe { self.as_mut_ptr().add(byte_offset) }.cast::<T>();
        if !(ptr as usize).is_multiple_of(align_of::<T>()) {
            return None;
        }
        // SAFETY: Pointer is non-null, uniquely borrowed, aligned for `T`, and within `byte_len`.
        Some(unsafe { &mut *ptr })
    }

    /// Interprets the start of the buffer as a checked `&[T]` of `count` elements.
    ///
    /// # Safety
    /// Caller must ensure all `count` elements at offset 0 are valid initialized `T` values.
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees `count` elements at offset 0 are valid initialized `T` values.
    pub unsafe fn as_slice<T>(&self, count: usize) -> Option<&[T]> {
        // SAFETY: Delegated to `as_slice_at_with_len` with checked bounds.
        unsafe { self.as_slice_at_with_len(0, count, self.byte_len) }
    }

    /// Interprets bytes starting at `byte_offset` as a checked `&[T]` of `count` elements.
    ///
    /// # Safety
    /// Caller must ensure all `count` elements at `byte_offset` are valid initialized `T` values.
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees `count` elements at `byte_offset` are valid initialized `T` values.
    pub unsafe fn as_slice_at<T>(&self, byte_offset: usize, count: usize) -> Option<&[T]> {
        // SAFETY: Delegated to `as_slice_at_with_len` with checked bounds.
        unsafe { self.as_slice_at_with_len(byte_offset, count, self.byte_len) }
    }

    /// Interprets bytes starting at `byte_offset` as a checked `&[T]` of `count` elements
    /// bounded by `valid_bytes <= self.byte_len()`.
    ///
    /// # Safety
    /// Caller must ensure all `count` elements at `byte_offset` are valid initialized `T` values.
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees `count` elements at `byte_offset` are valid initialized `T` values.
    pub unsafe fn as_slice_at_with_len<T>(&self, byte_offset: usize, count: usize, valid_bytes: usize) -> Option<&[T]> {
        let bound = valid_bytes.min(self.byte_len);
        if align_of::<T>() > align_of::<u64>() || !byte_offset.is_multiple_of(align_of::<T>()) {
            return None;
        }
        let byte_size = count.checked_mul(size_of::<T>())?;
        let end = byte_offset.checked_add(byte_size)?;
        if end > bound {
            return None;
        }
        if count == 0 {
            return Some(&[]);
        }
        // SAFETY: `byte_offset <= end <= bound <= capacity_bytes()` and alignment is verified above.
        let ptr = unsafe { self.as_ptr().add(byte_offset) }.cast::<T>();
        if !(ptr as usize).is_multiple_of(align_of::<T>()) {
            return None;
        }
        // SAFETY: Aligned, non-null, and covers `count * size_of::<T>()` initialized bytes.
        Some(unsafe { std::slice::from_raw_parts(ptr, count) })
    }

    /// Copies a UTF-16LE string starting at `byte_offset` up to the first NUL terminator (or end of buffer)
    /// into a newly allocated, 2-byte aligned, guaranteed NUL-terminated `Vec<u16>`.
    pub fn read_utf16_nul(&self, byte_offset: usize) -> Option<Vec<u16>> {
        self.read_utf16_nul_within(byte_offset, self.byte_len)
    }

    /// Same as [`Self::read_utf16_nul`], bounded by `valid_bytes <= self.byte_len()`.
    pub fn read_utf16_nul_within(&self, byte_offset: usize, valid_bytes: usize) -> Option<Vec<u16>> {
        let bound = valid_bytes.min(self.byte_len);
        if byte_offset >= bound {
            return None;
        }
        let bytes = &self.as_bytes()[byte_offset..bound];
        Some(copy_utf16_le_nul(bytes))
    }

    /// Safely copies `unit_count` UTF-16LE `u16` code units referenced by an interior pointer
    /// within this buffer.
    pub fn read_u16_from_ptr(&self, ptr: *const c_void, unit_count: usize) -> Option<Vec<u16>> {
        if ptr.is_null() {
            return None;
        }
        let byte_size = unit_count.checked_mul(size_of::<u16>())?;
        let base = self.as_ptr() as usize;
        let off = (ptr as usize).checked_sub(base)?;
        let end = off.checked_add(byte_size)?;
        if end > self.byte_len {
            return None;
        }
        let slice = &self.as_bytes()[off..end];
        let mut out = Vec::with_capacity(unit_count);
        for &pair in slice.as_chunks::<2>().0 {
            out.push(u16::from_le_bytes(pair));
        }
        Some(out)
    }
}

/// 2-byte aligned byte buffer backed by `Vec<u16>` for UTF-16 / `WORD`-aligned Win32 FFI payloads.
#[derive(Debug, Clone)]
pub struct AlignedU16Buf {
    units: Vec<u16>,
    byte_len: usize,
}

impl AlignedU16Buf {
    /// Allocates a zero-initialized 2-byte aligned buffer covering at least `byte_len` bytes.
    pub fn zeroed(byte_len: usize) -> Self {
        let unit_count = byte_len.div_ceil(size_of::<u16>());
        Self {
            units: vec![0u16; unit_count],
            byte_len,
        }
    }

    /// Logical byte length requested for this buffer.
    pub fn byte_len(&self) -> usize {
        self.byte_len
    }

    /// Returns `true` when `byte_len() == 0`.
    pub fn is_empty(&self) -> bool {
        self.byte_len == 0
    }

    /// Returns a 2-byte aligned const byte pointer to the start of the buffer.
    pub fn as_ptr(&self) -> *const u8 {
        self.units.as_ptr().cast::<u8>()
    }

    /// Returns a 2-byte aligned mutable byte pointer to the start of the buffer.
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.units.as_mut_ptr().cast::<u8>()
    }

    /// Returns the underlying `u16` slice.
    pub fn as_u16_slice(&self) -> &[u16] {
        &self.units
    }

    /// Returns the underlying mutable `u16` slice.
    pub fn as_u16_slice_mut(&mut self) -> &mut [u16] {
        &mut self.units
    }

    /// Returns a shared byte slice of length `self.byte_len()` via `zerocopy::IntoBytes`.
    pub fn as_bytes(&self) -> &[u8] {
        if self.byte_len == 0 {
            return &[];
        }
        &self.units.as_slice().as_bytes()[..self.byte_len]
    }

    /// Interprets the start of the buffer as `&T` (only for `align_of::<T>() <= 2`).
    ///
    /// # Safety
    /// Caller must ensure the bytes in `0..size_of::<T>()` represent a valid initialized `T`.
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees `0..size_of::<T>()` holds a valid initialized `T`.
    pub unsafe fn as_ref<T>(&self) -> Option<&T> {
        if align_of::<T>() > align_of::<u16>() || size_of::<T>() > self.byte_len {
            return None;
        }
        let ptr = self.units.as_ptr().cast::<T>();
        if !(ptr as usize).is_multiple_of(align_of::<T>()) {
            return None;
        }
        // SAFETY: Alignment <= 2 and `size_of::<T>() <= byte_len`.
        Some(unsafe { &*ptr })
    }

    /// Interprets the start of the buffer as a checked `&[T]` (only for `align_of::<T>() <= 2`).
    ///
    /// # Safety
    /// Caller must ensure all `count` elements are valid initialized `T` values.
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees all `count` elements are valid initialized `T` values.
    pub unsafe fn as_slice<T>(&self, count: usize) -> Option<&[T]> {
        if align_of::<T>() > align_of::<u16>() {
            return None;
        }
        let byte_size = count.checked_mul(size_of::<T>())?;
        if byte_size > self.byte_len {
            return None;
        }
        if count == 0 {
            return Some(&[]);
        }
        let ptr = self.units.as_ptr().cast::<T>();
        if !(ptr as usize).is_multiple_of(align_of::<T>()) {
            return None;
        }
        // SAFETY: Alignment <= 2 and `count * size_of::<T>() <= byte_len`.
        Some(unsafe { std::slice::from_raw_parts(ptr, count) })
    }

    /// Copies a UTF-16LE string starting at `byte_offset` into a NUL-terminated `Vec<u16>`.
    pub fn read_utf16_nul(&self, byte_offset: usize) -> Option<Vec<u16>> {
        if byte_offset >= self.byte_len {
            return None;
        }
        Some(copy_utf16_le_nul(&self.as_bytes()[byte_offset..]))
    }
}

fn copy_utf16_le_nul(bytes: &[u8]) -> Vec<u16> {
    let mut out = Vec::new();
    for &pair in bytes.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(pair);
        if u == 0 {
            break;
        }
        out.push(u);
    }
    out.push(0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, FromBytes, IntoBytes, KnownLayout, Immutable)]
    struct MockHeader {
        tag: u32,
        count: u32,
        flags: u64,
    }

    #[repr(C, align(16))]
    struct Align16([u8; 16]);

    #[test]
    #[allow(unsafe_code)]
    fn aligned_buf_checks_alignment_bounds_and_overflow() {
        let mut buf = AlignedBuf::zeroed(size_of::<MockHeader>() * 2 + 5);
        assert_eq!((buf.as_ptr() as usize) % align_of::<u64>(), 0);
        assert_eq!(buf.byte_len(), size_of::<MockHeader>() * 2 + 5);

        {
            // SAFETY: `MockHeader` is a POD `#[repr(C)]` integer struct for which zeroed bytes are valid.
            let h = unsafe { buf.as_mut::<MockHeader>() }.unwrap();
            h.tag = 0xCAFE_BABE;
            h.count = 2;
            h.flags = 0x1234_5678_9ABC_DEF0;
        }
        // SAFETY: `buf` starts with an initialized `MockHeader`.
        let h_ref = unsafe { buf.as_ref::<MockHeader>() }.unwrap();
        assert_eq!(h_ref.tag, 0xCAFE_BABE);
        assert_eq!(h_ref.flags, 0x1234_5678_9ABC_DEF0);

        // SAFETY: `buf` contains 2 zero/value-initialized `MockHeader` structs.
        assert_eq!(unsafe { buf.as_slice::<MockHeader>(2) }.unwrap().len(), 2);
        // SAFETY: Out-of-bounds count 3 is rejected before creating a slice.
        assert!(unsafe { buf.as_slice::<MockHeader>(3) }.is_none());
        // SAFETY: Overflowing count `usize::MAX` is rejected before creating a slice.
        assert!(unsafe { buf.as_slice::<MockHeader>(usize::MAX) }.is_none());
        // SAFETY: Misaligned offset 4 (for 8-byte aligned `MockHeader`) is rejected before dereferencing.
        assert!(unsafe { buf.as_slice_at::<MockHeader>(4, 1) }.is_none());
        // SAFETY: Short `valid_bytes` is rejected before creating a reference.
        assert!(unsafe { buf.as_ref_with_len::<MockHeader>(size_of::<MockHeader>() - 1) }.is_none());
        // SAFETY: Over-aligned `Align16` (> 8-byte alignment) is rejected before creating a reference.
        assert!(unsafe { buf.as_ref::<Align16>() }.is_none());

        buf.resize_zeroed(16);
        assert_eq!(buf.byte_len(), 16);
        assert!(buf.as_bytes().iter().all(|&b| b == 0));

        // Zero-unsafe zerocopy POD read/write verification
        let mut zbuf = AlignedBuf::zeroed(size_of::<MockHeader>() * 2);
        {
            let h = zbuf.write_pod::<MockHeader>(0).unwrap();
            h.tag = 0xDEAD_BEEF;
            h.count = 7;
            h.flags = 0x0102_0304_0506_0708;
        }
        let h_pod = zbuf.read_pod::<MockHeader>(0).unwrap();
        assert_eq!(h_pod.tag, 0xDEAD_BEEF);
        assert_eq!(h_pod.count, 7);
        assert_eq!(zbuf.read_pod_slice::<MockHeader>(0, 2).unwrap().len(), 2);
        assert!(zbuf.read_pod_slice::<MockHeader>(0, 3).is_none());
        assert!(zbuf.read_pod::<MockHeader>(4).is_none());
    }

    #[test]
    fn aligned_buf_utf16_and_u16_buf_bounds() {
        let mut buf = AlignedBuf::zeroed(24);
        let raw: Vec<u8> = "FileName\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        buf.as_bytes_mut()[3..3 + raw.len()].copy_from_slice(&raw);

        let wide = buf.read_utf16_nul(3).unwrap();
        assert_eq!(String::from_utf16_lossy(&wide[..wide.len() - 1]), "FileName");
        assert_eq!(*wide.last().unwrap(), 0);
        assert!(buf.read_utf16_nul(24).is_none());

        // Truncated valid_bytes clips string cleanly and still NUL-terminates
        let clipped = buf.read_utf16_nul_within(3, 11).unwrap();
        assert_eq!(String::from_utf16_lossy(&clipped[..clipped.len() - 1]), "File");
        assert_eq!(*clipped.last().unwrap(), 0);

        // AlignedU16Buf checks
        let mut u16b = AlignedU16Buf::zeroed(8);
        assert_eq!((u16b.as_ptr() as usize) % align_of::<u16>(), 0);
        u16b.as_u16_slice_mut()[0] = b'Z' as u16;
        u16b.as_u16_slice_mut()[1] = 0;
        assert_eq!(u16b.read_utf16_nul(0), Some(vec![b'Z' as u16, 0]));
        #[allow(unsafe_code)]
        {
            // SAFETY: `u32` alignment (4) > `AlignedU16Buf` alignment (2), so `as_ref` returns `None` without dereferencing.
            assert!(unsafe { u16b.as_ref::<u32>() }.is_none());
            // SAFETY: `u16b` holds 8 initialized bytes (4 `u16` elements).
            assert_eq!(unsafe { u16b.as_slice::<u16>(4) }.unwrap().len(), 4);
            // SAFETY: Out-of-bounds count 5 (> 4 `u16` elements) is rejected before creating a slice.
            assert!(unsafe { u16b.as_slice::<u16>(5) }.is_none());
        }
    }
}
