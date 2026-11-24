//! Arbitrarily-aligned, heap-allocated buffer.
//!
//! Rust collections don't provide particular guarantees about the alignment of their
//! allocations, beyond that of the type's inherent alignment. E.g. the allocation for
//! `Box<T>` is guaranteed to be aligned to `align_of::<T>()`. This is the obvious thing,
//! which is sufficient for Rust-native usecases, but the inability to specify a higher
//! alignment causes some awkwardness for FFI.
//!
//! For instance, Win32 in many cases provides a _byte length_ for a given allocation, but
//! expects to put a UTF-16 string into it, so the buffer should have an alignment of 2.
//! Using `Box<[u16]>` or `Vec<u16>` and dividing by 2 isn't so onerous when it's just
//! once, but the pattern occurs frequently enough (also with outparams which want
//! pointer alignment) that it's worth factoring out to avoid arithmetic mistakes.

use core::{
    alloc::Layout,
    ffi::c_void,
    ops::{Deref, DerefMut},
    ptr::NonNull,
};

/// An arbitrarily-aligned, heap-allocated buffer.
///
/// Works like `Box<[u8]>` except that you can specify the alignment of the underlying
/// allocation at construction, and the slice supports being resized within its capacity.
pub struct AlignedBuf {
    /// Pointer to allocated slice.
    ///
    /// Zero-length bufs do not contain an allocation.
    buf: Option<NonNull<[u8]>>,

    /// Layout used to allocate `buf`. Retained for deallocation.
    layout: Layout,

    /// The current logical length of the slice.
    ///
    /// The allocation itself is never resized, but this field may be manipulated with
    /// [`AlignedBuf::resize`]. This affects the length of the slice returned by `Deref`
    /// and `DerefMut`.
    len: usize,
}

impl AlignedBuf {
    /// Produce a new zeroed buffer of the given length.
    ///
    /// # Panics
    ///
    /// If `len` rounded up to `align_of::<T>()` overflows `isize`.
    pub fn zeroed<T>(len: usize) -> Self
    where
        T: Sized,
    {
        // Does not panic other than for the isize overflow in the doc above: alignments are
        // documented by the Rust reference to always be a positive-definite power of two.
        let layout = Layout::from_size_align(len, align_of::<T>()).unwrap();

        if layout.size() == 0 {
            return Self {
                buf: None,
                layout,
                len: 0,
            };
        }

        let slc = unsafe {
            // SAFETY: we've checked that layout is not zero-length.
            let alloc = std::alloc::alloc_zeroed(layout);
            if alloc.is_null() {
                std::alloc::handle_alloc_error(layout);
            }

            // SAFETY: `slice_from_raw_parts` is safe, but using its result isn't. Addressing safety
            // concerns here: we know this is in a single allocation and non-null. It's aligned
            // because the alignment of T must be at least 1 (which is the alignment of u8).
            //
            // `new_unchecked` is safe because we just checked that `alloc` is non-null.
            NonNull::slice_from_raw_parts(NonNull::new_unchecked(alloc), layout.size())
        };

        Self {
            buf: Some(slc),
            layout,
            len,
        }
    }

    /// Convenience helper to convert this to a `*mut c_void` raw pointer.
    pub fn as_mut_c_void(&mut self) -> *mut c_void {
        self.as_mut_ptr() as *mut _
    }

    /// Report the size of the allocation.
    ///
    /// This may not be equal to the current length, which may be adjusted with
    /// [`AlignedBuf::resize`].
    pub const fn capacity(&self) -> usize {
        let Some(buf) = &self.buf else {
            return 0;
        };

        buf.len()
    }

    /// Logically resize this buf to `len` bytes. Does not reallocate, just sets the
    /// internal length field which dictates how long the slice returned from `Deref{,Mut}`
    /// is.
    ///
    /// # Panics
    ///
    /// If `len` is greater than `self.capacity()` (the original allocated length of the
    /// buffer).
    pub const fn resize(&mut self, len: usize) {
        assert!(
            len <= self.capacity(),
            "AlignedBuf::resize to length greater than capacity"
        );

        self.len = len;
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        if let Some(ptr) = self.buf.take() {
            unsafe {
                // SAFETY: the only way AlignedBuf is constructed is using `zeroed`, hence the
                // layout is the same one used to allocate the buffer, and it was allocated with the
                // system allocator.
                std::alloc::dealloc(ptr.as_ptr() as *mut _, self.layout);
            }
        }
    }
}

impl Deref for AlignedBuf {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        if let Some(r) = self.buf.as_ref() {
            // SAFETY: the pointer is convertible to a reference:
            //
            // - Non-null by construction
            // - Necessarily aligned (pointee is u8)
            // - Always valid for read (all bitpatterns for u8 are valid)
            // - Borrowck enforces aliasing rules (holding the ref prevents simultaneous mut access
            //   to the slice
            // - It is initialized, as the only way to construct AlignedBuf is by zeroed()
            //
            // The returned slice is valid and safe for read up to its extents by the safety comment
            // in zeroed().
            let ret = unsafe { r.as_ref() };

            &ret[..self.len]
        } else {
            &[]
        }
    }
}

impl DerefMut for AlignedBuf {
    fn deref_mut(&mut self) -> &mut Self::Target {
        if let Some(r) = self.buf.as_mut() {
            // SAFETY: as in Deref, except to point out the variance wrt. mutability. The returned
            // &mut is likewise protected by borrowck, as there is no way to access the contained
            // pointer except through references.
            let ret = unsafe { r.as_mut() };

            &mut ret[..self.len]
        } else {
            &mut []
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn assert_aligned<T>(n_alloc_attempts: usize) {
        for _ in 0..n_alloc_attempts {
            let buf = AlignedBuf::zeroed::<T>(32);
            let ptr = buf.as_ptr() as *const T;
            assert!(ptr.is_aligned());
        }
    }

    #[test]
    fn aligned_buf_is_aligned() {
        assert_aligned::<usize>(128);
        assert_aligned::<u8>(128);
        assert_aligned::<u16>(128);
        assert_aligned::<u128>(128);
        assert_aligned::<*const ()>(128);
    }

    #[test]
    fn resize() {
        let mut buf = AlignedBuf::zeroed::<usize>(32);
        assert_eq!(buf.len(), 32);
        assert_eq!(buf.capacity(), 32);

        buf.resize(4);
        assert_eq!(buf.len(), 4);
        assert_eq!(buf.capacity(), 32);

        buf.resize(32);
        assert_eq!(buf.len(), 32);
        assert_eq!(buf.capacity(), 32);
    }

    #[test]
    fn resize_zero_len() {
        let mut buf = AlignedBuf::zeroed::<usize>(0);
        assert_eq!(buf.len(), 0);
        assert_eq!(buf.capacity(), 0);

        buf.resize(0);
        assert_eq!(buf.len(), 0);
        assert_eq!(buf.capacity(), 0);
    }

    #[test]
    #[should_panic]
    fn resize_over_size_panics() {
        let mut buf = AlignedBuf::zeroed::<usize>(32);
        buf.resize(33);
    }

    #[test]
    #[should_panic]
    fn resize_zero_len_to_nonzero_panics() {
        let mut buf = AlignedBuf::zeroed::<usize>(0);
        buf.resize(1);
    }
}
