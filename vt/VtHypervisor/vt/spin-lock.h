#pragma once

#include <intrin.h>

namespace hv {

// Ring -1 轻量自旋锁（严禁跨 Ring 0 / Ring -1 共享同一自旋锁以防同核/AB-BA 死锁；
// Ring -1 统一锁序：slot_lock -> event_lock，持锁期间严禁访问 Guest 页表或跨核等待）。
struct spin_lock {
  void initialize() {
    _InterlockedExchange(&lock, 0);
  }

  void acquire() {
    while (1 == _InterlockedCompareExchange(&lock, 1, 0))
      _mm_pause();
  }

  void release() {
    _InterlockedExchange(&lock, 0);
  }

  volatile long lock;
};

class scoped_spin_lock {
public:
  scoped_spin_lock(spin_lock& lock)
      : lock_(lock) {
    lock.acquire();
  }

  ~scoped_spin_lock() {
    lock_.release();
  }

  // no copying
  scoped_spin_lock(scoped_spin_lock const&) = delete;
  scoped_spin_lock& operator=(scoped_spin_lock const&) = delete;

private:
  spin_lock& lock_;
};

} // namespace hv

