/*
 * Minimal ChaCha20 stream cipher implementation for frame-payload wrapping.
 */

#ifndef ZT_CHACHA20_HPP
#define ZT_CHACHA20_HPP

#include "Constants.hpp"
#include "Utils.hpp"

#include <stdint.h>
#include <string.h>

namespace ZeroTier {

class ChaCha20 {
  public:
	ChaCha20()
	{
	}

	~ChaCha20()
	{
		Utils::burn(_state, sizeof(_state));
	}

	ChaCha20(const void* key, const void* nonce)
	{
		init(key, nonce);
	}

	void init(const void* key, const void* nonce, uint32_t counter = 0);
	void crypt(const void* in, void* out, unsigned int bytes);

  private:
	uint32_t _state[16];
};

} // namespace ZeroTier

#endif
