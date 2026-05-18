/*
 * Minimal SM4 block cipher with CTR mode support for frame-payload wrapping.
 */

#ifndef ZT_SM4_HPP
#define ZT_SM4_HPP

#include "Utils.hpp"

#include <stdint.h>

namespace ZeroTier {

class SM4 {
  public:
	SM4()
	{
	}

	~SM4()
	{
		Utils::burn(_rk, sizeof(_rk));
	}

	void init(const void* key);
	void encryptBlock(const uint8_t in[16], uint8_t out[16]) const;
	void cryptCTR(const void* iv, const void* in, void* out, unsigned int bytes) const;

  private:
	uint32_t _rk[32];
};

} // namespace ZeroTier

#endif
