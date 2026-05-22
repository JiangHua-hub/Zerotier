#include "ChaCha20.hpp"

namespace ZeroTier {

static inline uint32_t _chachaLoad32(const uint8_t* p)
{
	return ((uint32_t)p[0]) | (((uint32_t)p[1]) << 8) | (((uint32_t)p[2]) << 16) | (((uint32_t)p[3]) << 24);
}

static inline uint32_t _chachaRotl32(uint32_t v, unsigned int c)
{
	return (v << c) | (v >> (32 - c));
}

static inline void _chachaQuarterRound(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d)
{
	a += b; d ^= a; d = _chachaRotl32(d, 16);
	c += d; b ^= c; b = _chachaRotl32(b, 12);
	a += b; d ^= a; d = _chachaRotl32(d, 8);
	c += d; b ^= c; b = _chachaRotl32(b, 7);
}

void ChaCha20::init(const void* key, const void* nonce, uint32_t counter)
{
	static const uint8_t sigma[16] = { 'e', 'x', 'p', 'a', 'n', 'd', ' ', '3', '2', '-', 'b', 'y', 't', 'e', ' ', 'k' };
	const uint8_t* const k = reinterpret_cast<const uint8_t*>(key);
	const uint8_t* const n = reinterpret_cast<const uint8_t*>(nonce);

	_state[0] = _chachaLoad32(sigma + 0);
	_state[1] = _chachaLoad32(sigma + 4);
	_state[2] = _chachaLoad32(sigma + 8);
	_state[3] = _chachaLoad32(sigma + 12);
	for (unsigned int i = 0; i < 8; ++i) {
		_state[4 + i] = _chachaLoad32(k + (i * 4));
	}
	_state[12] = counter;
	_state[13] = _chachaLoad32(n + 0);
	_state[14] = _chachaLoad32(n + 4);
	_state[15] = _chachaLoad32(n + 8);
}

void ChaCha20::crypt(const void* in, void* out, unsigned int bytes)
{
	const uint8_t* src = reinterpret_cast<const uint8_t*>(in);
	uint8_t* dst = reinterpret_cast<uint8_t*>(out);
	uint8_t block[64];

	while (bytes) {
		uint32_t x[16];
		for (unsigned int i = 0; i < 16; ++i) {
			x[i] = _state[i];
		}

		for (unsigned int i = 0; i < 10; ++i) {
			_chachaQuarterRound(x[0], x[4], x[8], x[12]);
			_chachaQuarterRound(x[1], x[5], x[9], x[13]);
			_chachaQuarterRound(x[2], x[6], x[10], x[14]);
			_chachaQuarterRound(x[3], x[7], x[11], x[15]);
			_chachaQuarterRound(x[0], x[5], x[10], x[15]);
			_chachaQuarterRound(x[1], x[6], x[11], x[12]);
			_chachaQuarterRound(x[2], x[7], x[8], x[13]);
			_chachaQuarterRound(x[3], x[4], x[9], x[14]);
		}

		for (unsigned int i = 0; i < 16; ++i) {
			x[i] += _state[i];
			block[(i * 4) + 0] = (uint8_t)(x[i] & 0xff);
			block[(i * 4) + 1] = (uint8_t)((x[i] >> 8) & 0xff);
			block[(i * 4) + 2] = (uint8_t)((x[i] >> 16) & 0xff);
			block[(i * 4) + 3] = (uint8_t)((x[i] >> 24) & 0xff);
		}

		const unsigned int blockBytes = (bytes < sizeof(block)) ? bytes : (unsigned int)sizeof(block);
		for (unsigned int i = 0; i < blockBytes; ++i) {
			dst[i] = src[i] ^ block[i];
		}

		src += blockBytes;
		dst += blockBytes;
		bytes -= blockBytes;
		++_state[12];
	}

	Utils::burn(block, sizeof(block));
}

} // namespace ZeroTier

