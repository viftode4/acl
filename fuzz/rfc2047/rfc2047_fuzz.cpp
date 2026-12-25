// libFuzzer target for the RFC 2047 encoded-word decoder in lib_acl_cpp.
// The first input byte picks the target charset and whether to strip
// line breaks; the rest is the header text.
#include <stddef.h>
#include <stdint.h>
#include "acl_cpp/stdlib/string.hpp"
#include "acl_cpp/mime/rfc2047.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
	if (size < 2 || size > (1 << 16)) {
		return 0;
	}
	static const char* charsets[] = {
		"gb2312", "utf-8", "big5", "iso-8859-1", "koi8-r", "", "no-such-charset"
	};
	const char* to = charsets[data[0] % 7];
	bool strip = (data[0] & 0x80) != 0;
	const char* in = reinterpret_cast<const char*>(data + 1);
	int n = static_cast<int>(size - 1);
	acl::string out;
	acl::rfc2047::decode(in, n, &out, to, strip, (data[0] & 0x40) == 0);
	return 0;
}
