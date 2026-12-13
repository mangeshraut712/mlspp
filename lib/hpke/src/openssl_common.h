#pragma once

#include <cstddef>
#include <hpke/hpke.h>
#include <memory>
#include <namespace.h>
#include <openssl/asn1.h>
#include <stdexcept>

namespace MLS_NAMESPACE::hpke {

// OpenSSL 4.1 introduced ASN1_STRING_get_length and deprecated the old name.
inline size_t
asn1_string_length(const ASN1_STRING* str)
{
#if defined(OPENSSL_VERSION_MAJOR) && OPENSSL_VERSION_NUMBER >= 0x40100000L
  return ASN1_STRING_get_length(str);
#else
  return static_cast<size_t>(ASN1_STRING_length(str));
#endif
}

template<typename T>
void
typed_delete(T* ptr);

template<typename T>
using typed_unique_ptr = std::unique_ptr<T, decltype(&typed_delete<T>)>;

template<typename T>
typed_unique_ptr<T>
make_typed_unique(T* ptr)
{
  return typed_unique_ptr<T>(ptr, typed_delete<T>);
}

std::runtime_error
openssl_error();

} // namespace MLS_NAMESPACE::hpke
