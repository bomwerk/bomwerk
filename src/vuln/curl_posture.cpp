#include "vuln/curl_posture.hpp"

#include <curl/curl.h>
#include <openssl/opensslv.h>
#include <openssl/ssl.h>

#include <chrono>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "core/text.hpp"

// The build guard on the headers actually compiled against (CMakeLists.txt
// checks the package version too). OpenSSL 3.5 is the first release that
// offers the hybrid post-quantum group X25519MLKEM768 by default; an older one
// would link and run fine and silently fall back to classical key exchange.
static_assert(OPENSSL_VERSION_NUMBER >= 0x30500000L,
              "bomwerk requires OpenSSL 3.5 or later: see docs/cryptography.md");

namespace bomwerk::vuln
{
namespace
{

/// Bounded network patience: a vulnerability lookup is best-effort
/// enrichment, never worth hanging a scan for (rule 1: partial output beats
/// none).
constexpr std::chrono::seconds kConnectTimeout(10);
constexpr std::chrono::seconds kTotalTimeout(60);

/// Hostile-server defense: abort a transfer that exceeds this many response
/// bytes. Real OSV querybatch and NVD CVE responses are at most a few MiB;
/// 32 MiB is generous headroom without letting a malicious proxy exhaust memory.
constexpr std::size_t kMaxResponseBytes = 32u * 1024u * 1024u;

/// Cap on one captured response-header VALUE (conditional GET). A
/// validator is an opaque token of a few dozen bytes: a bulk feed's ETag
/// measured 22 bytes on 2026-08-23: so 256 comfortably accommodates any sane
/// server while making a misbehaving one unable to grow the response object;
/// an over-long value is dropped rather than truncated-and-kept, since a
/// truncated validator would never again compare equal to itself.
constexpr std::size_t kMaxHeaderValueBytes = 256;

/// CURLOPT_WRITEFUNCTION target: append the received bytes to a std::string,
/// aborting the transfer (by consuming zero bytes) past kMaxResponseBytes.
std::size_t append_response_bytes(char* received_data, std::size_t member_size,
                                  std::size_t member_count, void* destination)
{
  auto* response_body = static_cast<std::string*>(destination);
  const std::size_t received_byte_count = member_size * member_count;
  if (response_body->size() + received_byte_count > kMaxResponseBytes)
  {
    return 0;  // libcurl turns this into CURLE_WRITE_ERROR
  }
  response_body->append(received_data, received_byte_count);
  return received_byte_count;
}

/// The negotiated protocol and key exchange group of `easy_handle`'s
/// connection, while that connection is open. Empty when the transfer uses no
/// TLS, when libcurl is built on a TLS library other than OpenSSL, or when
/// OpenSSL reports no group.
std::optional<NegotiatedTls> read_negotiated_tls(CURL* easy_handle)
{
  curl_tlssessioninfo* session_info = nullptr;
  if (curl_easy_getinfo(easy_handle, CURLINFO_TLS_SSL_PTR, &session_info) != CURLE_OK ||
      session_info == nullptr || session_info->backend != CURLSSLBACKEND_OPENSSL ||
      session_info->internals == nullptr)
  {
    return std::nullopt;
  }

  // For the OpenSSL backend, CURLINFO_TLS_SSL_PTR hands back the `SSL*` of
  // the connection (libcurl documents this pairing).
  auto* tls_session = static_cast<SSL*>(session_info->internals);
  const char* protocol = SSL_get_version(tls_session);
  const char* group = SSL_get0_group_name(tls_session);
  if (protocol == nullptr || group == nullptr)
  {
    return std::nullopt;
  }
  return NegotiatedTls{protocol, group};
}

/// CURLOPT_HEADERFUNCTION target: libcurl calls this once per response header
/// LINE (plus once for the status line and once for the blank terminator),
/// never assembling them for us. Every line is consumed (the return value
/// tells libcurl how many bytes we accepted; returning anything else aborts
/// the transfer), and only the names we care about are retained: this is
/// what keeps a hostile server's headers from growing the response object
/// (rule 1: bounded by construction, mirrors kMaxHeaderValueBytes above).
///
/// Each status line also refreshes `captured->tls`, so the value kept is the
/// one of the connection that delivered the final response.
std::size_t capture_response_header(char* header_line, std::size_t member_size,
                                    std::size_t member_count, void* destination)
{
  auto* captured = static_cast<CapturedResponse*>(destination);
  const std::size_t header_length = member_size * member_count;
  std::string_view line(header_line, header_length);
  while (!line.empty() && (line.back() == '\r' || line.back() == '\n'))
  {
    line.remove_suffix(1);
  }

  if (line.starts_with("HTTP/") && captured->easy_handle != nullptr)
  {
    if (std::optional<NegotiatedTls> tls = read_negotiated_tls(captured->easy_handle); tls)
    {
      captured->tls = std::move(tls);
    }
    return header_length;
  }

  const std::size_t colon_position = line.find(':');
  if (colon_position == std::string_view::npos)
  {
    return header_length;  // the blank terminator, or a malformed line: not a header we track
  }

  const std::string_view name = core::trimmed_view(line.substr(0, colon_position));
  std::string_view value = core::trimmed_view(line.substr(colon_position + 1));
  if (value.size() > kMaxHeaderValueBytes)
  {
    return header_length;  // a validator this long is a server misbehaving, not a real one
  }

  if (core::equals_ascii_ignore_case(name, "etag"))
  {
    captured->etag.assign(value);
  }
  else if (core::equals_ascii_ignore_case(name, "last-modified"))
  {
    captured->last_modified.assign(value);
  }
  else if (core::equals_ascii_ignore_case(name, "retry-after"))
  {
    captured->retry_after.assign(value);
  }
  return header_length;
}

}  // namespace

void apply_shared_request_options(CURL* easy_handle, const std::string& url,
                                  const std::string& user_agent, curl_slist* request_headers,
                                  std::string& response_body, CapturedResponse& captured)
{
  captured.easy_handle = easy_handle;
  curl_easy_setopt(easy_handle, CURLOPT_URL, url.c_str());
  curl_easy_setopt(easy_handle, CURLOPT_HTTPHEADER, request_headers);
  curl_easy_setopt(easy_handle, CURLOPT_USERAGENT, user_agent.c_str());
  curl_easy_setopt(easy_handle, CURLOPT_ACCEPT_ENCODING, "");
  curl_easy_setopt(easy_handle, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(easy_handle, CURLOPT_FOLLOWLOCATION, 0L);
  curl_easy_setopt(
      easy_handle, CURLOPT_CONNECTTIMEOUT_MS,
      static_cast<long>(
          std::chrono::duration_cast<std::chrono::milliseconds>(kConnectTimeout).count()));
  curl_easy_setopt(
      easy_handle, CURLOPT_TIMEOUT_MS,
      static_cast<long>(
          std::chrono::duration_cast<std::chrono::milliseconds>(kTotalTimeout).count()));
  curl_easy_setopt(easy_handle, CURLOPT_WRITEFUNCTION, append_response_bytes);
  curl_easy_setopt(easy_handle, CURLOPT_WRITEDATA, &response_body);
  curl_easy_setopt(easy_handle, CURLOPT_HEADERFUNCTION, capture_response_header);
  curl_easy_setopt(easy_handle, CURLOPT_HEADERDATA, &captured);
}

}  // namespace bomwerk::vuln
