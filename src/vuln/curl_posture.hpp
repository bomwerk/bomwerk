#pragma once
#include <curl/curl.h>

#include <optional>
#include <string>

/// Internal to bomwerk_vuln: the libcurl handle posture every feed request
/// shares, and the read-back of what TLS that request actually negotiated.
/// Split out of http_curl.cpp so the hermetic TLS test (test_tls_group)
/// configures its handle with the very function production uses: the
/// endpoint allowlist keeps that test from going through
/// `make_curl_http_get`/`make_curl_http_post` themselves.
namespace bomwerk::vuln
{

/// What the TLS layer agreed on for a transfer.
struct NegotiatedTls
{
  std::string protocol;            ///< e.g. "TLSv1.3"
  std::string key_exchange_group;  ///< e.g. "X25519MLKEM768"
};

/// What the header callback records while a transfer runs: the response
/// validators a conditional GET refresh needs, the registry backoff hint, and
/// the TLS parameters of the connection. A plain struct rather than
/// `HttpResponse` itself: the callback fires before we know the request even
/// succeeded, so it writes into a local that the caller adopts into the result
/// only on success.
///
/// `tls` is read at each response status line, while the connection is still
/// open: once `curl_easy_perform` returns, a server that closed the connection
/// (`Connection: close`) has taken its TLS session with it.
struct CapturedResponse
{
  std::string etag;
  std::string last_modified;
  std::string retry_after;
  std::optional<NegotiatedTls> tls;  ///< empty for a non-TLS or non-OpenSSL transfer

  /// The handle the callback reads `tls` from; set by
  /// `apply_shared_request_options`.
  CURL* easy_handle = nullptr;
};

/// The shared posture of every request this module makes, applied identically
/// to GET and POST: no signals (thread-safety), no redirects (a feed endpoint
/// that redirects is suspicious: rule-1 posture), bounded connect/total
/// timeouts so a dead feed host can never hang a scan, compressed transfer
/// encodings welcome, a bounded response writer, and capture of the response
/// validators and negotiated TLS into `captured`.
///
/// Deliberately sets NO TLS option (no protocol version, cipher or group
/// list): OpenSSL's defaults are what offer the hybrid post-quantum key
/// exchange `X25519MLKEM768` (OpenSSL 3.5 and later), and any list written
/// here would freeze today's choice. test_tls_group fails if one is added
/// that drops the hybrid group. See docs/cryptography.md.
void apply_shared_request_options(CURL* easy_handle, const std::string& url,
                                  const std::string& user_agent, curl_slist* request_headers,
                                  std::string& response_body, CapturedResponse& captured);

}  // namespace bomwerk::vuln
