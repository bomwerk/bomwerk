#include "vuln/http_curl.hpp"

#include <curl/curl.h>
#include <spdlog/spdlog.h>

#include <cstddef>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "core/warning_code.hpp"
#include "vuln/curl_posture.hpp"
#include "vuln/endpoints.hpp"

namespace bomwerk::vuln
{
namespace
{

/// libcurl's global state must be initialized exactly once per process,
/// before the first easy handle, and is deliberately never cleaned up
/// (process lifetime, per libcurl's guidance for multi-threaded programs).
/// `std::call_once` also makes this safe when the CLI runs the OSV and NVD
/// clients on separate threads.
void ensure_curl_global_initialization()
{
  static std::once_flag initialization_flag;
  std::call_once(initialization_flag, [] { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

struct CurlEasyHandleDeleter
{
  void operator()(CURL* easy_handle) const { curl_easy_cleanup(easy_handle); }
};

struct CurlStringListDeleter
{
  void operator()(curl_slist* string_list) const { curl_slist_free_all(string_list); }
};

using CurlEasyHandle = std::unique_ptr<CURL, CurlEasyHandleDeleter>;
using CurlStringList = std::unique_ptr<curl_slist, CurlStringListDeleter>;

/// The host part of one of bomwerk's own feed URLs (`https://host/path?query`
/// gives `host`), for the TLS debug line: the path and query are left out
/// because they carry package coordinates that add nothing to it.
std::string_view url_host(std::string_view url)
{
  constexpr std::string_view kSchemeSeparator = "://";
  const std::size_t scheme_end = url.find(kSchemeSeparator);
  if (scheme_end != std::string_view::npos)
  {
    url.remove_prefix(scheme_end + kSchemeSeparator.size());
  }
  return url.substr(0, url.find_first_of("/?"));
}

/// Debug-level evidence of the key exchange each feed connection used, so
/// `SPDLOG_LEVEL=debug bomwerk scan ...` shows from the binary itself that OSV
/// and NVD agreed on the hybrid post-quantum group (docs/cryptography.md, "How
/// to check it yourself"). Silent at the default level.
void log_negotiated_tls(const std::optional<NegotiatedTls>& negotiated, const std::string& url)
{
  if (!negotiated)
  {
    return;
  }
  spdlog::debug("vuln: TLS to {}: {}, key exchange {}", url_host(url), negotiated->protocol,
                negotiated->key_exchange_group);
}

/// libcurl progress callback: a non-zero return aborts the transfer. Runs
/// inside libcurl, so nothing may escape it.
int abort_if_requested(void* user_data, curl_off_t /*download_total*/, curl_off_t /*downloaded*/,
                       curl_off_t /*upload_total*/, curl_off_t /*uploaded*/)
{
  try
  {
    const auto* should_abort = static_cast<const std::function<bool()>*>(user_data);
    return (*should_abort)() ? 1 : 0;
  }
  catch (...)
  {
    return 0;
  }
}

/// Arm `abort_if_requested` on `easy_handle` when the caller supplied a
/// predicate. `should_abort` must outlive the transfer (it is a member of the
/// transport closure, which does).
void arm_abort_callback(CURL* easy_handle, const std::function<bool()>& should_abort)
{
  if (!should_abort)
  {
    return;
  }
  curl_easy_setopt(easy_handle, CURLOPT_NOPROGRESS, 0L);
  curl_easy_setopt(easy_handle, CURLOPT_XFERINFOFUNCTION, abort_if_requested);
  curl_easy_setopt(easy_handle, CURLOPT_XFERINFODATA, &should_abort);
}

/// Refuse a URL that is not in `vuln/endpoints.hpp`'s registry BEFORE any
/// socket opens. The pinned-host allowlist is the control against feed
/// spoofing; enforcing it here rather than trusting each call
/// site is what makes the control real. Reported like any transport failure
/// (`status_code == 0` plus a warning) so callers need no new error path.
bool reject_unless_allowlisted(const std::string& url, const char* method,
                               core::Result<HttpResponse>& result)
{
  if (is_allowlisted_feed_url(url))
  {
    return false;
  }
  // The URL is echoed because it is bomwerk's own construction, never a
  // secret; request HEADERS are never echoed anywhere in this file.
  result.warn(core::WarningCode::kVulnHttpEndpointNotAllowlisted,
              std::string("HTTP ") + method + " refused: " + url +
                  " is not an allowlisted bomwerk feed endpoint (see --endpoints)");
  return true;
}

/// Run a configured handle and fold the outcome into `result`. `status_code`
/// and `body` are collected on ANY completed request, including a `304 Not
/// Modified` (an empty body there is correct, not a partial failure) :
/// only a transport-level failure (DNS/TCP/TLS/timeout) skips this and leaves
/// `result.value` at its default.
void perform_and_collect(CURL* easy_handle, const std::string& url, const char* method,
                         std::string& response_body, CapturedResponse& captured,
                         core::Result<HttpResponse>& result)
{
  const CURLcode perform_status = curl_easy_perform(easy_handle);
  if (perform_status != CURLE_OK)
  {
    result.warn(core::WarningCode::kVulnHttpRequestFailed,
                std::string("HTTP ") + method + " to " + url +
                    " failed: " + curl_easy_strerror(perform_status));
    return;
  }
  log_negotiated_tls(captured.tls, url);

  long http_status_code = 0;
  curl_easy_getinfo(easy_handle, CURLINFO_RESPONSE_CODE, &http_status_code);
  result.value.status_code = http_status_code;
  result.value.body = std::move(response_body);
  result.value.etag = std::move(captured.etag);
  result.value.last_modified = std::move(captured.last_modified);
  result.value.retry_after = std::move(captured.retry_after);
}

}  // namespace

HttpPostFunction make_curl_http_post(std::string user_agent, std::function<bool()> should_abort)
{
  return [user_agent = std::move(user_agent), should_abort = std::move(should_abort)](
             const HttpRequest& request) -> core::Result<HttpResponse>
  {
    core::Result<HttpResponse> result;
    if (reject_unless_allowlisted(request.url, "POST", result))
    {
      return result;
    }
    ensure_curl_global_initialization();

    const CurlEasyHandle easy_handle(curl_easy_init());
    if (easy_handle == nullptr)
    {
      result.warn(core::WarningCode::kVulnHttpRequestFailed,
                  "HTTP POST to " + request.url + " failed: libcurl initialization failed");
      return result;
    }

    const CurlStringList request_headers(
        curl_slist_append(nullptr, "Content-Type: application/json"));

    std::string response_body;
    CapturedResponse captured;
    apply_shared_request_options(easy_handle.get(), request.url, user_agent, request_headers.get(),
                                 response_body, captured);
    arm_abort_callback(easy_handle.get(), should_abort);
    curl_easy_setopt(easy_handle.get(), CURLOPT_POSTFIELDSIZE,
                     static_cast<long>(request.body.size()));
    curl_easy_setopt(easy_handle.get(), CURLOPT_COPYPOSTFIELDS, request.body.c_str());

    perform_and_collect(easy_handle.get(), request.url, "POST", response_body, captured, result);
    return result;
  };
}

HttpGetFunction make_curl_http_get(std::string user_agent, std::function<bool()> should_abort)
{
  return [user_agent = std::move(user_agent), should_abort = std::move(should_abort)](
             const HttpGetRequest& request) -> core::Result<HttpResponse>
  {
    core::Result<HttpResponse> result;
    if (reject_unless_allowlisted(request.url, "GET", result))
    {
      return result;
    }
    ensure_curl_global_initialization();

    const CurlEasyHandle easy_handle(curl_easy_init());
    if (easy_handle == nullptr)
    {
      result.warn(core::WarningCode::kVulnHttpRequestFailed,
                  "HTTP GET to " + request.url + " failed: libcurl initialization failed");
      return result;
    }

    // Caller-supplied headers may carry an API key. They are handed straight
    // to libcurl and are never logged, warned about, or otherwise copied.
    CurlStringList request_headers;
    for (const std::string& header : request.headers)
    {
      curl_slist* extended = curl_slist_append(request_headers.get(), header.c_str());
      if (extended == nullptr)
      {
        result.warn(core::WarningCode::kVulnHttpRequestFailed,
                    "HTTP GET to " + request.url + " failed: cannot build request headers");
        return result;
      }
      // curl_slist_append owns the list from here; release before re-adopting
      // so the extended head is freed exactly once.
      static_cast<void>(request_headers.release());
      request_headers.reset(extended);
    }

    std::string response_body;
    CapturedResponse captured;
    apply_shared_request_options(easy_handle.get(), request.url, user_agent, request_headers.get(),
                                 response_body, captured);
    arm_abort_callback(easy_handle.get(), should_abort);
    curl_easy_setopt(easy_handle.get(), CURLOPT_HTTPGET, 1L);

    perform_and_collect(easy_handle.get(), request.url, "GET", response_body, captured, result);
    return result;
  };
}

}  // namespace bomwerk::vuln
