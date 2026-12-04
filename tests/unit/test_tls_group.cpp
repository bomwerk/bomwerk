// Proves, without the network, that a feed request configured exactly as
// production configures it negotiates the hybrid post-quantum key exchange
// X25519MLKEM768 when the server offers it, and that the TLS read-back
// (`CapturedResponse::tls`) reports what was really agreed. The server closes
// the connection after its response (`Connection: close`), the case where a
// read-back after `curl_easy_perform` would find no TLS session left. The
// server is an in-process OpenSSL listener on
// 127.0.0.1 with a throwaway self-signed certificate; the client is libcurl
// with `apply_shared_request_options` (the production posture) and nothing else
// but that certificate as its trust anchor. See docs/cryptography.md.
#include <arpa/inet.h>
#include <curl/curl.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstddef>
#include <cstdio>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <thread>

#include "support/check.hpp"
#include "vuln/curl_posture.hpp"

namespace vuln = bomwerk::vuln;

namespace
{

/// ctest treats this exit code as SKIP (set_tests_properties in CMakeLists.txt):
/// a sandbox that forbids even a loopback socket is not a TLS regression.
constexpr int kSkipReturnCode = 77;

constexpr std::string_view kHybridGroup = "X25519MLKEM768";
/// `SSL_CTX_set1_groups_list` takes either spelling, but `SSL_get0_group_name`
/// reports this group in lower case (and the hybrid one as above).
constexpr std::string_view kClassicalGroup = "x25519";
constexpr long kCertificateLifetimeSeconds = 60L * 60L;

/// A self-signed P-256 certificate for 127.0.0.1, its key, and its PEM text
/// (the client's only trust anchor).
struct TestCertificate
{
  EVP_PKEY* key = nullptr;
  X509* certificate = nullptr;
  std::string pem;

  TestCertificate() = default;
  TestCertificate(const TestCertificate&) = delete;
  TestCertificate& operator=(const TestCertificate&) = delete;
  ~TestCertificate()
  {
    X509_free(certificate);
    EVP_PKEY_free(key);
  }
};

void add_extension(X509* certificate, int extension_nid, const char* value)
{
  X509V3_CTX extension_context;
  X509V3_set_ctx_nodb(&extension_context);
  X509V3_set_ctx(&extension_context, certificate, certificate, nullptr, nullptr, 0);
  X509_EXTENSION* extension =
      X509V3_EXT_conf_nid(nullptr, &extension_context, extension_nid, value);
  BOMWERK_TEST_CHECK(extension != nullptr);
  BOMWERK_TEST_CHECK(X509_add_ext(certificate, extension, -1) == 1);
  X509_EXTENSION_free(extension);
}

void make_test_certificate(TestCertificate& out)
{
  out.key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
  BOMWERK_TEST_CHECK(out.key != nullptr);

  out.certificate = X509_new();
  BOMWERK_TEST_CHECK(out.certificate != nullptr);
  BOMWERK_TEST_CHECK(X509_set_version(out.certificate, X509_VERSION_3) == 1);
  BOMWERK_TEST_CHECK(ASN1_INTEGER_set(X509_get_serialNumber(out.certificate), 1) == 1);
  BOMWERK_TEST_CHECK(X509_gmtime_adj(X509_getm_notBefore(out.certificate), -60) != nullptr);
  BOMWERK_TEST_CHECK(
      X509_gmtime_adj(X509_getm_notAfter(out.certificate), kCertificateLifetimeSeconds) != nullptr);
  BOMWERK_TEST_CHECK(X509_set_pubkey(out.certificate, out.key) == 1);

  X509_NAME* name = X509_get_subject_name(out.certificate);
  BOMWERK_TEST_CHECK(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                                reinterpret_cast<const unsigned char*>("127.0.0.1"),
                                                -1, -1, 0) == 1);
  BOMWERK_TEST_CHECK(X509_set_issuer_name(out.certificate, name) == 1);
  add_extension(out.certificate, NID_basic_constraints, "critical,CA:TRUE");
  add_extension(out.certificate, NID_subject_key_identifier, "hash");
  add_extension(out.certificate, NID_subject_alt_name, "IP:127.0.0.1");
  BOMWERK_TEST_CHECK(X509_sign(out.certificate, out.key, EVP_sha256()) > 0);

  BIO* pem_buffer = BIO_new(BIO_s_mem());
  BOMWERK_TEST_CHECK(pem_buffer != nullptr);
  BOMWERK_TEST_CHECK(PEM_write_bio_X509(pem_buffer, out.certificate) == 1);
  char* pem_data = nullptr;
  const long pem_length = BIO_get_mem_data(pem_buffer, &pem_data);
  BOMWERK_TEST_CHECK(pem_length > 0);
  out.pem.assign(pem_data, static_cast<std::size_t>(pem_length));
  BIO_free(pem_buffer);
}

/// A listening loopback socket on an ephemeral port, or nullopt when the
/// environment does not allow one.
struct Listener
{
  int socket_descriptor = -1;
  unsigned short port = 0;
};

std::optional<Listener> open_loopback_listener()
{
  const int socket_descriptor = socket(AF_INET, SOCK_STREAM, 0);
  if (socket_descriptor < 0)
  {
    return std::nullopt;
  }
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = 0;
  socklen_t address_length = sizeof(address);
  if (bind(socket_descriptor, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
      listen(socket_descriptor, 1) != 0 ||
      getsockname(socket_descriptor, reinterpret_cast<sockaddr*>(&address), &address_length) != 0)
  {
    close(socket_descriptor);
    return std::nullopt;
  }
  return Listener{socket_descriptor, ntohs(address.sin_port)};
}

/// Accept one connection on `listener`, complete a TLS 1.3 handshake that
/// allows ONLY `server_groups`, answer one HTTP request with 200, and record
/// the group the server saw (empty if the handshake failed).
void serve_one_request(const Listener& listener, const TestCertificate& certificate,
                       const std::string& server_groups, std::string& server_side_group)
{
  SSL_CTX* server_context = SSL_CTX_new(TLS_server_method());
  BOMWERK_TEST_CHECK(server_context != nullptr);
  BOMWERK_TEST_CHECK(SSL_CTX_set_min_proto_version(server_context, TLS1_3_VERSION) == 1);
  BOMWERK_TEST_CHECK(SSL_CTX_use_certificate(server_context, certificate.certificate) == 1);
  BOMWERK_TEST_CHECK(SSL_CTX_use_PrivateKey(server_context, certificate.key) == 1);
  BOMWERK_TEST_CHECK(SSL_CTX_set1_groups_list(server_context, server_groups.c_str()) == 1);

  const int connection = accept(listener.socket_descriptor, nullptr, nullptr);
  BOMWERK_TEST_CHECK(connection >= 0);
  SSL* server_session = SSL_new(server_context);
  BOMWERK_TEST_CHECK(server_session != nullptr);
  BOMWERK_TEST_CHECK(SSL_set_fd(server_session, connection) == 1);

  if (SSL_accept(server_session) == 1)
  {
    if (const char* group = SSL_get0_group_name(server_session); group != nullptr)
    {
      server_side_group = group;
    }
    // Read until the end of the request headers; the client sends no body.
    std::string request;
    char buffer[1024];
    while (request.find("\r\n\r\n") == std::string::npos)
    {
      const int received = SSL_read(server_session, buffer, sizeof(buffer));
      if (received <= 0)
      {
        break;
      }
      request.append(buffer, static_cast<std::size_t>(received));
    }
    constexpr std::string_view kResponse =
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    SSL_write(server_session, kResponse.data(), static_cast<int>(kResponse.size()));
    SSL_shutdown(server_session);
  }

  SSL_free(server_session);
  close(connection);
  SSL_CTX_free(server_context);
}

struct ClientOutcome
{
  CURLcode perform_status = CURLE_FAILED_INIT;
  long status_code = 0;
  std::string body;
  std::optional<vuln::NegotiatedTls> negotiated;
};

/// One GET to the local server with the production handle posture. The only
/// additions are the test certificate as trust anchor and a proxy bypass so a
/// developer's `https_proxy` cannot route loopback traffic elsewhere; neither
/// touches the TLS groups.
ClientOutcome fetch_with_production_posture(unsigned short port, const std::string& trust_pem)
{
  ClientOutcome outcome;
  CURL* easy_handle = curl_easy_init();
  BOMWERK_TEST_CHECK(easy_handle != nullptr);

  const std::string url = "https://127.0.0.1:" + std::to_string(port) + "/";
  vuln::CapturedResponse captured;
  vuln::apply_shared_request_options(easy_handle, url, "bomwerk-test", nullptr, outcome.body,
                                     captured);
  curl_blob trust_anchor{const_cast<char*>(trust_pem.data()), trust_pem.size(), CURL_BLOB_COPY};
  curl_easy_setopt(easy_handle, CURLOPT_CAINFO_BLOB, &trust_anchor);
  curl_easy_setopt(easy_handle, CURLOPT_NOPROXY, "*");

  outcome.perform_status = curl_easy_perform(easy_handle);
  if (outcome.perform_status == CURLE_OK)
  {
    curl_easy_getinfo(easy_handle, CURLINFO_RESPONSE_CODE, &outcome.status_code);
    outcome.negotiated = captured.tls;
  }
  else
  {
    std::fprintf(stderr, "test_tls_group: curl_easy_perform: %s\n",
                 curl_easy_strerror(outcome.perform_status));
  }
  curl_easy_cleanup(easy_handle);
  return outcome;
}

/// Run one client/server exchange where the server accepts only
/// `server_groups`. Returns false when no loopback socket is available.
bool exchange(const TestCertificate& certificate, const std::string& server_groups,
              ClientOutcome& client, std::string& server_side_group)
{
  const std::optional<Listener> listener = open_loopback_listener();
  if (!listener)
  {
    return false;
  }
  std::thread server(serve_one_request, std::cref(*listener), std::cref(certificate),
                     std::cref(server_groups), std::ref(server_side_group));
  client = fetch_with_production_posture(listener->port, certificate.pem);
  server.join();
  close(listener->socket_descriptor);
  return true;
}

}  // namespace

int main()
{
  curl_global_init(CURL_GLOBAL_DEFAULT);
  TestCertificate certificate;
  make_test_certificate(certificate);

  // Given a server that accepts ONLY the hybrid group X25519MLKEM768,
  // when bomwerk's production request posture connects to it,
  // then the request succeeds and both sides report X25519MLKEM768.
  // This fails if a TLS group or curve list is ever set on the handle that
  // leaves the hybrid group out, or if the linked OpenSSL stops offering it.
  {
    ClientOutcome client;
    std::string server_side_group;
    if (!exchange(certificate, std::string(kHybridGroup), client, server_side_group))
    {
      std::puts("test_tls_group: SKIP (no loopback socket)");
      curl_global_cleanup();
      return kSkipReturnCode;
    }
    BOMWERK_TEST_CHECK(client.perform_status == CURLE_OK);
    BOMWERK_TEST_CHECK(client.status_code == 200);
    BOMWERK_TEST_CHECK(client.body == "ok");
    BOMWERK_TEST_CHECK(client.negotiated.has_value());
    BOMWERK_TEST_CHECK(client.negotiated->protocol == "TLSv1.3");
    BOMWERK_TEST_CHECK(client.negotiated->key_exchange_group == kHybridGroup);
    BOMWERK_TEST_CHECK(server_side_group == kHybridGroup);
  }

  // Given a server that accepts only the classical group X25519,
  // when the same posture connects,
  // then the read-back reports X25519: it reads what was agreed
  // rather than repeating the name the first scenario expects.
  {
    ClientOutcome client;
    std::string server_side_group;
    BOMWERK_TEST_CHECK(
        exchange(certificate, std::string(kClassicalGroup), client, server_side_group));
    BOMWERK_TEST_CHECK(client.perform_status == CURLE_OK);
    BOMWERK_TEST_CHECK(client.negotiated.has_value());
    BOMWERK_TEST_CHECK(client.negotiated->key_exchange_group == kClassicalGroup);
    BOMWERK_TEST_CHECK(server_side_group == kClassicalGroup);
  }

  curl_global_cleanup();
  std::puts("test_tls_group: OK");
  return 0;
}
