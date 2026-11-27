#pragma once

#ifdef WITH_SSL

#include <chrono>
#include <optional>
#include <string>
#include <string_view>

namespace apostol::fcm
{

// --- Service account key ------------------------------------------------------
//
// The JSON key of a Google service account (the file the Firebase console
// downloads). The process signs an assertion with its private key and exchanges
// it at token_uri for an access token (the OAuth 2.0 JWT bearer grant,
// RFC 7523), so the configuration needs no ready-made token.
//
// The private key is a secret: nothing here writes it, or a token, to a log or
// to an error text.

/// The scope of the FCM HTTP v1 API.
inline constexpr std::string_view k_scope = "https://www.googleapis.com/auth/firebase.messaging";

/// Where a key without token_uri is exchanged.
inline constexpr std::string_view k_token_uri = "https://oauth2.googleapis.com/token";

/// Lifetime asked for an assertion; the issuer accepts at most one hour.
inline constexpr std::chrono::seconds k_assertion_life{3600};

struct ServiceAccount
{
    std::string client_email;     // iss of the assertion
    std::string private_key;      // PEM, PKCS#8
    std::string private_key_id;   // kid of the assertion, when present
    std::string token_uri;        // aud of the assertion, and where it is posted
    std::string project_id;       // the FCM project, when the profile names no uri
};

/// Parse a key from its JSON text. On failure returns nothing and sets @p error
/// to a reason that names fields, never their values.
std::optional<ServiceAccount> parse_service_account(std::string_view json, std::string& error);

/// Read and parse a key file.
std::optional<ServiceAccount> load_service_account(const std::string& path, std::string& error);

/// The signed assertion (RS256) for @p now. Empty on failure, with @p error set.
std::string make_assertion(const ServiceAccount& account,
                           std::chrono::system_clock::time_point now,
                           std::string& error);

/// The form body that exchanges @p assertion for an access token.
std::string token_request_body(std::string_view assertion);

struct TokenResponse
{
    std::string          access_token;
    std::chrono::seconds expires_in{0};
};

/// The answer of the token endpoint. Nothing, with @p error set, when the status
/// is not 2xx or the body carries no usable token; the reason is the issuer's
/// `error` / `error_description`, never the body as a whole.
std::optional<TokenResponse> parse_token_response(int status, std::string_view body, std::string& error);

} // namespace apostol::fcm

#endif // WITH_SSL
