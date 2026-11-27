#ifdef WITH_SSL

#include "MessageServer/FcmServiceAccount.hpp"

#include "apostol/base64.hpp"
#include "apostol/http_utils.hpp"

#include <nlohmann/json.hpp>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <fstream>
#include <memory>
#include <sstream>

namespace apostol::fcm
{

namespace
{

std::string base64url(std::string_view data)
{
    std::string s = base64_encode(data);
    for (auto& c : s) {
        if (c == '+') c = '-';
        else if (c == '/') c = '_';
    }
    while (!s.empty() && s.back() == '=')
        s.pop_back();
    return s;
}

struct BioFree  { void operator()(BIO* p) const noexcept { BIO_free(p); } };
struct PkeyFree { void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); } };
struct MdFree   { void operator()(EVP_MD_CTX* p) const noexcept { EVP_MD_CTX_free(p); } };

std::unique_ptr<EVP_PKEY, PkeyFree> read_private_key(std::string_view pem)
{
    std::unique_ptr<BIO, BioFree> bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!bio)
        return nullptr;
    // A null passphrase callback with no user data: an encrypted key is refused,
    // not prompted for on the terminal.
    static auto no_pass = [](char*, int, int, void*) -> int { return 0; };
    std::unique_ptr<EVP_PKEY, PkeyFree> key(PEM_read_bio_PrivateKey(bio.get(), nullptr, no_pass, nullptr));
    // A refusal leaves its reasons on the thread's error queue, where the next
    // TLS call of the event loop would read them as its own.
    if (!key)
        ERR_clear_error();
    return key;
}

std::string string_field(const nlohmann::json& j, const char* name)
{
    auto it = j.find(name);
    return (it != j.end() && it->is_string()) ? it->get<std::string>() : std::string{};
}

} // namespace

std::optional<ServiceAccount> parse_service_account(std::string_view json, std::string& error)
{
    nlohmann::json j = nlohmann::json::parse(json, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        error = "not a JSON object";
        return std::nullopt;
    }

    const std::string type = string_field(j, "type");
    if (!type.empty() && type != "service_account") {
        error = "type is not service_account";
        return std::nullopt;
    }

    ServiceAccount a;
    a.client_email   = string_field(j, "client_email");
    a.private_key    = string_field(j, "private_key");
    a.private_key_id = string_field(j, "private_key_id");
    a.token_uri      = string_field(j, "token_uri");
    a.project_id     = string_field(j, "project_id");

    if (a.client_email.empty()) {
        error = "client_email is missing";
        return std::nullopt;
    }
    if (a.private_key.empty()) {
        error = "private_key is missing";
        return std::nullopt;
    }
    if (a.token_uri.empty())
        a.token_uri = std::string(k_token_uri);

    auto key = read_private_key(a.private_key);
    if (!key || EVP_PKEY_base_id(key.get()) != EVP_PKEY_RSA) {
        error = "private_key is not an unencrypted RSA key in PEM";
        return std::nullopt;
    }

    return a;
}

std::optional<ServiceAccount> load_service_account(const std::string& path, std::string& error)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        error = "cannot be read";
        return std::nullopt;
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    return parse_service_account(ss.str(), error);
}

std::string make_assertion(const ServiceAccount& account,
                           std::chrono::system_clock::time_point now,
                           std::string& error)
{
    const auto iat = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();

    nlohmann::json header = {{"alg", "RS256"}, {"typ", "JWT"}};
    if (!account.private_key_id.empty())
        header["kid"] = account.private_key_id;

    const nlohmann::json claims = {
        {"iss",   account.client_email},
        {"scope", k_scope},
        {"aud",   account.token_uri},
        {"iat",   iat},
        {"exp",   iat + k_assertion_life.count()},
    };

    const std::string input = base64url(header.dump()) + "." + base64url(claims.dump());

    auto key = read_private_key(account.private_key);
    if (!key) {
        error = "private_key cannot be loaded";
        return {};
    }

    std::unique_ptr<EVP_MD_CTX, MdFree> ctx(EVP_MD_CTX_new());
    std::size_t len = 0;
    if (!ctx
        || EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key.get()) != 1
        || EVP_DigestSign(ctx.get(), nullptr, &len,
                          reinterpret_cast<const unsigned char*>(input.data()), input.size()) != 1) {
        ERR_clear_error();
        error = "the assertion cannot be signed";
        return {};
    }

    std::string sig(len, '\0');
    if (EVP_DigestSign(ctx.get(), reinterpret_cast<unsigned char*>(sig.data()), &len,
                       reinterpret_cast<const unsigned char*>(input.data()), input.size()) != 1) {
        ERR_clear_error();
        error = "the assertion cannot be signed";
        return {};
    }
    sig.resize(len);

    return input + "." + base64url(sig);
}

std::string token_request_body(std::string_view assertion)
{
    return "grant_type=" + url_encode("urn:ietf:params:oauth:grant-type:jwt-bearer")
         + "&assertion=" + url_encode(assertion);
}

std::optional<TokenResponse> parse_token_response(int status, std::string_view body, std::string& error)
{
    nlohmann::json j = nlohmann::json::parse(body, nullptr, false);
    const bool object = !j.is_discarded() && j.is_object();

    if (status < 200 || status >= 300) {
        error = "HTTP " + std::to_string(status);
        if (object) {
            const std::string code = string_field(j, "error");
            const std::string text = string_field(j, "error_description");
            if (!code.empty())
                error += ": " + code;
            if (!text.empty())
                error += " (" + text.substr(0, 200) + ")";
        }
        return std::nullopt;
    }

    if (!object) {
        error = "the answer is not a JSON object";
        return std::nullopt;
    }

    TokenResponse r;
    r.access_token = string_field(j, "access_token");
    if (r.access_token.empty()) {
        error = "the answer carries no access_token";
        return std::nullopt;
    }

    auto it = j.find("expires_in");
    if (it != j.end() && it->is_number())
        r.expires_in = std::chrono::seconds(static_cast<long long>(it->get<double>()));
    else if (it != j.end() && it->is_string()) {
        try { r.expires_in = std::chrono::seconds(std::stoll(it->get<std::string>())); } catch (...) {}
    }
    if (r.expires_in.count() <= 0) {
        error = "the answer carries no usable expires_in";
        return std::nullopt;
    }

    return r;
}

} // namespace apostol::fcm

#endif // WITH_SSL
