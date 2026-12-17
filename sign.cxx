#include "cagliostr.hxx"
#include <ctime>
#include <iomanip>
#include <iostream>
#include <sstream>

#include <openssl/evp.h>

#include <secp256k1.h>
#include <secp256k1_schnorrsig.h>

static inline int hex_value_lower(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  return -1;
}

static inline int hex_value(char c) {
  auto v = hex_value_lower(c);
  if (v >= 0) {
    return v;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

// NIP-01 requires lowercase hex for pubkey and sig fields.
static inline std::vector<uint8_t> hex2bytes(const std::string &hex) {
  std::vector<uint8_t> bytes;
  if (hex.size() % 2 != 0) {
    return bytes;
  }
  bytes.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    auto hi = hex_value_lower(hex[i]);
    auto lo = hex_value_lower(hex[i + 1]);
    if (hi < 0 || lo < 0) {
      return {};
    }
    bytes.push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return bytes;
}

static inline std::string digest2hex(const uint8_t data[32]) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string hex(64, '\0');
  for (size_t i = 0; i < 32; ++i) {
    hex[i * 2] = digits[data[i] >> 4];
    hex[i * 2 + 1] = digits[data[i] & 0x0f];
  }
  return hex;
}

static secp256k1_context *verify_context() {
  static secp256k1_context *ctx =
      secp256k1_context_create(SECP256K1_CONTEXT_VERIFY);
  return ctx;
}

static bool signature_verify(const std::vector<uint8_t> &bytes_sig,
                             const std::vector<uint8_t> &bytes_pub,
                             const uint8_t digest[32]) {
  if (bytes_sig.size() != 64 || bytes_pub.size() != 32) {
    return false;
  }
  auto *ctx = verify_context();
  secp256k1_xonly_pubkey pub;
  if (!secp256k1_xonly_pubkey_parse(ctx, &pub, bytes_pub.data())) {
    return false;
  }

  return secp256k1_schnorrsig_verify(ctx, bytes_sig.data(), digest,
#ifdef SECP256K1_SCHNORRSIG_EXTRAPARAMS_INIT
                                     32,
#endif
                                     &pub);
}

static bool parse_non_negative_int64(const std::string &s, int64_t &out) {
  if (s.empty()) {
    return false;
  }
  for (unsigned char c : s) {
    if (c < '0' || c > '9') {
      return false;
    }
  }
  const auto *first = s.data();
  const auto *last = first + s.size();
  auto [ptr, ec] = std::from_chars(first, last, out);
  return ec == std::errc() && ptr == last && out >= 0;
}

bool check_delegation_conditions(const event_t &ev,
                                 const std::string &conditions) {
  if (conditions.empty()) {
    return true;
  }
  // NIP-26: conditions are AND-combined, except that multiple conditions
  // on the same field enumerate the permitted values (e.g. "kind=0&kind=1"
  // permits kind 0 or 1). Unknown or malformed conditions fail closed.
  bool has_kind_condition = false;
  bool kind_matched = false;
  size_t start = 0;
  while (true) {
    auto amp = conditions.find('&', start);
    std::string condition = (amp == std::string::npos)
                                ? conditions.substr(start)
                                : conditions.substr(start, amp - start);
    if (condition.empty()) {
      return false;
    }

    auto op_pos = condition.find_first_of("=<>");
    if (op_pos == std::string::npos) {
      return false;
    }

    auto key = condition.substr(0, op_pos);
    auto op = condition[op_pos];
    auto value = condition.substr(op_pos + 1);

    if (key == "kind" && op == '=') {
      int64_t allowed_kind = 0;
      if (!parse_non_negative_int64(value, allowed_kind) ||
          allowed_kind > std::numeric_limits<int>::max()) {
        return false;
      }
      has_kind_condition = true;
      if (ev.kind == static_cast<int>(allowed_kind)) {
        kind_matched = true;
      }
    } else if (key == "created_at" && (op == '<' || op == '>')) {
      int64_t timestamp = 0;
      if (!parse_non_negative_int64(value, timestamp)) {
        return false;
      }
      if (op == '<' && ev.created_at >= timestamp) {
        return false;
      } else if (op == '>' && ev.created_at <= timestamp) {
        return false;
      }
    } else {
      return false;
    }

    if (amp == std::string::npos) {
      break;
    }
    start = amp + 1;
  }
  if (has_kind_condition && !kind_matched) {
    return false;
  }
  return true;
}

static bool check_delegation(const event_t &ev,
                             const std::string &delegator_pubkey,
                             const std::string &conditions,
                             const std::string &delegation_sig) {
  if (!check_delegation_conditions(ev, conditions)) {
    return false;
  }

  std::string delegation_str;
  delegation_str.reserve(18 + ev.pubkey.size() + conditions.size());
  delegation_str += "nostr:delegation:";
  delegation_str += ev.pubkey;
  delegation_str += ":";
  delegation_str += conditions;

  uint8_t delegation_digest[32] = {0};
  EVP_Digest(delegation_str.data(), delegation_str.size(), delegation_digest,
             nullptr, EVP_sha256(), nullptr);

  auto bytes_delegation_sig = hex2bytes(delegation_sig);
  auto bytes_delegator_pub = hex2bytes(delegator_pubkey);

  return signature_verify(bytes_delegation_sig, bytes_delegator_pub,
                          delegation_digest);
}

int count_leading_zero_bits(const std::string &hex) {
  int count = 0;
  for (const auto c : hex) {
    auto nibble = hex_value(c);
    if (nibble < 0) {
      break;
    }
    if (nibble == 0) {
      count += 4;
      continue;
    }
    if (nibble <= 1) {
      count += 3;
    } else if (nibble <= 3) {
      count += 2;
    } else if (nibble <= 7) {
      count += 1;
    }
    break;
  }
  return count;
}

bool check_event(const event_t &ev) {
  nlohmann::json check = nlohmann::json::array({
      0,
      ev.pubkey,
      ev.created_at,
      ev.kind,
      ev.tags,
      ev.content,
  });
  auto dump = check.dump();
  check.clear();

  uint8_t digest[32] = {0};
  EVP_Digest(dump.data(), dump.size(), digest, nullptr, EVP_sha256(), nullptr);

  auto id = digest2hex(digest);
  if (id != ev.id) {
    return false;
  }

  auto bytes_sig = hex2bytes(ev.sig);
  auto bytes_pub = hex2bytes(ev.pubkey);
  if (!signature_verify(bytes_sig, bytes_pub, digest)) {
    return false;
  }

  for (const auto &tag : ev.tags) {
    if (tag.size() >= 4 && tag[0] == "delegation") {
      const auto &delegator_pubkey = tag[1];
      const auto &conditions = tag[2];
      const auto &delegation_sig = tag[3];

      if (!check_delegation(ev, delegator_pubkey, conditions, delegation_sig)) {
        return false;
      }
    }
  }

  return true;
}
