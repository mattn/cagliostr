#ifndef _CAGLIOSTR_H_
#define _CAGLIOSTR_H_

#include <string>
#include <charconv>
#include <limits>
#if defined(__GLIBC__)
#include <malloc.h>
#endif

#include <functional>
#include <nlohmann/json.hpp>
#include <optional>
#include <spdlog/common.h>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/spdlog.h>

using event_t = struct event_t {
  std::string id;
  std::string pubkey;
  std::time_t created_at;
  int kind;
  std::vector<std::vector<std::string>> tags;
  std::string content;
  std::string sig;
};

using filter_t = struct filter_t {
  std::vector<std::string> ids{};
  std::vector<std::string> authors{};
  std::vector<int> kinds{};
  std::vector<std::vector<std::string>> tags{};
  std::optional<std::time_t> since;
  std::optional<std::time_t> until;
  int limit{500};
  std::string search;
  // NIP-01: an empty ids/authors/kinds/tag list can never be satisfied.
  bool match_nothing{false};
};

using storage_context_t = struct storage_context_t {
  void (*init)(const std::string &);
  void (*deinit)();
  std::optional<event_t> (*get_event_by_id)(const std::string &);
  bool (*insert_record)(const event_t &);
  // NIP-01 atomic replacement for replaceable (is_addressable=false) and
  // addressable (is_addressable=true) events. Returns 1 if inserted, 0 if a
  // newer or equal-winning event already exists, -1 on storage error.
  int (*replace_record)(const event_t &, bool);
  int (*delete_record_by_id_and_pubkey)(const std::string &,
                                        const std::string &);
  int (*delete_record_by_kind_and_pubkey)(int, const std::string &,
                                          std::time_t);
  int (*delete_record_by_kind_and_pubkey_and_dtag)(
      int, const std::string &, const std::vector<std::string> &, std::time_t);
  int (*delete_record_by_id_and_kind_and_ptag)(
      const std::string &, int, const std::vector<std::string> &);
  int (*delete_all_events_by_pubkey)(const std::string &, std::time_t);
  bool (*send_records)(std::function<void(const nlohmann::json &)>,
                       const std::string &, const std::vector<filter_t> &, bool,
                       bool *, const std::string &);
};

void storage_context_init_sqlite3(storage_context_t &);
void storage_context_init_postgresql(storage_context_t &);

bool check_event(const event_t &);
bool check_delegation_conditions(const event_t &, const std::string &);

// Redis pub/sub notifier used to propagate accepted events between relay
// instances. When notifier_init() has not been called every function is a
// cheap no-op and events are only delivered to this instance's clients.
// on_event is invoked on the notifier's own thread, only for events that
// passed check_event().
bool notifier_init(const std::string &url, const std::string &channel,
                   std::function<void(const event_t &)> on_event);
void notifier_deinit();
bool notifier_enabled();
bool notifier_publish(const event_t &);

// NIP-13: count the number of leading zero bits in a hex-encoded event id.
int count_leading_zero_bits(const std::string &);

inline void to_json(nlohmann::json &j, const event_t &e) {
  j = nlohmann::json{
      {"id", e.id},           {"pubkey", e.pubkey},
      {"content", e.content}, {"created_at", e.created_at},
      {"kind", e.kind},       {"tags", e.tags},
      {"sig", e.sig},
  };
}

inline void from_json(const nlohmann::json &j, event_t &e) {
  j.at("id").get_to(e.id);
  j.at("pubkey").get_to(e.pubkey);
  j.at("content").get_to(e.content);
  j.at("created_at").get_to(e.created_at);
  j.at("kind").get_to(e.kind);
  j.at("tags").get_to(e.tags);
  j.at("sig").get_to(e.sig);
}

// NIP-09: parse an addressable event coordinate ("kind:pubkey:dtag") from an
// "a" tag value. Returns false when the value is malformed.
inline bool parse_a_coordinate(const std::string &coordinate, int &kind,
                               std::string &pubkey, std::string &dtag) {
  auto first = coordinate.find(':');
  if (first == std::string::npos) {
    return false;
  }
  auto second = coordinate.find(':', first + 1);
  if (second == std::string::npos) {
    return false;
  }
  const auto kind_str = coordinate.substr(0, first);
  if (kind_str.empty()) {
    return false;
  }
  try {
    size_t pos = 0;
    kind = std::stoi(kind_str, &pos);
    if (pos != kind_str.size()) {
      return false;
    }
  } catch (const std::exception &) {
    return false;
  }
  pubkey = coordinate.substr(first + 1, second - first - 1);
  dtag = coordinate.substr(second + 1);
  if (pubkey.empty()) {
    return false;
  }
  return true;
}

// NIP-22: report whether created_at falls within the accepted window relative
// to the current time. A limit of 0 disables that side of the check.
inline bool created_at_within_limits(std::time_t created_at, std::time_t now,
                                     std::time_t lower_limit,
                                     std::time_t upper_limit) {
  if (lower_limit > 0) {
    if (now >= std::numeric_limits<std::time_t>::min() + lower_limit &&
        created_at < now - lower_limit) {
      return false;
    }
  }
  if (upper_limit > 0) {
    if (now <= std::numeric_limits<std::time_t>::max() - upper_limit &&
        created_at > now + upper_limit) {
      return false;
    }
  }
  return true;
}

// NIP-70: an event with a "-" tag (regardless of trailing elements) requires
// NIP-42 authentication as the event's author.
inline bool
is_protected_event(const std::vector<std::vector<std::string>> &tags) {
  for (const auto &tag : tags) {
    if (!tag.empty() && tag[0] == "-") {
      return true;
    }
  }
  return false;
}

inline std::string normalize_relay_url(std::string url) {
  while (!url.empty() && url.back() == '/') {
    url.pop_back();
  }
  return url;
}

// Match a relay tag value against the configured service URL. An empty
// service_url never matches a relay tag value (only "ALL_RELAYS" when allowed).
inline bool matches_relay_tag(const std::string &tag_value,
                              const std::string &service_url,
                              bool allow_all_relays = false) {
  if (allow_all_relays && tag_value == "ALL_RELAYS") {
    return true;
  }
  const auto expected = normalize_relay_url(service_url);
  if (expected.empty()) {
    return false;
  }
  return normalize_relay_url(tag_value) == expected;
}

// NIP-01: the identifier of an addressable event is the value of its first
// "d" tag (or "" when absent or empty).
inline std::string
extract_d_tag(const std::vector<std::vector<std::string>> &tags) {
  for (const auto &tag : tags) {
    if (!tag.empty() && tag[0] == "d") {
      return tag.size() >= 2 ? tag[1] : "";
    }
  }
  return "";
}

inline bool filter_may_match_gift_wrap(const filter_t &filter) {
  if (filter.kinds.empty()) {
    return true;
  }
  for (int kind : filter.kinds) {
    if (kind == 1059 || kind == 21059) {
      return true;
    }
  }
  return false;
}

inline bool has_expired_tags(const std::vector<std::vector<std::string>> &tags,
                             std::time_t now) {
  for (const auto &tag : tags) {
    if (tag.size() >= 2 && tag[0] == "expiration") {
      std::time_t expiration = 0;
      const auto *first = tag[1].data();
      const auto *last = first + tag[1].size();
      auto [ptr, ec] = std::from_chars(first, last, expiration);
      if (ec == std::errc() && ptr == last && expiration <= now) {
        return true;
      }
    }
  }
  return false;
}

inline std::string escape_like(const std::string &data) {
  std::string result;
  for (const auto c : data) {
    if (c == '_' || c == '%' || c == '\\')
      result.push_back('\\');
    result.push_back((char)c);
  }
  return result;
}

#ifdef INITIALIZE_LOGGER
auto console = spdlog::stdout_color_mt("cagliostr");
#else
extern std::shared_ptr<spdlog::logger> console;
#endif

#endif
