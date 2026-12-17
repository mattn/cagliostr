#define INITIALIZE_LOGGER

#include "cagliostr.hxx"
#include "version.h"

#include <App.h>

#include <deque>
#include <iomanip>
#include <memory>
#include <mutex>
#include <random>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

#ifdef _WIN32
#include <bcrypt.h>
#include <windows.h>
#else
#include <csignal>
#include <fstream>
#endif

#include <argparse/argparse.hpp>

// Forward declaration
struct PerSocketData {
  std::string ip;
  std::string challenge;
  std::string pubkey;
};

using WebSocket = uWS::WebSocket<false, true, PerSocketData>;

using subscriber_t = struct subscriber_t {
  std::string sub;
  WebSocket *ws{};
  std::vector<filter_t> filters;
};

// global variables
static std::mutex subscribers_mutex;
static std::vector<subscriber_t> subscribers;

static std::string service_url;

// NIP-22: accepted created_at window, in seconds relative to the current time.
// A value of 0 disables that side of the check.
static std::time_t created_at_lower_limit = 0;
static std::time_t created_at_upper_limit = 900;

static storage_context_t storage_ctx;

static auto nip11 = nlohmann::json{
    {"name", "cagliostr"},
    {"description", "Nostr relay written in C++"},
    {"pubkey",
     "2c7cc62a697ea3a7826521f3fd34f0cb273693cbe5e9310f35449f43622a5cdc"},
    {"contact", "mattn.jp@gmail.com"},
    {"supported_nips",
     nlohmann::json::array({1, 4, 9, 11, 13, 17, 26, 40, 42, 45, 50, 59, 62,
                            66, 70, 78})},
    {"software", "https://github.com/mattn/cagliostr"},
    {"version", VERSION},
    {"limitation", nlohmann::json{{"max_message_length", 1024 * 1024 * 5},
                                  {"max_subscriptions", 20},
                                  {"max_filters", 10},
                                  {"max_limit", 500},
                                  {"max_subid_length", 100},
                                  {"max_event_tags", 100},
                                  {"max_content_length", 16384},
                                  {"min_pow_difficulty", 0},
                                  {"auth_required", false},
                                  {"payment_required", false},
                                  {"restricted_writes", false}}},
    {"fees", nlohmann::json::object()},
    {"relay_countries", nlohmann::json::array({"JP"})},
    {"icon",
     "https://raw.githubusercontent.com/mattn/cagliostr/main/cagliostr.png"}};

static auto html = R"(<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8"/>
<title>Cagliostr</title>
<style>
#content {
  margin: 50vh auto 0;
  transform: translateY(-50%);
  padding: 15px 30px;
  text-align: center;
}
</style>
<script>
globalThis.addEventListener('DOMContentLoaded', () => {
  const u = new URL(location.href)
  const relayName = u.protocol.replace(/^http/, 'ws') + '//' + u.host + u.pathname.replace(/\/$/, '')
  document.querySelector('#relay-name').textContent = relayName
  const m = document.querySelector('#makibishi')
  m.setAttribute('data-content', '🤙')
  m.setAttribute('data-relays', 'wss://relay.nostr.band,wss://nos.lol,wss://relay.damus.io,wss://yabu.me,wss://cagliostr.compile-error.net,wss://nostr.compile-error.net')
  m.setAttribute('data-allow-anonymous-reaction', true)
  m.setAttribute('data-url', relayName)
  globalThis.makibishi.initTarget(m)
}, false)
</script>
<script src="https://cdn.jsdelivr.net/npm/@nikolat/makibishi@0.2.0"></script>
</head>
<body>
<div id="content">
<h1>Cagliostr the Nostr relay server</h1>
<p id="relay-name"></p>
<p><img src="https://raw.githubusercontent.com/mattn/cagliostr/main/cagliostr.png" /></p>
<p><a href="https://github.com/mattn/cagliostr">https://github.com/mattn/cagliostr</a></p>
<p><span id="makibishi"></span></p>
</div>
</body>
</html>)";

// Extract the real client IP from proxy headers (e.g. Cloudflare Tunnel /
// reverse proxy). Falls back to an empty string when no header is present.
static std::string extract_forwarded_ip(uWS::HttpRequest *req) {
  for (const char *name :
       {"cf-connecting-ip", "x-forwarded-for", "x-real-ip"}) {
    std::string_view value = req->getHeader(name);
    if (value.empty()) {
      continue;
    }
    // X-Forwarded-For may be a comma separated list; take the first entry.
    auto comma = value.find(',');
    if (comma != std::string_view::npos) {
      value = value.substr(0, comma);
    }
    // Trim surrounding whitespace.
    auto begin = value.find_first_not_of(" \t");
    auto end = value.find_last_not_of(" \t");
    if (begin == std::string_view::npos) {
      continue;
    }
    return std::string(value.substr(begin, end - begin + 1));
  }
  return "";
}

static const std::string realIP(WebSocket *ws) {
  auto *data = ws->getUserData();
  if (data && !data->ip.empty()) {
    return data->ip;
  }
  return std::string(ws->getRemoteAddressAsText());
}

static const std::string get_challenge(WebSocket *ws) {
  auto *data = ws->getUserData();
  if (data) {
    return data->challenge;
  }
  return "";
}

static void set_auth_pubkey(WebSocket *ws, const std::string &pubkey) {
  auto *data = ws->getUserData();
  if (data) {
    data->pubkey = pubkey;
  }
}

static std::string get_auth_pubkey(WebSocket *ws) {
  auto *data = ws->getUserData();
  if (data) {
    return data->pubkey;
  }
  return "";
}

static bool check_auth_pubkey(WebSocket *ws, const std::string &pubkey) {
  auto *data = ws->getUserData();
  if (data) {
    return data->pubkey == pubkey;
  }
  return false;
}

// NIP-17: gift wraps (kind:1059, and ephemeral kind:21059) are only served
// to clients authenticated via NIP-42 as one of the p-tagged recipients.
template <typename Tags>
static bool can_serve_gift_wrap(WebSocket *ws, int kind, const Tags &tags) {
  if (kind != 1059 && kind != 21059) {
    return true;
  }
  const auto *data = ws->getUserData();
  if (data == nullptr || data->pubkey.empty()) {
    return false;
  }
  for (const auto &tag : tags) {
    if (tag.size() >= 2 && tag[0] == "p" && tag[1] == data->pubkey) {
      return true;
    }
  }
  return false;
}

static void relay_send(WebSocket *ws, const nlohmann::json &data) {
  const auto &s = data.dump();
  console->debug("{} << {}", realIP(ws), s);
  ws->send(s, uWS::OpCode::TEXT);
}

static inline void relay_notice(WebSocket *ws, const std::string &msg) {
  nlohmann::json data = {"NOTICE", msg};
  relay_send(ws, data);
}

static inline void relay_ok(WebSocket *ws, const std::string &id, bool ok,
                            const std::string &msg) {
  nlohmann::json data = {"OK", id, ok, msg};
  relay_send(ws, data);
}

static inline void relay_closed(WebSocket *ws, const std::string &msg) {
  nlohmann::json data = {"CLOSED", msg};
  relay_send(ws, data);
  ws->close();
}

static inline void relay_closed(WebSocket *ws, const std::string &id,
                                const std::string &msg) {
  nlohmann::json data = {"CLOSED", id, msg};
  relay_send(ws, data);
}

static inline std::string to_lower(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
    return static_cast<char>(std::tolower(c));
  });
  return s;
}

static bool is_hex(const std::string &s, size_t len) {
  if (s.size() != len) {
    return false;
  }
  for (const auto &c : s) {
    if (!std::isxdigit(static_cast<unsigned char>(c))) {
      return false;
    }
  }
  return true;
}

static bool make_filter(filter_t &filter, const nlohmann::json &data) {
  if (data.count("ids") > 0) {
    if (!data["ids"].is_array()) {
      console->warn("make_filter: ids must be array");
      return false;
    }
    if (data["ids"].empty()) {
      filter.match_nothing = true;
    }
    for (const auto &id : data["ids"]) {
      if (!id.is_string()) {
        console->warn("make_filter: ids elements must be string");
        return false;
      }
      auto idstr = id.get<std::string>();
      if (idstr.size() > 64 || idstr.empty()) {
        console->warn("make_filter: ids element invalid length: {}", idstr);
        return false;
      }
      if (idstr.size() == 64 && !is_hex(idstr, 64)) {
        console->warn("make_filter: ids element invalid hex: {}", idstr);
        return false;
      }
      for (const auto &c : idstr) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) {
          console->warn("make_filter: ids element invalid hex: {}", idstr);
          return false;
        }
      }
      filter.ids.push_back(to_lower(idstr));
    }
  }
  if (data.count("authors") > 0) {
    if (!data["authors"].is_array()) {
      console->warn("make_filter: authors must be array");
      return false;
    }
    if (data["authors"].empty()) {
      filter.match_nothing = true;
    }
    for (const auto &author : data["authors"]) {
      if (!author.is_string()) {
        console->warn("make_filter: authors elements must be string");
        return false;
      }
      auto authorstr = author.get<std::string>();
      if (authorstr.size() > 64 || authorstr.empty()) {
        console->warn("make_filter: authors element invalid length: {}",
                      authorstr);
        return false;
      }
      if (authorstr.size() == 64 && !is_hex(authorstr, 64)) {
        console->warn("make_filter: authors element invalid hex: {}",
                      authorstr);
        return false;
      }
      for (const auto &c : authorstr) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) {
          console->warn("make_filter: authors element invalid hex: {}",
                        authorstr);
          return false;
        }
      }
      filter.authors.push_back(to_lower(authorstr));
    }
  }
  if (data.count("kinds") > 0) {
    if (!data["kinds"].is_array()) {
      console->warn("make_filter: kinds must be array");
      return false;
    }
    if (data["kinds"].empty()) {
      filter.match_nothing = true;
    }
    for (const auto &kind : data["kinds"]) {
      if (!kind.is_number_integer()) {
        console->warn("make_filter: kinds elements must be integer");
        return false;
      }
      filter.kinds.push_back(kind.get<int>());
    }
  }
  for (auto it = data.cbegin(); it != data.cend(); ++it) {
    if (!it.key().empty() && it.key().front() == '#' && it.value().is_array()) {
      if (it.value().empty()) {
        filter.match_nothing = true;
      }
      std::vector<std::string> tag = {it.key().substr(1)};
      for (const auto &v : it.value()) {
        if (!v.is_string()) {
          console->warn("make_filter: tag {} elements must be string",
                        it.key());
          return false;
        }
        tag.push_back(v.get<std::string>());
      }
      filter.tags.push_back(tag);
    }
  }
  if (data.count("since") > 0) {
    if (!data["since"].is_number_integer()) {
      console->warn("make_filter: since must be integer");
      return false;
    }
    filter.since = data["since"].get<long long>();
  }
  if (data.count("until") > 0) {
    if (!data["until"].is_number_integer()) {
      console->warn("make_filter: until must be integer");
      return false;
    }
    filter.until = data["until"].get<long long>();
  }
  if (data.count("limit") > 0) {
    if (!data["limit"].is_number_integer()) {
      console->warn("make_filter: limit must be integer");
      return false;
    }
    auto limit_val = data["limit"].get<int>();
    int max_limit = nip11["limitation"]["max_limit"];
    if (limit_val < 0) {
      console->warn("make_filter: limit out of range: {}", limit_val);
      return false;
    }
    if (limit_val > max_limit) {
      console->debug("make_filter: limit out of range: {}", limit_val);
      limit_val = max_limit;
    }
    filter.limit = limit_val;
  }
  if (data.count("search") > 0) {
    if (!data["search"].is_string()) {
      console->warn("make_filter: search must be string");
      return false;
    }
    filter.search = data["search"].get<std::string>();
  }
  return true;
}

static void do_relay_close(WebSocket *ws, const nlohmann::json &data) {
  std::string sub = data[1];
  auto it = subscribers.begin();
  while (it != subscribers.end()) {
    if (it->sub == sub && it->ws == ws) {
      it = subscribers.erase(it);
    } else {
      it++;
    }
  }
}

static void do_relay_req(WebSocket *ws, const nlohmann::json &data) {
  std::string sub = data[1];

  // Check subscription limits. A re-subscription with the same id replaces
  // the existing one, so it must not count against the limit.
  int sub_count = 0;
  for (const auto &s : subscribers) {
    if (s.ws == ws && s.sub != sub) {
      sub_count++;
    }
  }
  int max_subs = nip11["limitation"]["max_subscriptions"];
  if (sub_count >= max_subs) {
    relay_closed(ws, sub, "error: too many subscriptions");
    return;
  }

  std::vector<filter_t> filters;
  int max_filters = nip11["limitation"]["max_filters"];
  for (size_t i = 2; i < data.size(); i++) {
    if (!data[i].is_object()) {
      continue;
    }
    if (filters.size() >= static_cast<size_t>(max_filters)) {
      relay_closed(ws, sub, "error: too many filters");
      return;
    }
    try {
      filter_t filter;
      if (!make_filter(filter, data[i])) {
        continue;
      }
      filters.push_back(filter);
    } catch (const std::exception &e) {
      console->warn("!! Exception in make_filter: {}", e.what());
      throw;
    }
  }
  if (filters.empty()) {
    relay_closed(ws, sub, "error: invalid filter");
    return;
  }

  // Remove existing subscription with same ID
  auto it = subscribers.begin();
  while (it != subscribers.end()) {
    if (it->sub == sub && it->ws == ws) {
      it = subscribers.erase(it);
    } else {
      it++;
    }
  }

  subscribers.push_back(subscriber_t{sub, ws, filters});

  bool has_more = false;
  if (!storage_ctx.send_records(
          [&](const nlohmann::json &_data) {
            const auto &ej = _data[2];
            if (!can_serve_gift_wrap(ws, ej["kind"].get<int>(), ej["tags"])) {
              return;
            }
            relay_send(ws, _data);
          },
          sub, filters, false, &has_more, get_auth_pubkey(ws))) {
    // The query failed or hit the search timeout: end the subscription
    // instead of reporting a complete result set with EOSE.
    do_relay_close(ws, data);
    relay_closed(ws, sub, "error: query failed or timed out");
    return;
  }
  // NIP-67: hint whether all matching stored events have been sent.
  const auto reply = nlohmann::json::array(
      {"EOSE", sub, nlohmann::json::array({has_more ? "more" : "finish"})});
  relay_send(ws, reply);
}

static void do_relay_count(WebSocket *ws, const nlohmann::json &data) {
  std::string sub = data[1];
  std::vector<filter_t> filters;
  int max_filters = nip11["limitation"]["max_filters"];
  for (size_t i = 2; i < data.size(); i++) {
    if (!data[i].is_object()) {
      filters.clear();
      break;
    }
    if (filters.size() >= static_cast<size_t>(max_filters)) {
      relay_closed(ws, sub, "error: too many filters");
      return;
    }
    try {
      filter_t filter;
      if (!make_filter(filter, data[i])) {
        filters.clear();
        break;
      }
      filters.push_back(filter);
    } catch (std::exception &e) {
      console->warn("!! {}", e.what());
    }
  }
  if (filters.empty()) {
    relay_closed(ws, sub, "error: invalid filter");
    return;
  }

  if (!storage_ctx.send_records(
          [&](const nlohmann::json &_data) { relay_send(ws, _data); }, sub,
          filters, true, nullptr, get_auth_pubkey(ws))) {
    relay_closed(ws, sub, "error: query failed or timed out");
  }
}

static bool matched_filters(const std::vector<filter_t> &filters,
                            const event_t &ev) {
  auto found = false;
  for (const auto &filter : filters) {
    if (filter.match_nothing) {
      continue;
    }
    if (!filter.ids.empty()) {
      const auto result =
          std::find(filter.ids.begin(), filter.ids.end(), ev.id);
      if (result == filter.ids.end()) {
        continue;
      }
    }
    if (!filter.authors.empty()) {
      const auto result =
          std::find(filter.authors.begin(), filter.authors.end(), ev.pubkey);
      if (result == filter.authors.end()) {
        continue;
      }
    }
    if (!filter.kinds.empty()) {
      const auto result =
          std::find(filter.kinds.begin(), filter.kinds.end(), ev.kind);
      if (result == filter.kinds.end()) {
        continue;
      }
    }
    if (filter.since.has_value()) {
      if (*filter.since > ev.created_at) {
        continue;
      }
    }
    if (filter.until.has_value()) {
      if (ev.created_at > *filter.until) {
        continue;
      }
    }
    if (!filter.tags.empty()) {
      auto all_tags_matched = true;
      for (const auto &filter_tag : filter.tags) {
        if (filter_tag.size() < 2)
          continue;
        bool this_tag_matched = false;
        for (const auto &tag : ev.tags) {
          if (tag.size() < 2)
            continue;
          if (tag[0] != filter_tag[0])
            continue;
          for (size_t fi = 1; fi < filter_tag.size(); fi++) {
            if (tag[1] == filter_tag[fi]) {
              this_tag_matched = true;
              break;
            }
          }
          if (this_tag_matched)
            break;
        }
        if (!this_tag_matched) {
          all_tags_matched = false;
          break;
        }
      }
      if (!all_tags_matched) {
        continue;
      }
    }
    if (!filter.search.empty()) {
      auto found_search = true;
      std::string content = ev.content;
      std::transform(content.begin(), content.end(), content.begin(),
                     ::tolower);
      std::istringstream iss(filter.search);
      std::string word;
      while (iss >> word) {
        std::transform(word.begin(), word.end(), word.begin(), ::tolower);
        if (content.find(word) == std::string::npos) {
          found_search = false;
          break;
        }
      }
      if (!found_search) {
        continue;
      }
    }
    found = true;
  }
  return found;
}

// Deliver ev to every local subscription whose filters match. Runs on the
// event-loop thread.
static void deliver_event(const event_t &ev) {
  for (const auto &s : subscribers) {
    if (matched_filters(s.filters, ev) &&
        can_serve_gift_wrap(s.ws, ev.kind, ev.tags)) {
      nlohmann::json reply = {"EVENT", s.sub, ev};
      relay_send(s.ws, reply);
    }
  }
}

// Ids of events this instance broadcast itself, so that their echo from the
// Redis channel is not delivered a second time. Bounded FIFO; only touched on
// the event-loop thread and only when Redis is configured.
static std::unordered_set<std::string> local_event_ids;
static std::deque<std::string> local_event_order;
static constexpr size_t local_event_ids_max = 4096;

static void remember_local_event(const std::string &id) {
  if (!local_event_ids.insert(id).second) {
    return;
  }
  local_event_order.push_back(id);
  if (local_event_order.size() > local_event_ids_max) {
    local_event_ids.erase(local_event_order.front());
    local_event_order.pop_front();
  }
}

static bool forget_local_event(const std::string &id) {
  return local_event_ids.erase(id) > 0;
}

// Fan an accepted event out to subscribers. Local clients are always served
// directly so that a Redis outage or a subscriber reconnect never costs them
// an event; with Redis configured the event is also published for the other
// instances.
static void broadcast_event(const event_t &ev) {
  deliver_event(ev);
  if (notifier_enabled()) {
    remember_local_event(ev.id);
    notifier_publish(ev);
  }
}

// Deliver an event received from the Redis channel unless it is the echo of
// one this instance already delivered.
static void deliver_remote_event(const event_t &ev) {
  if (forget_local_event(ev.id)) {
    return;
  }
  if (ev.kind == 22242) {
    return;
  }
  if (!(20000 <= ev.kind && ev.kind < 30000) &&
      has_expired_tags(ev.tags, std::time(nullptr))) {
    return;
  }
  deliver_event(ev);
}

static void do_relay_event(WebSocket *ws, const nlohmann::json &data) {
  try {
    const event_t ev = data[1];

    // Validate event size limits
    int max_tags = nip11["limitation"]["max_event_tags"];
    int max_content = nip11["limitation"]["max_content_length"];
    if (ev.tags.size() > static_cast<size_t>(max_tags)) {
      relay_ok(ws, ev.id, false, "invalid: too many tags");
      return;
    }
    if (ev.content.size() > static_cast<size_t>(max_content)) {
      relay_ok(ws, ev.id, false, "invalid: content too large");
      return;
    }

    // NIP-22: reject events whose created_at is outside the accepted window.
    if (!created_at_within_limits(ev.created_at, std::time(nullptr),
                                  created_at_lower_limit,
                                  created_at_upper_limit)) {
      const auto reply = nlohmann::json::array(
          {"OK", ev.id, false,
           "invalid: created_at is out of the acceptable range"});
      relay_send(ws, reply);
      return;
    }

    if (!check_event(ev)) {
      relay_ok(ws, ev.id, false,
               "invalid: event id, signature or delegation is invalid");
      return;
    }

    // NIP-40: expired publications must not be stored or broadcast. Ephemeral
    // events are exempt from expiration handling.
    if (!(20000 <= ev.kind && ev.kind < 30000) &&
        has_expired_tags(ev.tags, std::time(nullptr))) {
      relay_ok(ws, ev.id, false, "invalid: event has expired");
      return;
    }

    // NIP-13: enforce proof of work when a minimum difficulty is required.
    int min_pow = nip11["limitation"]["min_pow_difficulty"];
    if (min_pow > 0) {
      int pow = count_leading_zero_bits(ev.id);
      if (pow < min_pow) {
        const auto reply = nlohmann::json::array(
            {"OK", ev.id, false,
             "pow: difficulty " + std::to_string(pow) + " is less than " +
                 std::to_string(min_pow)});
        relay_send(ws, reply);
        return;
      }
    }

    for (const auto &tag : ev.tags) {
      if (tag.size() == 1 && tag[0] == "-") {
        if (!check_auth_pubkey(ws, ev.pubkey)) {
          auto *data = ws->getUserData();
          if (data) {
            nlohmann::json auth = {"AUTH", data->challenge};
            relay_send(ws, auth);
          }
          const auto reply = nlohmann::json::array(
              {"OK", ev.id, false, "auth-required: authentication required"});
          relay_send(ws, reply);
          return;
        }
      }
    }

    if (ev.kind == 5) {
      bool delete_failed = false;
      for (const auto &tag : ev.tags) {
        if (tag.size() >= 2 && tag[0] == "e") {
          for (size_t i = 1; i < tag.size(); i++) {
            auto evv = storage_ctx.get_event_by_id(tag[i]);
            if (evv) {
              if (evv->kind == 1059) {
                bool is_recipient = false;
                for (const auto &t : evv->tags) {
                  if (t.size() >= 2 && t[0] == "p" && t[1] == ev.pubkey) {
                    is_recipient = true;
                    break;
                  }
                }
                if (is_recipient) {
                  std::vector<std::string> ptag = {"p", ev.pubkey};
                  auto r = storage_ctx.delete_record_by_id_and_kind_and_ptag(
                      tag[i], 1059, ptag);
                  if (r < 0) {
                    delete_failed = true;
                  }
                }
              } else {
                auto r = storage_ctx.delete_record_by_id_and_pubkey(tag[i],
                                                                    ev.pubkey);
                if (r <= 0) {
                  delete_failed = true;
                }
              }
            }
          }
        } else if (tag.size() >= 2 && tag[0] == "a") {
          // NIP-09: delete addressable events referenced by coordinate.
          int kind = 0;
          std::string pubkey, dtag;
          if (parse_a_coordinate(tag[1], kind, pubkey, dtag) &&
              pubkey == ev.pubkey) {
            std::vector<std::string> dtag_pair = {"d", dtag};
            auto r = storage_ctx.delete_record_by_kind_and_pubkey_and_dtag(
                kind, ev.pubkey, dtag_pair, ev.created_at + 1);
            if (r < 0) {
              delete_failed = true;
            }
          }
        }
      }

      nlohmann::json reply;
      if (delete_failed) {
        reply = {"OK", ev.id, false, "deletion failed"};
      } else {
        reply = {"OK", ev.id, true, ""};
      }
      relay_send(ws, reply);
      return;
    } else if (ev.kind == 62) {
      // NIP-62: Request to Vanish
      // First, check if we should delete events for this relay
      bool should_process = false;
      for (const auto &tag : ev.tags) {
        if (tag.size() >= 2 && tag[0] == "relay") {
          if (tag[1] == "ALL_RELAYS" || tag[1] == service_url) {
            should_process = true;
            break;
          }
          // Check if the relay URL matches (with or without trailing slash)
          std::string relay_url = tag[1];
          std::string service_url_copy = service_url;
          while (!relay_url.empty() && relay_url.back() == '/') {
            relay_url.pop_back();
          }
          while (!service_url_copy.empty() && service_url_copy.back() == '/') {
            service_url_copy.pop_back();
          }
          if (relay_url == service_url_copy) {
            should_process = true;
            break;
          }
        }
      }

      if (should_process) {
        // Delete all events from the pubkey (except kind 62 itself for
        // propagation)
        if (storage_ctx.delete_all_events_by_pubkey(ev.pubkey, ev.created_at) <
            0) {
          relay_ok(ws, ev.id, false, "error: failed to vanish events");
          return;
        }
      }

      // Always store kind 62 event for propagation to other relays
      if (!storage_ctx.insert_record(ev)) {
        relay_ok(ws, ev.id, false, "duplicate: event already exists");
        return;
      }

      nlohmann::json ok_reply = {"OK", ev.id, true, ""};
      relay_send(ws, ok_reply);
      broadcast_event(ev);
      return;
    } else {
      if (20000 <= ev.kind && ev.kind < 30000) {
        nlohmann::json ok_reply = {"OK", ev.id, true, ""};
        relay_send(ws, ok_reply);
        broadcast_event(ev);
        return;
      } else if (ev.kind == 0 || ev.kind == 3 ||
                 (10000 <= ev.kind && ev.kind < 20000)) {
        if (storage_ctx.delete_record_by_kind_and_pubkey(ev.kind, ev.pubkey,
                                                         ev.created_at) < 0) {
          relay_ok(ws, ev.id, false, "error: failed to replace event");
          return;
        }
      } else if (30000 <= ev.kind && ev.kind < 40000) {
        std::string d;
        for (const auto &tag : ev.tags) {
          if (tag.size() >= 2 && tag[0] == "d") {
            if (storage_ctx.delete_record_by_kind_and_pubkey_and_dtag(
                    ev.kind, ev.pubkey, tag, ev.created_at) < 0) {
              relay_ok(ws, ev.id, false, "error: failed to replace event");
              return;
            }
          }
        }
      }

      if (!storage_ctx.insert_record(ev)) {
        relay_ok(ws, ev.id, false, "duplicate: event already exists");
        return;
      }
    }

    nlohmann::json reply = {"OK", ev.id, true, ""};
    relay_send(ws, reply);
    broadcast_event(ev);
  } catch (std::exception &e) {
    console->warn("!! {}", e.what());
  }
}

static void do_relay_auth(WebSocket *ws, const nlohmann::json &data) {
  try {
    const event_t ev = data[1];
    if (!check_event(ev)) {
      relay_ok(ws, ev.id, false, "invalid: event id or signature is invalid");
      return;
    }

    // NIP-42: the AUTH event must be kind 22242.
    if (ev.kind != 22242) {
      relay_ok(ws, ev.id, false, "invalid: auth event kind must be 22242");
      return;
    }

    // NIP-42: created_at must be close (within ~10 minutes) to the current
    // time to prevent replay of a previously observed AUTH event.
    const std::time_t now = std::time(nullptr);
    if (std::llabs(static_cast<long long>(now) -
                   static_cast<long long>(ev.created_at)) > 600) {
      relay_ok(ws, ev.id, false,
               "invalid: auth event created_at is out of range");
      return;
    }

    // NIP-42: verify the challenge and relay tags independently. Counting a
    // single total would let two "relay" tags satisfy the check without a
    // matching challenge, allowing a replayed AUTH event to authenticate.
    // Normalize the configured service URL the same way as the relay tag so a
    // trailing slash on either side does not cause a spurious mismatch.
    std::string expected_relay = service_url;
    while (!expected_relay.empty() && expected_relay.back() == '/')
      expected_relay.pop_back();

    const auto cc = get_challenge(ws);
    bool challenge_matched = false;
    bool relay_matched = false;
    for (const auto &tag : ev.tags) {
      if (tag.size() < 2)
        continue;
      if (tag[0] == "challenge") {
        if (!cc.empty() && tag[1] == cc)
          challenge_matched = true;
      } else if (tag[0] == "relay") {
        auto s = tag[1];
        while (!s.empty() && s.back() == '/')
          s.pop_back();
        if (s == expected_relay)
          relay_matched = true;
      }
    }

    if (challenge_matched && relay_matched) {
      set_auth_pubkey(ws, ev.pubkey);
      nlohmann::json reply = {"OK", ev.id, true, ""};
      relay_send(ws, reply);
      return;
    }

    nlohmann::json reply = {"OK", ev.id, false,
                            "error: failed to authenticate"};
    relay_send(ws, reply);
  } catch (std::exception &e) {
    console->warn("!! {}", e.what());
  }
}

static std::string generate_random_hex_16() {
  uint8_t buf[8] = {0};

#ifdef _WIN32
  NTSTATUS st =
      BCryptGenRandom(NULL, buf, sizeof(buf), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  if (st != 0) {
    std::random_device rd;
    for (size_t i = 0; i < sizeof(buf); ++i)
      buf[i] = static_cast<uint8_t>(rd() & 0xFF);
  } else
#else
  std::ifstream urandom("/dev/urandom", std::ios::in | std::ios::binary);
  if (urandom) {
    urandom.read(reinterpret_cast<char *>(buf), sizeof(buf));
    if (!urandom) {
      std::random_device rd;
      for (size_t i = 0; i < sizeof(buf); ++i)
        buf[i] = static_cast<uint8_t>(rd() & 0xFF);
    }
  } else
#endif
  {
    std::random_device rd;
    for (size_t i = 0; i < sizeof(buf); ++i)
      buf[i] = static_cast<uint8_t>(rd() & 0xFF);
  }

  uint64_t v = 0;
  for (size_t i = 0; i < sizeof(buf); ++i)
    v = (v << 8) | buf[i];
  std::ostringstream oss;
  oss << std::hex << std::nouppercase << std::setw(16) << std::setfill('0')
      << v;
  return oss.str();
}

static std::string env(const char *name, const char *default_value) {
  assert(name);
  assert(default_value);
  const char *value = std::getenv(name);
  if (value == nullptr) {
    value = default_value;
  }
  return value;
}

static uWS::App *global_app = nullptr;

// Set from the signal handler and polled on the loop thread. Only
// async-signal-safe operations are allowed in the handler itself, so it does
// nothing but raise this flag; the actual shutdown runs in shutdown_poll().
static volatile std::sig_atomic_t shutdown_requested = 0;

static void signal_handler(int /*signum*/) { shutdown_requested = 1; }

// Runs on the event-loop thread via a uSockets timer, so touching subscribers,
// sending messages and closing the app are all safe here.
static void shutdown_poll(struct us_timer_t *t) {
  if (!shutdown_requested) {
    return;
  }
  console->warn("!! SIGINT");
  {
    std::lock_guard<std::mutex> lock(subscribers_mutex);
    for (auto &s : subscribers) {
      if (s.ws == nullptr) {
        continue;
      }
      relay_notice(s.ws, "shutdown...");
    }
  }
  us_timer_close(t);
  if (global_app) {
    global_app->close();
  }
}

static void ws_open_handler(WebSocket *ws) {
  auto *data = ws->getUserData();
  // data->ip may already be set from a proxy header during upgrade.
  if (data->ip.empty()) {
    data->ip = std::string(ws->getRemoteAddressAsText());
  }
  data->challenge = generate_random_hex_16();
  data->pubkey = "";

  // NIP-42: clients need a challenge from the relay before they can
  // authenticate, which NIP-17 requires before gift wraps are served.
  nlohmann::json auth = {"AUTH", data->challenge};
  relay_send(ws, auth);

  console->debug("CONNECTED {}", data->ip);
}

static void ws_message_handler(WebSocket *ws, std::string_view message,
                               uWS::OpCode opcode) {
  if (opcode != uWS::OpCode::TEXT) {
    return;
  }

  std::string s(message);
  console->info("{} >> {}", realIP(ws), s);

  try {
    const auto payload = nlohmann::json::parse(s);

    if (!payload.is_array() || payload.size() < 2 || !payload[0].is_string()) {
      relay_notice(ws, "error: invalid request");
      return;
    }

    std::string method = payload[0];
    if (method != "EVENT" && method != "REQ" && method != "COUNT" &&
        method != "CLOSE" && method != "AUTH") {
      relay_notice(ws, "error: invalid request");
      return;
    }

    // Validate subscription ID length
    if ((method == "REQ" || method == "COUNT" || method == "CLOSE") &&
        payload[1].is_string()) {
      auto sub_id = payload[1].get<std::string>();
      int max_subid = nip11["limitation"]["max_subid_length"];
      if (sub_id.size() > static_cast<size_t>(max_subid)) {
        relay_notice(ws, "error: subscription id too long");
        return;
      }
    }

    if (method == "REQ") {
      if (payload.size() < 3) {
        if (payload[1].is_string()) {
          relay_closed(ws, payload[1].get<std::string>(),
                       "error: invalid request");
        } else {
          relay_notice(ws, "error: invalid request");
        }
        return;
      }
      do_relay_req(ws, payload);
    } else if (method == "COUNT") {
      if (payload.size() < 3) {
        if (payload[1].is_string()) {
          relay_closed(ws, payload[1].get<std::string>(),
                       "error: invalid request");
        } else {
          relay_notice(ws, "error: invalid request");
        }
        return;
      }
      do_relay_count(ws, payload);
    } else if (method == "CLOSE") {
      do_relay_close(ws, payload);
    } else if (method == "EVENT") {
      do_relay_event(ws, payload);
    } else if (method == "AUTH") {
      do_relay_auth(ws, payload);
    }
  } catch (std::exception &e) {
    console->warn("!! {}", e.what());
    relay_notice(ws, std::string("error: ") + e.what());
  }

#if defined(__GLIBC__) && !defined(_WIN32)
  malloc_trim(0);
#endif
}

static void ws_close_handler(WebSocket *ws, int /*code*/,
                             std::string_view /*message*/) {
  console->debug("DISCONNECT {}", realIP(ws));

  std::lock_guard<std::mutex> lock(subscribers_mutex);
  auto it = subscribers.begin();
  while (it != subscribers.end()) {
    if (it->ws == ws) {
      it = subscribers.erase(it);
    } else {
      it++;
    }
  }
}

static void http_get_handler(uWS::HttpResponse<false> *res,
                             uWS::HttpRequest *req) {
  // CORS headers
  res->writeHeader("Access-Control-Allow-Origin", "*");
  res->writeHeader("Access-Control-Allow-Headers", "*");
  res->writeHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");

  // Check Accept header
  std::string accept;
  for (auto header : *req) {
    if (header.first == "accept") {
      accept = std::string(header.second);
      break;
    }
  }

  if (accept.find("application/nostr+json") != std::string::npos) {
    res->writeHeader("Content-Type", "application/nostr+json");
    // NIP-22: advertise the accepted created_at window as absolute timestamps.
    auto doc = nip11;
    auto now = std::time(nullptr);
    if (created_at_lower_limit > 0) {
      doc["limitation"]["created_at_lower_limit"] = now - created_at_lower_limit;
    }
    if (created_at_upper_limit > 0) {
      doc["limitation"]["created_at_upper_limit"] = now + created_at_upper_limit;
    }
    res->end(doc.dump());
  } else {
    res->writeHeader("Content-Type", "text/html; charset=UTF-8");
    res->end(html);
  }
}

static void ws_ping_handler(WebSocket * /*ws*/, std::string_view /*message*/) {
  // Ping received - uWebSockets handles pong automatically
}

static void ws_pong_handler(WebSocket * /*ws*/, std::string_view /*message*/) {
  // Pong received - connection is alive
}

static void ws_drain_handler(WebSocket * /*ws*/) {
  // Check getBufferedAmount here if needed
}

static void http_options_handler(uWS::HttpResponse<false> *res,
                                 uWS::HttpRequest * /*req*/) {
  // CORS preflight
  res->writeStatus("204 No Content");
  res->writeHeader("Access-Control-Allow-Origin", "*");
  res->writeHeader("Access-Control-Allow-Headers", "*");
  res->writeHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res->end();
}

static void server(short port) {
  uWS::App app;
  global_app = &app;

  app.ws<PerSocketData>(
         "/*",
         {/* Settings */
          .compression = uWS::DISABLED,
          .maxPayloadLength = static_cast<unsigned int>(
              nip11["limitation"]["max_message_length"].get<size_t>()),
          .idleTimeout = 120,
          .maxBackpressure = 1024 * 1024,
          .closeOnBackpressureLimit = false,
          .resetIdleTimeoutOnSend = true,
          .sendPingsAutomatically = true,

          /* Handlers */
          .upgrade =
              [](auto *res, auto *req, auto *context) {
                res->template upgrade<PerSocketData>(
                    PerSocketData{.ip = extract_forwarded_ip(req),
                                  .challenge = "",
                                  .pubkey = ""},
                    req->getHeader("sec-websocket-key"),
                    req->getHeader("sec-websocket-protocol"),
                    req->getHeader("sec-websocket-extensions"), context);
              },
          .open = ws_open_handler,
          .message = ws_message_handler,
          .drain = ws_drain_handler,
          .ping = ws_ping_handler,
          .pong = ws_pong_handler,
          .close = ws_close_handler})
      .get("/", http_get_handler)
      .options("/*", http_options_handler)
      .listen(port,
              [port](auto *listen_socket) {
                if (listen_socket) {
                  console->info("server started :{}", port);
                } else {
                  console->error("Failed to listen on port {}", port);
                }
              });

  // Poll the shutdown flag on the loop thread so the signal handler itself
  // only needs to do an async-signal-safe flag write.
  struct us_timer_t *shutdown_timer =
      us_create_timer((struct us_loop_t *)uWS::Loop::get(), 0, 0);
  us_timer_set(shutdown_timer, shutdown_poll, 200, 200);

  app.run();

  global_app = nullptr;
}

int main(int argc, char *argv[]) {
  argparse::ArgumentParser program("cagliostr", VERSION);
  try {
    program.add_argument("-database")
        .default_value(env("DATABASE_URL", "./cagliostr.sqlite"))
        .help("connection string")
        .metavar("DATABASE")
        .nargs(1);
    program.add_argument("-service-url")
        .default_value(env("SERVICE_URL", ""))
        .help("service URL")
        .metavar("SERVICE_URL")
        .nargs(1);
    program.add_argument("-loglevel")
        .default_value(env("SPDLOG_LEVEL", "info"))
        .help("log level")
        .metavar("LEVEL")
        .nargs(1);
    program.add_argument("-relay-countries")
        .default_value(env("RELAY_COUNTRIES", "JP"))
        .help("comma-separated list of relay countries (ISO 3166-1)")
        .metavar("COUNTRIES")
        .nargs(1);
    program.add_argument("-min-pow")
        .default_value(static_cast<int>(std::stoi(env("MIN_POW_DIFFICULTY", "0"))))
        .help("minimum proof of work difficulty required for events (NIP-13)")
        .metavar("BITS")
        .scan<'i', int>()
        .nargs(1);
    program.add_argument("-created-at-lower-limit")
        .default_value(
            static_cast<int>(std::stoi(env("CREATED_AT_LOWER_LIMIT", "0"))))
        .help("reject events older than this many seconds (NIP-22, 0 disables)")
        .metavar("SECONDS")
        .scan<'i', int>()
        .nargs(1);
    program.add_argument("-created-at-upper-limit")
        .default_value(
            static_cast<int>(std::stoi(env("CREATED_AT_UPPER_LIMIT", "900"))))
        .help("reject events further than this many seconds in the future "
              "(NIP-22, 0 disables)")
        .metavar("SECONDS")
        .scan<'i', int>()
        .nargs(1);
    program.add_argument("-redis")
        .default_value(env("REDIS_URL", ""))
        .help("Redis URL to propagate events between instances "
              "(e.g. redis://localhost:6379)")
        .metavar("REDIS_URL")
        .nargs(1);
    program.add_argument("-port")
        .default_value(static_cast<short>(7447))
        .help("port number")
        .metavar("PORT")
        .scan<'i', short>()
        .nargs(1);
    program.parse_args(argc, argv);
  } catch (const std::exception &err) {
    std::cerr << err.what() << std::endl;
    std::cerr << program;
    return 1;
  }

  spdlog::set_level(
      spdlog::level::from_str(program.get<std::string>("-loglevel")));
  spdlog::set_pattern("[%Y-%m-%d %H:%M:%S] [%^%l%$] %v");

  std::string prefix = "postgres://";
  auto database = program.get<std::string>("-database");
  if (!database.compare(0, prefix.size(), prefix)) {
    storage_context_init_postgresql(storage_ctx);
  } else {
    storage_context_init_sqlite3(storage_ctx);
  }

  try {
    storage_ctx.init(database);
  } catch (const std::exception &e) {
    console->error("!! Failed to initialize database: {}", e.what());
    return 1;
  }

  service_url = program.get<std::string>("-service-url");

  {
    auto countries = nlohmann::json::array();
    const auto &spec = program.get<std::string>("-relay-countries");
    std::stringstream ss(spec);
    std::string country;
    while (std::getline(ss, country, ',')) {
      // trim surrounding whitespace
      auto begin = country.find_first_not_of(" \t");
      if (begin == std::string::npos) {
        continue;
      }
      auto end = country.find_last_not_of(" \t");
      countries.push_back(country.substr(begin, end - begin + 1));
    }
    nip11["relay_countries"] = std::move(countries);
  }

  nip11["limitation"]["min_pow_difficulty"] = program.get<int>("-min-pow");

  created_at_lower_limit = program.get<int>("-created-at-lower-limit");
  created_at_upper_limit = program.get<int>("-created-at-upper-limit");

  const auto redis_url = program.get<std::string>("-redis");
  if (!redis_url.empty()) {
    // The loop is thread-local and server() runs on this same thread, so
    // fetching it here yields the loop the app will run on.
    auto *loop = uWS::Loop::get();
    const auto channel = env("REDIS_CHANNEL", "cagliostr:events");
    const auto ok =
        notifier_init(redis_url, channel, [loop](const event_t &ev) {
          // Arrives on the notifier thread; subscribers and their sockets may
          // only be touched from the loop thread.
          loop->defer([ev] { deliver_remote_event(ev); });
        });
    if (!ok) {
      storage_ctx.deinit();
      return 1;
    }
  }

  // Setup signal handler
  std::signal(SIGINT, signal_handler);

  server(program.get<short>("-port"));

  notifier_deinit();
  storage_ctx.deinit();
  return 0;
}
