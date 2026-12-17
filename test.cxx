// clang-format off

#define INITIALIZE_LOGGER

#include <picotest.h>
#undef ok
#define CAGLIOSTR_TEST
#include "cagliostr.hxx"

#include <spdlog/common.h>
#include <spdlog/spdlog.h>

#include <filesystem>
#include <cstdlib>
#include <pqxx/pqxx>
#include <vector>

static event_t string2event(const std::string& string) {
  auto ej = nlohmann::json::parse(string);
  event_t ev;
  ev.id = ej["id"];
  ev.pubkey = ej["pubkey"];
  ev.content = ej["content"];
  ev.created_at = ej["created_at"];
  ev.kind = ej["kind"];
  ev.tags = ej["tags"];
  ev.sig = ej["sig"];
  return ev;
}

static event_t make_event(const std::string& id, const std::string& pubkey,
                          std::time_t created_at, int kind,
                          std::vector<std::vector<std::string>> tags,
                          const std::string& content) {
  return event_t{
      .id = id,
      .pubkey = pubkey,
      .created_at = created_at,
      .kind = kind,
      .tags = std::move(tags),
      .content = content,
      .sig = std::string(128, '0'),
  };
}

static storage_context_t init_test_storage(const char* path = "test.sqlite") {
  storage_context_t storage_ctx;
  if (const char* dsn = std::getenv("CAGLIOSTR_TEST_POSTGRES_DSN")) {
    storage_context_init_postgresql(storage_ctx);
    storage_ctx.init(dsn);
    pqxx::connection conn(dsn);
    pqxx::work txn(conn);
    txn.exec("TRUNCATE event");
    txn.commit();
    return storage_ctx;
  }
  std::filesystem::remove(path);
  storage_context_init_sqlite3(storage_ctx);
  storage_ctx.init(path);
  return storage_ctx;
}

static void test_cagliostr_records() {
  auto storage_ctx = init_test_storage();
  event_t ev;

  ev = string2event(
      R"({"id":"bb97556f36930838b8593b9e3dd130182e77f34ddf6c8e351b41b1753dc2580a","pubkey":"2c7cc62a697ea3a7826521f3fd34f0cb273693cbe5e9310f35449f43622a5cdc","created_at":1706278266,"kind":1,"tags":[["r","https://image.nostr.build/9b882abc8183d79fdda4c5278228a5f1641b78fa457e643532c5e1c2d89ae6f9.jpg#m=image%2Fjpeg\u0026dim=1067x1920\u0026blurhash=%5DN9%25MXON%5EnotWSf5jcWAo4WAk9t8kBogofM_WFR%25WBjvR%24s%3Bjrj%3FogRiahRjWBa%23WTj%5DWUa%7DfRRjWERjWBWVR%25ahWBWBjb\u0026x=fdde40d498de759392222679f0a1166c9d4b4012bc815be385aa3e9bd1a225ed"]],"content":"mattn いすぎじゃない？\nhttps://image.nostr.build/9b882abc8183d79fdda4c5278228a5f1641b78fa457e643532c5e1c2d89ae6f9.jpg#m=image%2Fjpeg\u0026dim=1067x1920\u0026blurhash=%5DN9%25MXON%5EnotWSf5jcWAo4WAk9t8kBogofM_WFR%25WBjvR%24s%3Bjrj%3FogRiahRjWBa%23WTj%5DWUa%7DfRRjWERjWBWVR%25ahWBWBjb\u0026x=fdde40d498de759392222679f0a1166c9d4b4012bc815be385aa3e9bd1a225ed","sig":"757a1864233031b013eef28b4e47e16bfe15055e5488735f869270f4488875aad56399fc2b28468617470698b586ddeff5261e7dc386178817d2ce0d6ea36301"})");

  // tests for insert_record
  _ok(storage_ctx.insert_record(ev), "insert_records should be succeeded");

  _ok(!storage_ctx.insert_record(ev), "duplicated event must be rejected");

  // tests for delete_record_by_id_and_pubkey
  _ok(storage_ctx.delete_record_by_id_and_pubkey("bb97556f36930838b8593b9e3dd130182e77f34ddf6c8e351b41b1753dc2580b", "2c7cc62a697ea3a7826521f3fd34f0cb273693cbe5e9310f35449f43622a5cdc") == 0, "delete_record_by_id_and_pubkey should be failed for invalid id");

  _ok(storage_ctx.delete_record_by_id_and_pubkey("bb97556f36930838b8593b9e3dd130182e77f34ddf6c8e351b41b1753dc2580a", "2c7cc62a697ea3a7826521f3fd34f0cb273693cbe5e9310f35449f43622a5cdc") == 1, "delete_record_by_id_and_pubkey should be succeeded for valid id");

  // tests for delete_record_by_kind_and_pubkey
  _ok(storage_ctx.insert_record(ev), "insert_records should be succeeded");

  _ok(storage_ctx.delete_record_by_kind_and_pubkey(0, "2c7cc62a697ea3a7826521f3fd34f0cb273693cbe5e9310f35449f43622a5cdc", 1721057587) == 0, "delete_record_by_kind_and_pubkey should be failed for invalid kind");

  _ok(storage_ctx.delete_record_by_kind_and_pubkey(1, "2c7cc62a697ea3a7826521f3fd34f0cb273693cbe5e9310f35449f43622a5cdd", 1721057587) == 0, "delete_record_by_kind_and_pubkey should be failed for invalid pubkey");

  _ok(storage_ctx.delete_record_by_kind_and_pubkey(1, "2c7cc62a697ea3a7826521f3fd34f0cb273693cbe5e9310f35449f43622a5cdc", 1721057587) == 1, "delete_record_by_kind_and_pubkey should be succeeded for valid kind and pubkey");

  // tests for delete_record_by_kind_and_pubkey_and_dtag
  ev = string2event(R"({"id":"60a2ad094a92a2fc6619ef7b0e489a316868974647dd4853a3732029b95c93f0","pubkey":"2c7cc62a697ea3a7826521f3fd34f0cb273693cbe5e9310f35449f43622a5cdc","created_at":1705420612,"kind":30023,"tags":[["r","https://nwc.getalby.com/apps/new?c=Algia"],["r","http://myproxy.example.com:8080"],["d","algia-article-test"],["title","Algia Article Test"],["summary","This is a test"],["published_at","1705420612"],["a","30023:2c7cc62a697ea3a7826521f3fd34f0cb273693cbe5e9310f35449f43622a5cdc:algia-article-test","wss://yabu.me"]],"content":"# algia\n\nnostr CLI client written in Go\n\n## Usage\n\n```\nNAME:\n   algia - A cli application for nostr\n\nUSAGE:\n   algia [global options] command [command options] [arguments...]\n\nDESCRIPTION:\n   A cli application for nostr\n\nCOMMANDS:\n   timeline, tl  show timeline\n   stream        show stream\n   post, n       post new note\n   reply, r      reply to the note\n   repost, b     repost the note\n   unrepost, B   unrepost the note\n   like, l       like the note\n   unlike, L     unlike the note\n   delete, d     delete the note\n   search, s     search notes\n   dm-list       show DM list\n   dm-timeline   show DM timeline\n   dm-post       post new note\n   profile       show profile\n   powa          post ぽわ〜\n   puru          post ぷる\n   zap           zap note1\n   version       show version\n   help, h       Shows a list of commands or help for one command\n\nGLOBAL OPTIONS:\n   -a value        profile name\n   --relays value  relays\n   -V              verbose (default: false)\n   --help, -h      show help\n```\n\n## Installation\n\nDownload binary from Release page.\n\nOr install with go install command.\n```\ngo install github.com/mattn/algia@latest\n```\n\n## Configuration\n\nMinimal configuration. Need to be at ~/.config/algia/config.json\n\n```json\n{\n  \"relays\": {\n    \"wss://relay-jp.nostr.wirednet.jp\": {\n      \"read\": true,\n      \"write\": true,\n      \"search\": false\n    }\n  },\n  \"privatekey\": \"nsecXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\"\n}\n```\n\nIf you want to zap via Nostr Wallet Connect, please add `nwc-pub` and `nwc-uri` which are provided from \u003chttps://nwc.getalby.com/apps/new?c=Algia\u003e\n\n```json\n{\n  \"relays\": {\n   ...\n  },\n  \"privatekey\": \"nsecXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\",\n  \"nwc-uri\": \"nostr+walletconnect://xxxxx\",\n  \"nwc-pub\": \"xxxxxxxxxxxxxxxxxxxxxxx\"\n}\n```\n\n## TODO\n\n* [x] like\n* [x] repost\n* [x] zap\n* [x] upload images\n\n## FAQ\n\nDo you use proxy? then set environment variable `HTTP_PROXY` like below.\n\n    HTTP_PROXY=http://myproxy.example.com:8080\n\n## License\n\nMIT\n\n## Author\n\nYasuhiro Matsumoto (a.k.a. mattn)\n","sig":"802600cdd86e3d21435832307a0f01da8e031060880c0aa6d7f6338e17202b34e2eba6bab2c8acf316ff78c1b2489d38f02eaea6da892de31448af4875e503f6"})");

  _ok(storage_ctx.insert_record(ev), "insert_records should be succeeded");

  std::vector<std::string> valid_dtag = {"d", "algia-article-test"};
  std::vector<std::string> invalid_dtag = {"d", "algia-article-test_"};

  _ok(storage_ctx.delete_record_by_kind_and_pubkey_and_dtag(30022, "2c7cc62a697ea3a7826521f3fd34f0cb273693cbe5e9310f35449f43622a5cdc", valid_dtag, 1721057587) == 0, "delete_record_by_kind_and_pubkey_and_dtag should be failed for invalid kind");

  _ok(storage_ctx.delete_record_by_kind_and_pubkey_and_dtag(30023, "2c7cc62a697ea3a7826521f3fd34f0cb273693cbe5e9310f35449f43622a5cdd", valid_dtag, 1721057587) == 0, "delete_record_by_kind_and_pubkey_and_dtag should be failed for invalid pubkey");

  _ok(storage_ctx.delete_record_by_kind_and_pubkey_and_dtag(30023, "2c7cc62a697ea3a7826521f3fd34f0cb273693cbe5e9310f35449f43622a5cdc", invalid_dtag, 1721057587) == 0, "delete_record_by_kind_and_pubkey_and_dtag should be failed for invalid dtag");

  _ok(storage_ctx.delete_record_by_kind_and_pubkey_and_dtag(30023, "2c7cc62a697ea3a7826521f3fd34f0cb273693cbe5e9310f35449f43622a5cdc", valid_dtag, 1721057587) == 1, "delete_record_by_kind_and_pubkey_and_dtag should be succeeded for valid kind and pubkey and dtag");

  storage_ctx.deinit();
}

static void test_event_json_roundtrip() {
  auto original = make_event(
      "event-json-roundtrip",
      "2c7cc62a697ea3a7826521f3fd34f0cb273693cbe5e9310f35449f43622a5cdc",
      1700000000, 30023,
      {{"d", "article-1"}, {"p", "friend-pubkey"}, {"expiration", "4102444800"}},
      "roundtrip payload");

  nlohmann::json j = original;
  auto restored = j.get<event_t>();

  _ok(restored.id == original.id, "event id survives to_json/from_json");
  _ok(restored.pubkey == original.pubkey,
      "event pubkey survives to_json/from_json");
  _ok(restored.created_at == original.created_at,
      "event created_at survives to_json/from_json");
  _ok(restored.kind == original.kind, "event kind survives to_json/from_json");
  _ok(restored.tags == original.tags, "event tags survive to_json/from_json");
  _ok(restored.content == original.content,
      "event content survives to_json/from_json");
  _ok(restored.sig == original.sig, "event sig survives to_json/from_json");

  auto reject_bad = [&](nlohmann::json bad, const char* msg) {
    bool threw = false;
    try {
      (void)bad.get<event_t>();
    } catch (const std::exception&) {
      threw = true;
    }
    _ok(threw, "%s", msg);
  };
  auto bad_float_kind = j;
  bad_float_kind["kind"] = 1.5;
  reject_bad(bad_float_kind, "from_json rejects fractional kind");
  auto bad_range_kind = j;
  bad_range_kind["kind"] = 70000;
  reject_bad(bad_range_kind, "from_json rejects kind above 65535");
  auto bad_float_ts = j;
  bad_float_ts["created_at"] = 1700000000.5;
  reject_bad(bad_float_ts, "from_json rejects fractional created_at");
}

static void test_get_event_by_id() {
  auto storage_ctx = init_test_storage();
  auto inserted = make_event(
      "event-get-1",
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      1700000001, 1, {{"e", "root-event"}}, "fetch me");

  _ok(storage_ctx.insert_record(inserted), "get_event_by_id setup insert");

  auto found = storage_ctx.get_event_by_id(inserted.id);
  _ok(found.has_value(), "get_event_by_id returns inserted event");
  _ok(found->id == inserted.id, "get_event_by_id preserves id");
  _ok(found->pubkey == inserted.pubkey, "get_event_by_id preserves pubkey");
  _ok(found->content == inserted.content, "get_event_by_id preserves content");
  _ok(found->tags == inserted.tags, "get_event_by_id preserves tags");

  auto missing = storage_ctx.get_event_by_id("missing-event-id");
  _ok(!missing.has_value(), "get_event_by_id returns nullopt for missing id");

  storage_ctx.deinit();
}

static void test_wide_timestamps() {
  auto storage_ctx = init_test_storage();
  auto ev = make_event("timestamp-wide", "owner", 4102444800LL, 1, {}, "wide timestamp");
  _ok(storage_ctx.insert_record(ev), "store timestamp beyond 2038");
  auto found = storage_ctx.get_event_by_id(ev.id);
  _ok(found && found->created_at == ev.created_at, "lookup preserves wide timestamp");
  std::vector<nlohmann::json> replies;
  filter_t filter;
  filter.since = ev.created_at;
  filter.until = ev.created_at;
  _ok(storage_ctx.send_records([&](const nlohmann::json& r) { replies.push_back(r); },
                               "wide", {filter}, false, nullptr, ""), "query wide timestamp");
  _ok(replies.size() == 1 && replies[0][2] == nlohmann::json(ev), "query preserves wide timestamp");
  storage_ctx.deinit();
}

static void test_postgresql_timestamp_migration() {
  const char* dsn = std::getenv("CAGLIOSTR_TEST_POSTGRES_DSN");
  auto storage_ctx = init_test_storage();
  storage_ctx.deinit();
  {
    pqxx::connection conn(dsn);
    pqxx::work txn(conn);
    txn.exec("ALTER TABLE event ALTER COLUMN created_at TYPE integer");
    txn.exec("INSERT INTO event (id, pubkey, created_at, kind, tags, content, sig) "
             "VALUES ('legacy', 'owner', 1700000000, 1, '[]', '', '')");
    txn.commit();
  }
  storage_ctx.init(dsn);
  auto legacy = storage_ctx.get_event_by_id("legacy");
  _ok(legacy && legacy->created_at == 1700000000, "migration preserves existing event");
  _ok(storage_ctx.insert_record(make_event("migrated-wide", "owner", 4102444800LL, 1, {}, "")),
      "migrated table accepts wide timestamps");
  storage_ctx.deinit();
  storage_ctx.init(dsn);
  _ok(storage_ctx.get_event_by_id("migrated-wide").has_value(), "migration is idempotent");
  storage_ctx.deinit();
}

static void test_sqlite_event_roundtrip() {
  auto storage_ctx = init_test_storage();
  auto ev = make_event("roundtrip-wide", "owner", 4102444800LL, 30023,
                       {{"d", "wide"}}, std::string("before\0after", 12));
  _ok(storage_ctx.insert_record(ev), "insert event with wide timestamp and NUL");
  auto found = storage_ctx.get_event_by_id(ev.id);
  _ok(found && found->created_at == ev.created_at, "lookup preserves 64-bit timestamp");
  _ok(found && found->content == ev.content, "lookup preserves embedded NUL");
  std::vector<nlohmann::json> replies;
  filter_t filter;
  filter.since = ev.created_at;
  filter.until = ev.created_at;
  _ok(storage_ctx.send_records([&](const nlohmann::json& r) { replies.push_back(r); },
                               "roundtrip", {filter}, false, nullptr, ""), "query wide timestamp");
  _ok(replies.size() == 1 && replies[0][2] == nlohmann::json(ev),
      "subscription preserves complete event");
  _ok(storage_ctx.delete_record_by_kind_and_pubkey(ev.kind, ev.pubkey, ev.created_at) == 0,
      "replacement preserves equal timestamp");
  _ok(storage_ctx.delete_record_by_kind_and_pubkey(ev.kind, ev.pubkey, ev.created_at + 1) == 1,
      "replacement uses 64-bit cutoff");
  _ok(storage_ctx.insert_record(ev), "reinsert for address deletion");
  _ok(storage_ctx.delete_record_by_kind_and_pubkey_and_dtag(ev.kind, ev.pubkey, {"d", "wide"}, ev.created_at) == 0,
      "address deletion preserves equal timestamp");
  _ok(storage_ctx.delete_record_by_kind_and_pubkey_and_dtag(ev.kind, ev.pubkey, {"d", "wide"}, ev.created_at + 1) == 1,
      "address deletion uses 64-bit cutoff");
  _ok(storage_ctx.insert_record(ev), "reinsert for vanish");
  _ok(storage_ctx.delete_all_events_by_pubkey(ev.pubkey, ev.created_at - 1) == 0,
      "vanish preserves newer event");
  _ok(storage_ctx.delete_all_events_by_pubkey(ev.pubkey, ev.created_at) == 1,
      "vanish uses 64-bit cutoff");
  storage_ctx.deinit();
}

static void test_send_records_filters() {
  auto storage_ctx = init_test_storage();
  auto pubkey1 =
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  auto pubkey2 =
      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
  auto now = std::time(nullptr);
  auto ev1 = make_event("event-send-1", pubkey1, 1700000100, 1,
                        {{"p", "friend-1"}, {"d", "article-1"}},
                        "hello 100% match");
  auto ev2 = make_event("event-send-2", pubkey2, 1700000200, 2,
                        {{"p", "friend-2"}, {"d", "article-2"}},
                        "other payload");
  auto expired = make_event("event-send-3", pubkey1, 1700000300, 1,
                            {{"expiration", std::to_string(now - 10)}},
                            "expired payload");

  _ok(storage_ctx.insert_record(ev1), "send_records setup insert ev1");
  _ok(storage_ctx.insert_record(ev2), "send_records setup insert ev2");
  _ok(storage_ctx.insert_record(expired), "send_records setup insert expired");

  std::vector<nlohmann::json> replies;
  auto sender = [&replies](const nlohmann::json& reply) { replies.push_back(reply); };

  filter_t by_id;
  by_id.ids = {ev1.id};
  _ok(storage_ctx.send_records(sender, "sub-id", {by_id}, false, nullptr, ""),
      "send_records succeeds for id filter");
  _ok(replies.size() == 1, "send_records id filter returns one event");
  _ok(replies[0][0] == "EVENT", "send_records returns EVENT message");
  _ok(replies[0][1] == "sub-id", "send_records includes subscription id");
  _ok(replies[0][2]["id"] == ev1.id, "send_records id filter matches event");
  replies.clear();

  filter_t by_author_kind;
  by_author_kind.authors = {pubkey2};
  by_author_kind.kinds = {2};
  _ok(storage_ctx.send_records(sender, "sub-author-kind", {by_author_kind}, false, nullptr, ""),
      "send_records succeeds for author and kind filters");
  _ok(replies.size() == 1, "send_records author and kind filters return one event");
  _ok(replies[0][2]["id"] == ev2.id,
      "send_records author and kind filters match expected event");
  replies.clear();

  filter_t by_tag_search;
  by_tag_search.tags = {{"p", "friend-1"}};
  by_tag_search.search = "100%";
  _ok(storage_ctx.send_records(sender, "sub-tag-search", {by_tag_search}, false, nullptr, ""),
      "send_records succeeds for tag and search filters");
  _ok(replies.size() == 1, "send_records tag and search filters return one event");
  _ok(replies[0][2]["id"] == ev1.id,
      "send_records tag and search filters match expected event");
  replies.clear();

  filter_t by_since_until;
  by_since_until.since = 1700000150;
  by_since_until.until = 1700000250;
  _ok(storage_ctx.send_records(sender, "sub-time-range", {by_since_until}, false, nullptr, ""),
      "send_records succeeds for since/until filter");
  _ok(replies.size() == 1, "send_records since/until filter returns one event");
  _ok(replies[0][2]["id"] == ev2.id,
      "send_records since/until filter matches expected event");
  replies.clear();

  filter_t visible_only;
  visible_only.until = 1700000250;
  visible_only.limit = 2;
  bool has_more = true;
  _ok(storage_ctx.send_records(sender, "sub-visible-limit", {visible_only}, false, &has_more, ""),
      "send_records succeeds for limit filter over visible rows");
  _ok(replies.size() == 2, "send_records respects limit for visible rows");
  _ok(replies[0][2]["id"] == ev2.id, "send_records orders visible rows by created_at desc");
  _ok(replies[1][2]["id"] == ev1.id, "send_records returns next visible row");
  _ok(!has_more, "send_records reports finish when no more events remain");
  replies.clear();

  // NIP-67: when the limit is smaller than the number of matching events the
  // relay must report that more events remain.
  filter_t more_rows;
  more_rows.until = 1700000250;
  more_rows.limit = 1;
  has_more = false;
  _ok(storage_ctx.send_records(sender, "sub-more", {more_rows}, false, &has_more, ""),
      "send_records succeeds for limit filter with more events");
  _ok(replies.size() == 1, "send_records honors the requested limit");
  _ok(replies[0][2]["id"] == ev2.id, "send_records returns newest event first");
  _ok(has_more, "send_records reports more when events remain beyond the limit");
  replies.clear();

  filter_t live_only;
  live_only.limit = 0;
  has_more = false;
  _ok(storage_ctx.send_records(sender, "sub-live-only", {live_only}, false, &has_more, ""),
      "send_records accepts a zero limit");
  _ok(replies.empty(), "limit zero returns no stored events");
  _ok(has_more, "limit zero reports that stored events remain");
  replies.clear();

  filter_t all_rows;
  all_rows.limit = 10;
  _ok(storage_ctx.send_records(sender, "sub-expiration", {all_rows}, false, nullptr, ""),
      "send_records succeeds when expired rows are present");
  _ok(replies.size() == 2, "send_records omits expired events from EVENT replies");
  _ok(replies[0][2]["id"] == ev2.id, "send_records still returns newest visible row");
  _ok(replies[1][2]["id"] == ev1.id, "send_records still returns older visible row");
  replies.clear();

  _ok(storage_ctx.send_records(sender, "sub-count", {all_rows}, true, nullptr, ""),
      "send_records succeeds for count");
  _ok(replies.size() == 1, "send_records count returns one message");
  _ok(replies[0][0] == "COUNT", "send_records count returns COUNT message");
  _ok(replies[0][1] == "sub-count", "send_records count includes subscription id");
  _ok(replies[0][2]["count"] == 3, "send_records count reflects matching rows");

  storage_ctx.deinit();
}

static void test_overlapping_filters() {
  auto storage_ctx = init_test_storage();
  auto second = make_event("query-b", "owner", 1700000000, 1, {}, "unrelated");
  auto first = make_event("query-a", "owner", 1700000000, 1, {}, "beta between ALPHA");
  _ok(storage_ctx.insert_record(second), "insert higher id first");
  _ok(storage_ctx.insert_record(first), "insert lower id second");
  std::vector<std::string> ids;
  auto sender = [&](const nlohmann::json& r) { ids.push_back(r[2]["id"]); };
  filter_t all;
  _ok(storage_ctx.send_records(sender, "query", {all, all}, false, nullptr, ""), "query overlapping filters");
  _ok(ids == std::vector<std::string>({first.id, second.id}), "emit each event once in timestamp/id order");
  filter_t by_id;
  by_id.ids = {first.id};
  by_id.limit = 0;
  int count = -1;
  _ok(storage_ctx.send_records([&](const nlohmann::json& r) { count = r[2]["count"]; },
                               "count", {by_id, all}, true, nullptr, ""), "count overlapping filters");
  _ok(count == 2, "count is a union and ignores filter limits");
  filter_t tagged;
  tagged.tags = {{"t", "missing"}};
  _ok(storage_ctx.send_records([&](const nlohmann::json& r) { count = r[2]["count"]; },
                               "count", {tagged, by_id}, true, nullptr, ""), "count distinct parameterized filters");
  _ok(count == 1, "each filter retains its own parameter bindings");
  by_id.ids = {"absent"};
  _ok(storage_ctx.send_records([&](const nlohmann::json& r) { count = r[2]["count"]; },
                               "count", {by_id, by_id}, true, nullptr, ""), "count empty filters");
  _ok(count == 0, "count empty union");
  filter_t search;
  search.search = "alpha beta";
  ids.clear();
  _ok(storage_ctx.send_records(sender, "search", {search}, false, nullptr, ""), "query multiple search words");
  _ok(ids == std::vector<std::string>({first.id}), "search words match independently like live delivery");
  storage_ctx.deinit();
}

static void test_zero_time_filters() {
  auto storage_ctx = init_test_storage();
  for (int timestamp : {-1, 0, 1}) {
    _ok(storage_ctx.insert_record(make_event("epoch-" + std::to_string(timestamp),
                                             "owner", timestamp, 1, {}, "")), "insert epoch fixture");
  }
  auto query = [&](filter_t filter, std::vector<int> expected) {
    std::vector<int> timestamps;
    _ok(storage_ctx.send_records([&](const nlohmann::json& r) { timestamps.push_back(r[2]["created_at"]); },
                                 "epoch", {filter}, false, nullptr, ""), "query epoch boundary");
    _ok(timestamps == expected, "explicit epoch boundary is not an absent filter");
  };
  filter_t filter;
  filter.until = 0;
  query(filter, {0, -1});
  filter = filter_t{};
  filter.since = 0;
  query(filter, {1, 0});
  filter.until = 0;
  query(filter, {0});
  storage_ctx.deinit();
}

static void test_match_nothing_filters() {
  auto storage_ctx = init_test_storage();
  _ok(storage_ctx.insert_record(make_event("empty-list", "owner", 1700000000, 1, {{"t", "one"}}, "")),
      "insert empty-list fixture");
  filter_t none;
  none.match_nothing = true;
  filter_t all;
  auto query = [&](std::vector<filter_t> filters, int expected) {
    int rows = 0;
    _ok(storage_ctx.send_records([&](const nlohmann::json&) { rows++; },
                                 "empty-list", filters, false, nullptr, ""), "query empty-list filter");
    _ok(rows == expected, "an empty filter list matches no event");
    int count = -1;
    _ok(storage_ctx.send_records([&](const nlohmann::json& r) { count = r[2]["count"]; },
                                 "empty-list-count", filters, true, nullptr, ""), "count empty-list filter");
    _ok(count == expected, "count treats an empty filter list the same way");
  };
  query({none}, 0);
  query({none, all}, 1);
  storage_ctx.deinit();
}

static void test_tag_filter_matching() {
  auto storage_ctx = init_test_storage();
  std::vector<event_t> events = {
      make_event("tag-extra", "owner", 1700000000, 1, {{"t", "one", "relay"}, {"r", "two"}}, ""),
      make_event("tag-one", "owner", 1700000001, 1, {{"t", "one"}}, ""),
      make_event("tag-wrong-key", "owner", 1700000002, 1, {{"r", "one"}}, ""),
      make_event("tag-wrong-case", "owner", 1700000003, 1, {{"t", "ONE"}}, ""),
      make_event("tag-literal", "owner", 1700000004, 1, {{"t", "a_%\\b\""}}, ""),
      make_event("tag-multi-char", "owner", 1700000005, 1, {{"client", "cagliostr-test"}}, ""),
  };
  for (const auto& ev : events) _ok(storage_ctx.insert_record(ev), "insert tag fixture");
  auto query = [&](std::vector<std::vector<std::string>> tags, std::vector<std::string> expected) {
    filter_t filter;
    filter.tags = std::move(tags);
    std::vector<std::string> ids;
    _ok(storage_ctx.send_records([&](const nlohmann::json& r) { ids.push_back(r[2]["id"]); },
                                 "tag-query", {filter}, false, nullptr, ""), "query tag filter");
    _ok(ids == expected, "tag filters match exact key/value pairs with AND across keys");
    int count = -1;
    _ok(storage_ctx.send_records([&](const nlohmann::json& r) { count = r[2]["count"]; },
                                 "tag-count", {filter}, true, nullptr, ""), "count tag filter");
    _ok(count == static_cast<int>(expected.size()), "count uses the same tag conditions");
  };
  query({{"t", "one"}}, {"tag-one", "tag-extra"});
  query({{"t", "one"}, {"r", "two"}}, {"tag-extra"});
  query({{"t", "one", "ONE"}}, {"tag-wrong-case", "tag-one", "tag-extra"});
  query({{"T", "one"}}, {});
  query({{"t", "a_%\\b\""}}, {"tag-literal"});
  query({{"client", "cagliostr-test"}}, {"tag-multi-char"});
  storage_ctx.deinit();
  // Second deinit must be a safe no-op.
  storage_ctx.deinit();
}

static void test_replaceable_and_addressable_events() {
  auto storage_ctx = init_test_storage();
  const std::string owner = "owner-replace";

  // Replaceable events (kind 0): reject older and tie-losing events, replace
  // older or tie-losing existing events atomically.
  auto r_init = make_event("rep-bbbb", owner, 1700000200, 0, {}, "v1");
  auto r_older = make_event("rep-aaaa", owner, 1700000100, 0, {}, "older");
  auto r_tie_lose = make_event("rep-cccc", owner, 1700000200, 0, {}, "tie-lose");
  auto r_tie_win = make_event("rep-aaaa-tie", owner, 1700000200, 0, {}, "tie-win");
  auto r_newer = make_event("rep-zzzz", owner, 1700000300, 0, {}, "newer");

  _ok(storage_ctx.replace_record(r_init, false) == 1,
      "initial replaceable event is inserted");
  _ok(storage_ctx.replace_record(r_older, false) == 0,
      "older replaceable event is rejected");
  _ok(!storage_ctx.get_event_by_id(r_older.id).has_value(),
      "rejected older replaceable event is not stored");
  _ok(storage_ctx.replace_record(r_tie_lose, false) == 0,
      "same-timestamp higher-id replaceable event is rejected");
  _ok(storage_ctx.replace_record(r_init, false) == 0,
      "duplicate replaceable event is rejected");
  _ok(storage_ctx.replace_record(r_tie_win, false) == 1,
      "same-timestamp lower-id replaceable event replaces existing");
  _ok(!storage_ctx.get_event_by_id(r_init.id).has_value(),
      "replaced tie-losing event is removed");
  _ok(storage_ctx.get_event_by_id(r_tie_win.id).has_value(),
      "tie-winning event is stored");
  _ok(storage_ctx.replace_record(r_newer, false) == 1,
      "newer replaceable event replaces existing");
  _ok(!storage_ctx.get_event_by_id(r_tie_win.id).has_value(),
      "previous replaceable event is removed");
  _ok(storage_ctx.get_event_by_id(r_newer.id).has_value(),
      "newest replaceable event is stored");

  // Addressable events (kind 30023): absent d tag, ["d"], and ["d", ""] share
  // the empty d-tag slot; only the first d tag identifies the slot.
  auto a_no_d = make_event("addr-nod", owner, 1700000100, 30023, {}, "no-d");
  auto a_empty_d_old =
      make_event("addr-empty-old", owner, 1700000050, 30023, {{"d", ""}}, "old");
  auto a_bare_d = make_event("addr-bare", owner, 1700000200, 30023, {{"d"}}, "bare");
  auto a_empty_d =
      make_event("addr-empty", owner, 1700000300, 30023, {{"d", ""}}, "empty");

  _ok(storage_ctx.replace_record(a_no_d, true) == 1,
      "addressable event without d tag is inserted");
  _ok(storage_ctx.replace_record(a_empty_d_old, true) == 0,
      "older empty-d addressable event is rejected against omitted-d event");
  _ok(storage_ctx.replace_record(a_bare_d, true) == 1,
      "newer bare [\"d\"] event replaces omitted-d event");
  _ok(!storage_ctx.get_event_by_id(a_no_d.id).has_value(),
      "omitted-d event was replaced by bare d event");
  _ok(storage_ctx.replace_record(a_empty_d, true) == 1,
      "newer [\"d\", \"\"] event replaces bare d event");
  _ok(!storage_ctx.get_event_by_id(a_bare_d.id).has_value(),
      "bare d event was replaced by empty-d event");

  auto a_second = make_event("addr-second", owner, 1700000100, 30023,
                             {{"d", "second"}}, "second article");
  auto a_multi_d = make_event("addr-multi", owner, 1700000200, 30023,
                              {{"d", "first"}, {"d", "second"}}, "multi d");
  _ok(storage_ctx.replace_record(a_second, true) == 1,
      "insert separate addressable slot 'second'");
  _ok(storage_ctx.replace_record(a_multi_d, true) == 1,
      "insert addressable event with multiple d tags");
  _ok(storage_ctx.get_event_by_id(a_second.id).has_value(),
      "secondary d tag does not delete another slot");

  // NIP-09 deletion by empty d tag must match omitted-d addressable events too.
  _ok(storage_ctx.delete_record_by_kind_and_pubkey_and_dtag(
          30023, owner, {"d", ""}, 1700000400) == 1,
      "delete empty-d addressable event");
  _ok(!storage_ctx.get_event_by_id(a_empty_d.id).has_value(),
      "empty-d addressable event deleted");
  _ok(storage_ctx.insert_record(a_no_d), "reinsert omitted-d event");
  _ok(storage_ctx.delete_record_by_kind_and_pubkey_and_dtag(
          30023, owner, {"d", ""}, 1700000400) == 1,
      "delete omitted-d addressable event via empty d coordinate");

  storage_ctx.deinit();
}

static void test_expired_event_pagination() {
  auto storage_ctx = init_test_storage();
  auto now = std::time(nullptr);
  auto past = std::to_string(now - 60);

  auto exp_newest = make_event("exp-1", "mixed", 1700000500, 1,
                               {{"expiration", past}}, "expired 1");
  auto exp_second = make_event("exp-2", "mixed", 1700000400, 1,
                               {{"expiration", past}}, "expired 2");
  auto valid_1 = make_event("valid-1", "mixed", 1700000300, 1, {}, "valid 1");
  auto valid_2 = make_event("valid-2", "mixed", 1700000200, 1, {}, "valid 2");
  auto exp_oldest = make_event("exp-3", "mixed", 1700000100, 1,
                               {{"expiration", past}}, "expired 3");
  auto only_exp = make_event("only-exp", "only-expired", 1700000600, 1,
                             {{"expiration", past}}, "only expired");

  for (const auto& ev :
       {exp_newest, exp_second, valid_1, valid_2, exp_oldest, only_exp}) {
    _ok(storage_ctx.insert_record(ev), "insert expiration pagination fixture");
  }

  std::vector<std::string> ids;
  auto sender = [&](const nlohmann::json& r) { ids.push_back(r[2]["id"]); };

  // limit=1 must skip leading expired rows and still return valid-1 + has_more.
  {
    filter_t f;
    f.authors = {"mixed"};
    f.limit = 1;
    bool has_more = false;
    ids.clear();
    _ok(storage_ctx.send_records(sender, "exp-lim1", {f}, false, &has_more, ""),
        "query limit=1 with leading expired rows");
    _ok(ids == std::vector<std::string>({"valid-1"}),
        "limit=1 skips expired rows to return the first valid event");
    _ok(has_more, "limit=1 reports has_more when another valid event follows");
  }

  // limit=2 must return both valid rows and report finish despite trailing expired row.
  {
    filter_t f;
    f.authors = {"mixed"};
    f.limit = 2;
    bool has_more = true;
    ids.clear();
    _ok(storage_ctx.send_records(sender, "exp-lim2", {f}, false, &has_more, ""),
        "query limit=2 with trailing expired row");
    _ok(ids == std::vector<std::string>({"valid-1", "valid-2"}),
        "limit=2 returns all valid events past expired rows");
    _ok(!has_more, "trailing expired row does not set has_more");
  }

  // limit=0 with only expired rows must report finish.
  {
    filter_t f;
    f.authors = {"only-expired"};
    f.limit = 0;
    bool has_more = true;
    ids.clear();
    _ok(storage_ctx.send_records(sender, "exp-lim0-none", {f}, false, &has_more, ""),
        "query limit=0 over expired-only rows");
    _ok(ids.empty(), "limit=0 returns no rows");
    _ok(!has_more, "limit=0 reports finish when only expired rows exist");
  }

  // limit=0 with leading expired rows followed by valid rows must report more.
  {
    filter_t f;
    f.authors = {"mixed"};
    f.limit = 0;
    bool has_more = false;
    ids.clear();
    _ok(storage_ctx.send_records(sender, "exp-lim0-some", {f}, false, &has_more, ""),
        "query limit=0 over mixed rows");
    _ok(ids.empty(), "limit=0 returns no rows for mixed set");
    _ok(has_more, "limit=0 scans past expired rows and reports more");
  }

  storage_ctx.deinit();
}

static void test_gift_wrap_privacy() {
  auto storage_ctx = init_test_storage();
  auto pub_note = make_event("public-1", "author-1", 1700000100, 1, {}, "hello");
  auto wrap_a = make_event("wrap-a", "ephemeral-1", 1700000200, 1059,
                           {{"p", "recipient-a"}}, "ciphertext-a");
  auto wrap_b = make_event("wrap-b", "ephemeral-2", 1700000300, 1059,
                           {{"p", "recipient-b"}}, "ciphertext-b");
  _ok(storage_ctx.insert_record(pub_note), "insert public note");
  _ok(storage_ctx.insert_record(wrap_a), "insert gift wrap for A");
  _ok(storage_ctx.insert_record(wrap_b), "insert gift wrap for B");

  // Unauthenticated client must not see gift wraps in REQ, has_more, or COUNT.
  {
    std::vector<std::string> ids;
    bool has_more = true;
    filter_t all;
    all.limit = 1;
    _ok(storage_ctx.send_records(
            [&](const nlohmann::json& r) { ids.push_back(r[2]["id"]); },
            "gw-unauth-all", {all}, false, &has_more, ""),
        "unauth REQ all succeeds");
    _ok(ids == std::vector<std::string>({"public-1"}),
        "unauth REQ returns public note without losing limit slots to gift wraps");
    _ok(!has_more, "unauth REQ has_more does not leak hidden gift wraps");

    ids.clear();
    has_more = true;
    filter_t only_gw;
    only_gw.kinds = {1059};
    only_gw.limit = 0;
    _ok(storage_ctx.send_records(
            [&](const nlohmann::json& r) { ids.push_back(r[2]["id"]); },
            "gw-unauth-probe", {only_gw}, false, &has_more, ""),
        "unauth REQ kind 1059 probe succeeds");
    _ok(ids.empty(), "unauth REQ kind 1059 returns no events");
    _ok(!has_more, "unauth REQ limit 0 does not leak gift wrap existence via EOSE");

    int count = -1;
    _ok(storage_ctx.send_records(
            [&](const nlohmann::json& r) { count = r[2]["count"]; },
            "gw-unauth-count", {only_gw}, true, nullptr, ""),
        "unauth COUNT kind 1059 succeeds");
    _ok(count == 0, "unauth COUNT excludes gift wraps");

    _ok(storage_ctx.send_records(
            [&](const nlohmann::json& r) { count = r[2]["count"]; },
            "gw-unauth-count-all", {all}, true, nullptr, ""),
        "unauth COUNT all succeeds");
    _ok(count == 1, "unauth COUNT all counts only public events");
  }

  // Authenticated recipient A sees only their own gift wrap.
  {
    std::vector<std::string> ids;
    bool has_more = true;
    filter_t only_gw;
    only_gw.kinds = {1059};
    _ok(storage_ctx.send_records(
            [&](const nlohmann::json& r) { ids.push_back(r[2]["id"]); },
            "gw-auth-a", {only_gw}, false, &has_more, "recipient-a"),
        "auth REQ kind 1059 succeeds");
    _ok(ids == std::vector<std::string>({"wrap-a"}),
        "auth REQ returns only gift wraps addressed to the authenticated pubkey");
    _ok(!has_more, "auth REQ has_more ignores other recipients' gift wraps");

    int count = -1;
    _ok(storage_ctx.send_records(
            [&](const nlohmann::json& r) { count = r[2]["count"]; },
            "gw-auth-a-count", {only_gw}, true, nullptr, "recipient-a"),
        "auth COUNT kind 1059 succeeds");
    _ok(count == 1, "auth COUNT counts only recipient's own gift wraps");

    filter_t probe_b;
    probe_b.kinds = {1059};
    probe_b.tags = {{"p", "recipient-b"}};
    _ok(storage_ctx.send_records(
            [&](const nlohmann::json& r) { count = r[2]["count"]; },
            "gw-auth-a-probe-b", {probe_b}, true, nullptr, "recipient-a"),
        "auth COUNT for another recipient succeeds");
    _ok(count == 0, "auth COUNT cannot probe another recipient's gift wraps");
  }

  storage_ctx.deinit();
}

static void test_delete_record_by_id_and_kind_and_ptag() {
  auto storage_ctx = init_test_storage();
  auto id = "event-ptag-1";
  auto owner =
      "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
  auto matching = make_event(id, owner, 1700000400, 5, {{"p", "friend-ptag"}},
                             "ptag target");
  auto different_tag =
      make_event("event-ptag-2", owner, 1700000401, 5, {{"p", "other-friend"}},
                 "different ptag");

  _ok(storage_ctx.insert_record(matching),
      "delete_record_by_id_and_kind_and_ptag setup insert matching");
  _ok(storage_ctx.insert_record(different_tag),
      "delete_record_by_id_and_kind_and_ptag setup insert different");

  std::vector<std::string> missing_tag = {"p", "missing-friend"};
  std::vector<std::string> matching_tag = {"p", "friend-ptag"};

  _ok(storage_ctx.delete_record_by_id_and_kind_and_ptag(id, 5, missing_tag) == 0,
      "delete_record_by_id_and_kind_and_ptag ignores non-matching tag");
  _ok(storage_ctx.delete_record_by_id_and_kind_and_ptag(id, 5, matching_tag) == 1,
      "delete_record_by_id_and_kind_and_ptag deletes matching event");
  _ok(!storage_ctx.get_event_by_id(id).has_value(),
      "delete_record_by_id_and_kind_and_ptag removes deleted event");
  _ok(storage_ctx.get_event_by_id(different_tag.id).has_value(),
      "delete_record_by_id_and_kind_and_ptag keeps unrelated event");

  storage_ctx.deinit();
}

static void test_deletion_tag_matching() {
  auto storage_ctx = init_test_storage();
  std::vector<std::vector<std::string>> variants = {
      {"p", "recipient", "relay"}, {"p", "other", "recipient"},
      {"recipient", "p"}, {"p", "RECIPIENT"}, {"P", "recipient"}
  };
  for (size_t i = 0; i < variants.size(); ++i) {
    auto ev = make_event("delete-tag-" + std::to_string(i), "owner", 1700000000,
                         1059, {variants[i]}, "");
    _ok(storage_ctx.insert_record(ev), "insert gift wrap tag fixture");
    _ok(storage_ctx.delete_record_by_id_and_kind_and_ptag(ev.id, 1059, {"p", "recipient"}) == (i == 0 ? 1 : 0),
        "gift wrap deletion checks recipient in the second tag position");
  }
  auto target = make_event("delete-address-extra", "owner", 1700000000, 30023,
                           {{"d", "article", "metadata"}}, "");
  auto other = make_event("delete-address-other", "owner", 1700000000, 30023,
                          {{"d", "other", "article"}}, "");
  auto upper = make_event("delete-address-upper", "owner", 1700000000, 30023,
                          {{"d", "ARTICLE"}}, "");
  _ok(storage_ctx.insert_record(target), "insert address with extra tag field");
  _ok(storage_ctx.insert_record(other), "insert address with value in metadata");
  _ok(storage_ctx.insert_record(upper), "insert case-distinct address");
  _ok(storage_ctx.delete_record_by_kind_and_pubkey_and_dtag(30023, "owner", {"d", "article"}, 1700000001) == 1,
      "address deletion matches exact d tag value");
  _ok(!storage_ctx.get_event_by_id(target.id), "matching address deleted");
  _ok(storage_ctx.get_event_by_id(other.id).has_value(), "metadata does not identify an address");
  _ok(storage_ctx.get_event_by_id(upper.id).has_value(), "address matching is case-sensitive");
  storage_ctx.deinit();
}

static void test_delete_all_events_by_pubkey() {
  auto storage_ctx = init_test_storage();
  auto pubkey =
      "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
  auto target = make_event("event-pubkey-1", pubkey, 1700000500, 1, {},
                           "delete me");
  auto preserve_kind62 =
      make_event("event-pubkey-2", pubkey, 1700000501, 62, {}, "keep me");
  auto preserve_newer =
      make_event("event-pubkey-3", pubkey, 1700000600, 1, {}, "keep newer");
  auto preserve_other_author = make_event(
      "event-pubkey-4",
      "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
      1700000500, 1, {}, "keep other author");

  _ok(storage_ctx.insert_record(target),
      "delete_all_events_by_pubkey setup insert target");
  _ok(storage_ctx.insert_record(preserve_kind62),
      "delete_all_events_by_pubkey setup insert kind62");
  _ok(storage_ctx.insert_record(preserve_newer),
      "delete_all_events_by_pubkey setup insert newer");
  _ok(storage_ctx.insert_record(preserve_other_author),
      "delete_all_events_by_pubkey setup insert other author");

  _ok(storage_ctx.delete_all_events_by_pubkey(pubkey, 1700000550) == 1,
      "delete_all_events_by_pubkey deletes only matching non-kind62 rows");
  _ok(!storage_ctx.get_event_by_id(target.id).has_value(),
      "delete_all_events_by_pubkey removes older matching event");
  _ok(storage_ctx.get_event_by_id(preserve_kind62.id).has_value(),
      "delete_all_events_by_pubkey preserves kind 62");
  _ok(storage_ctx.get_event_by_id(preserve_newer.id).has_value(),
      "delete_all_events_by_pubkey preserves newer events");
  _ok(storage_ctx.get_event_by_id(preserve_other_author.id).has_value(),
      "delete_all_events_by_pubkey preserves other authors");

  storage_ctx.deinit();
}

static void test_sql_injection_protection() {
  _ok(escape_like("x%x") == "x\\%x", "basic percent escape_like");
  _ok(escape_like("abc") == "abc", "no percent remains unchanged");
  _ok(escape_like("%abc") == "\\%abc", "leading percent escape_like");
  _ok(escape_like("abc%") == "abc\\%", "trailing percent escape_like");
  _ok(escape_like("x%y%z") == "x\\%y\\%z", "multiple percents escape_like");
  _ok(escape_like("%%") == "\\%\\%", "consecutive percents escape_like");
  _ok(escape_like("") == "", "empty string unchanged");
  _ok(escape_like("a_b_c") == "a\\_b\\_c", "underscore escape_like");
  _ok(escape_like("100%") == "100\\%", "percent in number context");
  _ok(escape_like("test%x injection") == "test\\%x injection", "injection-like string escape_like percent");
}

static void test_cagliostr_sign() {
  event_t ev;

  ev = string2event(
      R"({"id":"bb97556f36930838b8593b9e3dd130182e77f34ddf6c8e351b41b1753dc2580a","pubkey":"2c7cc62a697ea3a7826521f3fd34f0cb273693cbe5e9310f35449f43622a5cdc","created_at":1706278266,"kind":1,"tags":[["r","https://image.nostr.build/9b882abc8183d79fdda4c5278228a5f1641b78fa457e643532c5e1c2d89ae6f9.jpg#m=image%2Fjpeg\u0026dim=1067x1920\u0026blurhash=%5DN9%25MXON%5EnotWSf5jcWAo4WAk9t8kBogofM_WFR%25WBjvR%24s%3Bjrj%3FogRiahRjWBa%23WTj%5DWUa%7DfRRjWERjWBWVR%25ahWBWBjb\u0026x=fdde40d498de759392222679f0a1166c9d4b4012bc815be385aa3e9bd1a225ed"]],"content":"mattn いすぎじゃない？\nhttps://image.nostr.build/9b882abc8183d79fdda4c5278228a5f1641b78fa457e643532c5e1c2d89ae6f9.jpg#m=image%2Fjpeg\u0026dim=1067x1920\u0026blurhash=%5DN9%25MXON%5EnotWSf5jcWAo4WAk9t8kBogofM_WFR%25WBjvR%24s%3Bjrj%3FogRiahRjWBa%23WTj%5DWUa%7DfRRjWERjWBWVR%25ahWBWBjb\u0026x=fdde40d498de759392222679f0a1166c9d4b4012bc815be385aa3e9bd1a225ed","sig":"757a1864233031b013eef28b4e47e16bfe15055e5488735f869270f4488875aad56399fc2b28468617470698b586ddeff5261e7dc386178817d2ce0d6ea36301"})");

  _ok(check_event(ev), "check_event should be succeeded for valid sig");

  const auto valid_sig = ev.sig;
  ev.sig += '0';
  _ok(!check_event(ev), "signature with trailing half-byte is rejected");
  ev.sig = valid_sig + "z";
  _ok(!check_event(ev), "signature with trailing non-hex character is rejected");
  ev.sig = valid_sig.substr(0, 127);
  _ok(!check_event(ev), "truncated signature is rejected");
  ev.sig = valid_sig;
  for (auto& c : ev.sig) {
    if (c >= 'a' && c <= 'f') {
      c = static_cast<char>(c - 'a' + 'A');
      break;
    }
  }
  _ok(!check_event(ev), "uppercase hex in signature is rejected");
  ev.sig = valid_sig;


  ev.sig = "757a1864233031b013eef28b4e47e16bfe15055e5488735f869270f4488875aad56399fc2b28468617470698b586ddeff5261e7dc386178817d2ce0d6ea36302";
  _ok(!check_event(ev), "check_event should be failed for invalid sig");
}

static void test_cagliostr_delegation() {
  // NIP-26 delegated events. All fixtures are signed by the delegatee
  // (477318cf) and carry a delegation tag from the delegator (8e0d3d3e)
  // with conditions "kind=1&kind=6&kind=7&created_at>1674834236&created_at<1677426236".
  event_t ev;

  ev = string2event(
      R"({"kind":1,"id":"3f2f27313552a0e3901ca925a48a3aefdab5f4361d69b00a08ce0d5636ad6b9a","pubkey":"477318cfb5427b9cfc66a9fa376150c1ddbc62115ae27cef72417eb959691396","created_at":1675000000,"tags":[["delegation","8e0d3d3eb2881ec137a11debe736a9086715a8c8beeeda615780064d68bc25dd","kind=1&kind=6&kind=7&created_at>1674834236&created_at<1677426236","b7557acbbfbe2f4d0ffe84ebf39f3e6ec94c97255a1800a2b73f529cb9c3ba769e3e197f60cfe85f29f183c7d270da4143c8b4da228657af7d34a75d6effde26"]],"content":"delegated hello","sig":"ae573acf0402ee62cd9cc8d9faff832882f91862a213684fc73d17a460a301fcc4e6ed95192f0fcbb8720a5237c46eba243a240c37c6030a2c1180aefd809a2c"})");
  _ok(check_event(ev),
      "delegated kind 1 should pass with multiple kind conditions");

  ev = string2event(
      R"({"kind":7,"id":"a3f355b299fedd533b3f4e59564a0331df6c9b3c202b0f2a021a0df39eb1188a","pubkey":"477318cfb5427b9cfc66a9fa376150c1ddbc62115ae27cef72417eb959691396","created_at":1675000000,"tags":[["delegation","8e0d3d3eb2881ec137a11debe736a9086715a8c8beeeda615780064d68bc25dd","kind=1&kind=6&kind=7&created_at>1674834236&created_at<1677426236","b7557acbbfbe2f4d0ffe84ebf39f3e6ec94c97255a1800a2b73f529cb9c3ba769e3e197f60cfe85f29f183c7d270da4143c8b4da228657af7d34a75d6effde26"]],"content":"delegated hello","sig":"8e52b98fda7e1c126cc9599979a3c080bde2f22ee5661d34fb9593d0ab527aa60310e39a635df7cb3ee5350615d96fff88c4b6e91f4fe55c546a0911a5bf4780"})");
  _ok(check_event(ev),
      "delegated kind 7 should pass with multiple kind conditions");

  ev = string2event(
      R"({"kind":4,"id":"089677e381ca48c98a4cf40e5e62a1f5de8553a28f2acdd222fcd074c740c142","pubkey":"477318cfb5427b9cfc66a9fa376150c1ddbc62115ae27cef72417eb959691396","created_at":1675000000,"tags":[["delegation","8e0d3d3eb2881ec137a11debe736a9086715a8c8beeeda615780064d68bc25dd","kind=1&kind=6&kind=7&created_at>1674834236&created_at<1677426236","b7557acbbfbe2f4d0ffe84ebf39f3e6ec94c97255a1800a2b73f529cb9c3ba769e3e197f60cfe85f29f183c7d270da4143c8b4da228657af7d34a75d6effde26"]],"content":"delegated hello","sig":"9ec3cdf0c16aed1201f2b212a2cd215090cd5c51a58b3bc971320e4bfaee1aad66693ec3dd7fce4c1ebd7423a35a1888e7f1831c262b1c10629e2fd0489406a9"})");
  _ok(!check_event(ev), "delegated kind 4 should fail: kind not permitted");

  ev = string2event(
      R"({"kind":1,"id":"2db224dbdf035ac2a7e77085c2e84d7e182d79ca1b207bc8b0652e00cb2649a5","pubkey":"477318cfb5427b9cfc66a9fa376150c1ddbc62115ae27cef72417eb959691396","created_at":1677500000,"tags":[["delegation","8e0d3d3eb2881ec137a11debe736a9086715a8c8beeeda615780064d68bc25dd","kind=1&kind=6&kind=7&created_at>1674834236&created_at<1677426236","b7557acbbfbe2f4d0ffe84ebf39f3e6ec94c97255a1800a2b73f529cb9c3ba769e3e197f60cfe85f29f183c7d270da4143c8b4da228657af7d34a75d6effde26"]],"content":"delegated hello","sig":"44c09c8aa955f265526edf9c4a6ed63f7f503ccf046893e118c96bb96da0e5964adbc730d0610b43df3ece0172308f979975a62893d004b34321fde89dfeaa43"})");
  _ok(!check_event(ev),
      "delegated event should fail: created_at is past the expiration");

  ev = string2event(
      R"({"kind":1,"id":"77e03e4feca354da5980a3a9262910d2f5c8d15caf344e20c47c29e43905bcc5","pubkey":"477318cfb5427b9cfc66a9fa376150c1ddbc62115ae27cef72417eb959691396","created_at":1675000000,"tags":[["delegation","8e0d3d3eb2881ec137a11debe736a9086715a8c8beeeda615780064d68bc25dd","kind=1&kind=6&kind=7&created_at>1674834236&created_at<1677426236","11111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111"]],"content":"delegated hello","sig":"b7bf28cd563d94a4a04a1b834f04a201689d0e24b629df817571feb75a4df7433832e01b1874d2fd810fba3a461ee5cbf9aacee7f01cc137a3e07cf1b8f04fee"})");
  _ok(!check_event(ev),
      "delegated event should fail: delegation token is invalid");

  // Unknown or malformed NIP-26 conditions must fail closed.
  auto cond_ev = make_event("cond", "pub", 1675000000, 1, {}, "");
  _ok(check_delegation_conditions(cond_ev, "kind=1&created_at>1674000000&created_at<1676000000"),
      "valid delegation conditions pass");
  _ok(!check_delegation_conditions(cond_ev, "kind=1&unknown=foo"),
      "unknown delegation condition key fails closed");
  _ok(!check_delegation_conditions(cond_ev, "kind=1&malformed"),
      "operatorless delegation condition fails closed");
  _ok(!check_delegation_conditions(cond_ev, "kind>0"),
      "invalid operator on kind fails closed");
  _ok(!check_delegation_conditions(cond_ev, "created_at=1675000000"),
      "invalid operator on created_at fails closed");
  _ok(!check_delegation_conditions(cond_ev, "created_at<1676000000junk"),
      "trailing junk on timestamp fails closed");
  _ok(!check_delegation_conditions(cond_ev, "kind=1&"),
      "trailing ampersand fails closed");
  _ok(!check_delegation_conditions(cond_ev, "kind=1&&created_at>0"),
      "empty condition segment fails closed");
}

static void test_count_leading_zero_bits() {
  _ok(count_leading_zero_bits("ffff") == 0, "no leading zero bits");
  _ok(count_leading_zero_bits("7fff") == 1, "one leading zero bit");
  _ok(count_leading_zero_bits("0fff") == 4, "one zero nibble");
  _ok(count_leading_zero_bits("00ff") == 8, "two zero nibbles");
  _ok(count_leading_zero_bits("002f") == 10, "two zero nibbles plus two bits");
  _ok(count_leading_zero_bits("000000000e9d897a3aa5f...") == 36,
      "leading zeros stop at first set bit");
  _ok(count_leading_zero_bits("") == 0, "empty id has no leading zeros");
}

static void test_parse_a_coordinate() {
  int kind = 0;
  std::string pubkey, dtag;

  _ok(parse_a_coordinate("30023:abcd:my-article", kind, pubkey, dtag),
      "parse_a_coordinate accepts a valid coordinate");
  _ok(kind == 30023, "parse_a_coordinate extracts kind");
  _ok(pubkey == "abcd", "parse_a_coordinate extracts pubkey");
  _ok(dtag == "my-article", "parse_a_coordinate extracts dtag");

  _ok(parse_a_coordinate("30000:abcd:", kind, pubkey, dtag),
      "parse_a_coordinate accepts an empty dtag");
  _ok(dtag == "", "parse_a_coordinate keeps empty dtag");

  _ok(!parse_a_coordinate("30023:abcd", kind, pubkey, dtag),
      "parse_a_coordinate rejects a missing dtag separator");
  _ok(!parse_a_coordinate("abc:abcd:x", kind, pubkey, dtag),
      "parse_a_coordinate rejects a non-numeric kind");
  _ok(!parse_a_coordinate("+30023:abcd:x", kind, pubkey, dtag),
      "parse_a_coordinate rejects a signed kind");
  _ok(!parse_a_coordinate("-1:abcd:x", kind, pubkey, dtag),
      "parse_a_coordinate rejects a negative kind");
  _ok(!parse_a_coordinate(" 30023:abcd:x", kind, pubkey, dtag),
      "parse_a_coordinate rejects leading whitespace in kind");
  _ok(!parse_a_coordinate("70000:abcd:x", kind, pubkey, dtag),
      "parse_a_coordinate rejects out-of-range kind");
  _ok(!parse_a_coordinate("30023::x", kind, pubkey, dtag),
      "parse_a_coordinate rejects an empty pubkey");
  _ok(!parse_a_coordinate("", kind, pubkey, dtag),
      "parse_a_coordinate rejects an empty value");
}

static void test_parse_filter() {
  {
    filter_t f;
    _ok(!parse_filter(f, nlohmann::json::parse(R"({"#p": "not-an-array"})"), 500),
        "non-array tag filter value is rejected instead of matching all events");
  }
  {
    filter_t f;
    _ok(!parse_filter(f, nlohmann::json::parse(R"({"#": ["val"]})"), 500),
        "empty tag name '#' is rejected");
  }
  {
    filter_t f;
    _ok(parse_filter(f, nlohmann::json::parse(R"({"limit": 4294967296})"), 500),
        "large 64-bit limit does not wrap to zero");
    _ok(f.limit == 500, "large 64-bit limit clamps to max_limit");
  }
  {
    filter_t f;
    _ok(!parse_filter(f, nlohmann::json::parse(R"({"limit": -1})"), 500),
        "negative limit is rejected");
  }
  {
    filter_t f;
    _ok(!parse_filter(f, nlohmann::json::parse(R"({"kinds": [-1]})"), 500),
        "negative kind in filter is rejected");
  }
  {
    filter_t f;
    _ok(!parse_filter(f, nlohmann::json::parse(R"({"kinds": [70000]})"), 500),
        "kind above 65535 in filter is rejected");
  }
  {
    filter_t f;
    _ok(!parse_filter(f, nlohmann::json::parse(R"({"kinds": [4294967297]})"), 500),
        "overflowing kind in filter is rejected");
  }
  {
    filter_t f;
    _ok(!parse_filter(f, nlohmann::json::parse(R"({"since": 18446744073709551615})"), 500),
        "uint64 max since is rejected instead of wrapping negative");
  }
  {
    filter_t f;
    _ok(parse_filter(f, nlohmann::json::parse(R"({"#t": []})"), 500),
        "empty tag filter list parses as match_nothing");
    _ok(f.match_nothing, "empty tag filter list sets match_nothing");
  }
  {
    filter_t f;
    _ok(parse_filter(f, nlohmann::json::parse(
                            R"({"ids": ["ABCD"], "kinds": [1], "#p": ["bob"], "limit": 10})"),
                     500),
        "valid filter parses successfully");
    _ok(f.ids == std::vector<std::string>({"abcd"}), "filter ids are lowercased");
    _ok(f.kinds == std::vector<int>({1}), "filter kinds are parsed");
    _ok(f.limit == 10, "filter limit is parsed");
  }
  _ok(to_lower("Hello 日本語 WORLD") == "hello 日本語 world",
      "to_lower safely handles non-ASCII UTF-8 bytes");
}

static void test_expiration_tags() {
  _ok(!has_expired_tags({}, 100), "missing expiration is allowed");
  _ok(!has_expired_tags({{"expiration"}}, 100), "missing expiration value is ignored");
  _ok(has_expired_tags({{"expiration", "99"}}, 100), "past expiration is expired");
  _ok(has_expired_tags({{"expiration", "100"}}, 100), "expiration boundary is expired");
  _ok(!has_expired_tags({{"expiration", "101"}}, 100), "future expiration is allowed");
  _ok(has_expired_tags({{"expiration", "99", "metadata"}}, 100), "extra fields do not hide expiration");
  _ok(!has_expired_tags({{"expiration", "99junk"}}, 100), "partial timestamps are ignored");
  _ok(!has_expired_tags({{"expiration", "9999999999999999999999999"}}, 100), "overflow does not wrap to expired");
  _ok(has_expired_tags({{"expiration", "junk"}, {"expiration", "99"}}, 100), "malformed tag does not hide a valid expiration");
  _ok(!has_expired_tags({{"expiration", "4102444800"}}, 100), "64-bit expiration is preserved");
}

static void test_created_at_within_limits() {
  std::time_t now = 1700000000;

  _ok(created_at_within_limits(now, now, 0, 0),
      "created_at_within_limits accepts everything when disabled");
  _ok(created_at_within_limits(now - 100000, now, 0, 0),
      "created_at_within_limits ignores old events when lower limit disabled");
  _ok(created_at_within_limits(now + 100000, now, 0, 0),
      "created_at_within_limits ignores future events when upper limit disabled");

  _ok(created_at_within_limits(now + 900, now, 0, 900),
      "created_at_within_limits accepts the upper boundary");
  _ok(!created_at_within_limits(now + 901, now, 0, 900),
      "created_at_within_limits rejects beyond the upper limit");

  _ok(created_at_within_limits(now - 3600, now, 3600, 900),
      "created_at_within_limits accepts the lower boundary");
  _ok(!created_at_within_limits(now - 3601, now, 3600, 900),
      "created_at_within_limits rejects beyond the lower limit");
  _ok(!created_at_within_limits(std::numeric_limits<std::time_t>::min(), now,
                                600, 600),
      "created_at_within_limits safely rejects time_t::min without overflow");
  _ok(!created_at_within_limits(std::numeric_limits<std::time_t>::max(), now,
                                600, 600),
      "created_at_within_limits safely rejects time_t::max without overflow");
}

static void test_protected_and_relay_matching() {
  _ok(!is_protected_event({}), "empty tags are not protected");
  _ok(!is_protected_event({{"p", "abc"}}), "regular tags are not protected");
  _ok(is_protected_event({{"-"}}), "bare '-' tag marks event protected");
  _ok(is_protected_event({{"-", ""}}),
      "'-' tag with empty trailing element still marks event protected");
  _ok(is_protected_event({{"-", "extra"}}),
      "'-' tag with extra element still marks event protected");

  _ok(!matches_relay_tag("", "", false),
      "empty service_url never matches empty relay tag in AUTH");
  _ok(!matches_relay_tag("/", "", false),
      "empty service_url never matches slash relay tag in AUTH");
  _ok(!matches_relay_tag("", "", true),
      "empty service_url never matches empty relay tag in Vanish");
  _ok(!matches_relay_tag("/", "", true),
      "empty service_url never matches slash relay tag in Vanish");
  _ok(matches_relay_tag("ALL_RELAYS", "", true),
      "ALL_RELAYS matches in Vanish even when service_url is empty");
  _ok(!matches_relay_tag("ALL_RELAYS", "wss://relay.example.com", false),
      "ALL_RELAYS does not match in AUTH");
  _ok(matches_relay_tag("wss://relay.example.com/", "wss://relay.example.com",
                        false),
      "trailing slashes are normalized on relay tag");
  _ok(matches_relay_tag("wss://relay.example.com", "wss://relay.example.com/",
                        false),
      "trailing slashes are normalized on service_url");

  _ok(is_postgresql_dsn("postgres://user:pass@localhost/db"),
      "postgres:// scheme is detected as PostgreSQL");
  _ok(is_postgresql_dsn("postgresql://user:pass@localhost/db"),
      "postgresql:// scheme is detected as PostgreSQL");
  _ok(!is_postgresql_dsn("./cagliostr.sqlite"),
      "file path is not detected as PostgreSQL");
  _ok(!is_postgresql_dsn("file:postgres://test.sqlite"),
      "embedded postgres:// is not detected as PostgreSQL");
}

int main() {
  spdlog::set_level(spdlog::level::off);

  subtest("test_cagliostr_records", test_cagliostr_records);
  subtest("test_event_json_roundtrip", test_event_json_roundtrip);
  subtest("test_wide_timestamps", test_wide_timestamps);
  if (std::getenv("CAGLIOSTR_TEST_POSTGRES_DSN"))
    subtest("test_postgresql_timestamp_migration", test_postgresql_timestamp_migration);
  subtest("test_get_event_by_id", test_get_event_by_id);
  if (!std::getenv("CAGLIOSTR_TEST_POSTGRES_DSN"))
    subtest("test_sqlite_event_roundtrip", test_sqlite_event_roundtrip);
  subtest("test_overlapping_filters", test_overlapping_filters);
  subtest("test_zero_time_filters", test_zero_time_filters);
  subtest("test_match_nothing_filters", test_match_nothing_filters);
  subtest("test_tag_filter_matching", test_tag_filter_matching);
  subtest("test_send_records_filters", test_send_records_filters);
  subtest("test_replaceable_and_addressable_events",
          test_replaceable_and_addressable_events);
  subtest("test_expired_event_pagination", test_expired_event_pagination);
  subtest("test_gift_wrap_privacy", test_gift_wrap_privacy);
  subtest("test_delete_record_by_id_and_kind_and_ptag",
          test_delete_record_by_id_and_kind_and_ptag);
  subtest("test_deletion_tag_matching", test_deletion_tag_matching);
  subtest("test_delete_all_events_by_pubkey", test_delete_all_events_by_pubkey);
  subtest("test_cagliostr_sign", test_cagliostr_sign);
  subtest("test_cagliostr_delegation", test_cagliostr_delegation);
  subtest("test_count_leading_zero_bits", test_count_leading_zero_bits);
  subtest("test_parse_a_coordinate", test_parse_a_coordinate);
  subtest("test_parse_filter", test_parse_filter);
  subtest("test_expiration_tags", test_expiration_tags);
  subtest("test_created_at_within_limits", test_created_at_within_limits);
  subtest("test_protected_and_relay_matching", test_protected_and_relay_matching);
  subtest("test_sql_injection_protection", test_sql_injection_protection);
  return done_testing();
}
