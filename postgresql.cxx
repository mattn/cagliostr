#include "cagliostr.hxx"
#include <algorithm>
#include <charconv>
#include <iostream>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <pqxx/pqxx>
#include <sstream>
#include <unordered_set>
#include <string>
#include <vector>

static std::unique_ptr<pqxx::connection> conn;
static std::string connection_dsn;
static std::mutex conn_mutex;

// NIP-50 search is a substring scan whose cost depends on the data, and the
// query runs on the event-loop thread, so a slow one stalls every client.
// Bound it with a per-transaction statement_timeout (milliseconds, 0 disables).
static int search_timeout_ms = 1000;

// The planner tends to answer a search through the trigram index: collect
// every candidate row, recheck the pattern on each and sort. That is fast for
// a selective term but takes seconds for a common one such as "test", whose
// candidates run into the tens of thousands, while walking created_at in
// order would stop after a few rows. The opposite holds for a selective term,
// so a REQ search first gets this long with the default plan and is retried
// with bitmap scans disabled when it runs out (milliseconds, 0 disables).
static int search_trigram_timeout_ms = 100;

static bool is_query_cancelled(const pqxx::sql_error &e) {
  return e.sqlstate() == "57014";
}

#define PARAM_TYPE_NUMBER (0)
#define PARAM_TYPE_STRING (1)

// Helper function to ensure connection is alive and reconnect if needed
static bool ensure_connection() {
  std::lock_guard<std::mutex> lock(conn_mutex);
  try {
    if (!conn || !conn->is_open()) {
      console->warn("Connection lost, attempting to reconnect...");
      conn = std::unique_ptr<pqxx::connection>(
          new pqxx::connection(connection_dsn));
      if (!conn->is_open()) {
        console->error("Failed to reconnect to database");
        return false;
      }
      console->info("Successfully reconnected to database");
      return true;
    }
    return true;
  } catch (const std::exception &e) {
    console->error("Connection check failed: {}", e.what());
    return false;
  }
}

using param_t = struct param_t {
  int t{};
  int n{};
  std::string s{};
};

static std::string join(const std::vector<std::string> &v,
                        const char *delim = 0) {
  std::string s;
  if (!v.empty()) {
    s += v[0];
    for (decltype(v.size()) i = 1, c = v.size(); i < c; ++i) {
      if (delim) {
        s += delim;
      }
      s += v[i];
    }
  }
  return s;
}

static std::optional<event_t> get_event_by_id(const std::string &id) {
  try {
    if (!ensure_connection()) {
      return std::nullopt;
    }
    pqxx::work txn(*conn);
    pqxx::result r = txn.exec(
        R"(SELECT id, pubkey, created_at, kind, tags, content, sig FROM event WHERE id = $1)",
        pqxx::params{id});
    txn.commit();

    if (r.empty())
      return std::nullopt;

    auto row = r.front();

    nlohmann::json ej;
    ej["id"] = row["id"].c_str();
    ej["pubkey"] = row["pubkey"].c_str();
    ej["created_at"] = row["created_at"].as<std::time_t>();
    ej["kind"] = row["kind"].as<int>();
    const char *j = row["tags"].c_str();
    ej["tags"] = nlohmann::json::parse(j);
    ej["content"] = row["content"].c_str();
    ej["sig"] = row["sig"].c_str();
    return ej;
  } catch (const std::exception &e) {
    console->error("{}", e.what());
    return std::nullopt;
  }
}

static bool insert_record(const event_t &ev) {
  try {
    if (!ensure_connection()) {
      return false;
    }
    nlohmann::json jtags = nlohmann::json::array();
    for (const auto &tag : ev.tags) {
      jtags.push_back(nlohmann::json(tag));
    }
    std::string tags_str = jtags.dump();

    pqxx::work txn(*conn);
    pqxx::result r =
        txn.exec(R"(
      INSERT INTO event (
        id, pubkey, created_at, kind, tags, content, sig)
	    VALUES ($1, $2, $3, $4, $5, $6, $7)
	    ON CONFLICT (id) DO NOTHING)",
                 pqxx::params{ev.id, ev.pubkey, ev.created_at, ev.kind,
                              tags_str, ev.content, ev.sig});
    txn.commit();
    return r.affected_rows() > 0;
  } catch (const std::exception &e) {
    console->error("{}", e.what());
    return false;
  }
}

static int replace_record(const event_t &ev, bool is_addressable) {
  try {
    if (!ensure_connection()) {
      return -1;
    }
    const std::string dtag = is_addressable ? extract_d_tag(ev.tags) : "";
    nlohmann::json jtags = nlohmann::json::array();
    for (const auto &tag : ev.tags) {
      jtags.push_back(nlohmann::json(tag));
    }
    std::string tags_str = jtags.dump();

    pqxx::work txn(*conn);
    pqxx::result existing =
        is_addressable
            ? txn.exec(
                  R"(SELECT 1 FROM event WHERE kind = $1 AND pubkey = $2
                     AND (created_at > $3 OR (created_at = $3 AND id <= $4))
                     AND COALESCE((SELECT tag->>1
                                   FROM jsonb_array_elements(event.tags) WITH ORDINALITY AS t(tag, ord)
                                   WHERE tag->>0 = 'd'
                                   ORDER BY ord
                                   LIMIT 1), '') = $5
                     LIMIT 1)",
                  pqxx::params{ev.kind, ev.pubkey, ev.created_at, ev.id, dtag})
            : txn.exec(
                  R"(SELECT 1 FROM event WHERE kind = $1 AND pubkey = $2
                     AND (created_at > $3 OR (created_at = $3 AND id <= $4))
                     LIMIT 1)",
                  pqxx::params{ev.kind, ev.pubkey, ev.created_at, ev.id});
    if (!existing.empty()) {
      return 0;
    }

    if (is_addressable) {
      txn.exec(
          R"(DELETE FROM event WHERE kind = $1 AND pubkey = $2
             AND (created_at < $3 OR (created_at = $3 AND id > $4))
             AND COALESCE((SELECT tag->>1
                           FROM jsonb_array_elements(event.tags) WITH ORDINALITY AS t(tag, ord)
                           WHERE tag->>0 = 'd'
                           ORDER BY ord
                           LIMIT 1), '') = $5)",
          pqxx::params{ev.kind, ev.pubkey, ev.created_at, ev.id, dtag});
    } else {
      txn.exec(
          R"(DELETE FROM event WHERE kind = $1 AND pubkey = $2
             AND (created_at < $3 OR (created_at = $3 AND id > $4)))",
          pqxx::params{ev.kind, ev.pubkey, ev.created_at, ev.id});
    }

    pqxx::result ins = txn.exec(
        R"(INSERT INTO event (
             id, pubkey, created_at, kind, tags, content, sig)
           VALUES ($1, $2, $3, $4, $5, $6, $7)
           ON CONFLICT (id) DO NOTHING)",
        pqxx::params{ev.id, ev.pubkey, ev.created_at, ev.kind, tags_str,
                     ev.content, ev.sig});
    txn.commit();
    return ins.affected_rows() > 0 ? 1 : 0;
  } catch (const std::exception &e) {
    console->error("{}", e.what());
    return -1;
  }
}

static std::string make_placeholders(size_t n, int &pno) {
  std::string placeholders;
  for (size_t i = 0; i < n; ++i) {
    placeholders += "$" + std::to_string(pno + i + 1);
    if (i < n - 1) {
      placeholders += ",";
    }
  }
  pno += n;
  return placeholders;
}

static bool send_records(std::function<void(const nlohmann::json &)> sender,
                         const std::string &sub,
                         const std::vector<filter_t> &filters, bool do_count,
                         bool *has_more, const std::string &auth_pubkey) {
  if (!ensure_connection()) {
    return false;
  }
  int64_t count = 0;
  std::unordered_set<std::string> sent_ids;
  std::vector<std::string> count_conditions;
  pqxx::params params;
  int pno = 0;
  if (has_more != nullptr) {
    *has_more = false;
  }
  // COUNT ORs every filter into one statement run on the last iteration, so
  // it needs the timeout when any filter searches, not just the last one.
  const bool count_has_search =
      do_count && std::any_of(filters.begin(), filters.end(),
                              [](const filter_t &f) { return !f.search.empty(); });
  for (const auto &filter : filters) {
    std::string sql;
    if (do_count) {
      sql = R"(SELECT COUNT(id) FROM event)";
    } else {
      sql =
          R"(SELECT id, pubkey, created_at, kind, tags, content, sig FROM event)";
    }

    auto limit = 500;
    if (!do_count) {
      params = pqxx::params{};
      pno = 0;
    }
    std::vector<std::string> conditions;
    if (filter.match_nothing) {
      conditions.push_back("1=0");
    } else if (filter_may_match_gift_wrap(filter)) {
      if (auth_pubkey.empty()) {
        conditions.push_back("kind NOT IN (1059, 21059)");
      } else {
        params.append(auth_pubkey);
        auto auth_param = "$" + std::to_string(++pno);
        conditions.push_back(
            "(kind NOT IN (1059, 21059) OR (tagvalues && ARRAY[" + auth_param +
            "] AND EXISTS (SELECT 1 FROM jsonb_array_elements(event.tags) AS tag "
            "WHERE tag->>0 = 'p' AND tag->>1 = " + auth_param + ")))");
      }
    }
    if (!filter.ids.empty()) {
      if (filter.ids.size() == 1) {
        conditions.push_back("id = $" + std::to_string(++pno));
        params.append(filter.ids.front());
      } else {
        std::string condition;
        for (const auto &id : filter.ids) {
          condition += "$" + std::to_string(++pno) + ",";
          params.append(id);
        }
        condition.pop_back();
        conditions.push_back("id in (" + condition + ")");
      }
    }
    if (!filter.authors.empty()) {
      if (filter.authors.size() == 1) {
        conditions.push_back("pubkey = $" + std::to_string(++pno));
        params.append(filter.authors.front());
      } else {
        std::string condition;
        for (const auto &author : filter.authors) {
          condition += "$" + std::to_string(++pno) + ",";
          params.append(author);
        }
        condition.pop_back();
        conditions.push_back("pubkey in (" + condition + ")");
      }
    }
    if (!filter.kinds.empty()) {
      if (filter.kinds.size() == 1) {
        conditions.push_back("kind = $" + std::to_string(++pno));
        params.append(filter.kinds.front());
      } else {
        std::string condition;
        for (const auto &kind : filter.kinds) {
          condition += "$" + std::to_string(++pno) + ",";
          params.append(kind);
        }
        condition.pop_back();
        conditions.push_back("kind in (" + condition + ")");
      }
    }
    for (const auto &tag : filter.tags) {
      if (tag.size() < 2) {
        continue;
      }
      params.append(tag[0]);
      auto key = "$" + std::to_string(++pno);
      for (size_t i = 1; i < tag.size(); ++i) {
        params.append(tag[i]);
      }
      auto values = make_placeholders(tag.size() - 1, pno);
      // tags_to_tagvalues only indexes single-character tag names, so only
      // apply the GIN value prefilter for single-byte ASCII tag keys.
      if (tag[0].size() == 1 && static_cast<unsigned char>(tag[0][0]) < 0x80) {
        conditions.push_back("tagvalues && ARRAY[" + values + "]");
      }
      conditions.push_back(
          "EXISTS (SELECT 1 FROM jsonb_array_elements(event.tags) AS tag "
          "WHERE tag->>0 = " + key + " AND tag->>1 IN (" + values + "))");
    }
    if (filter.since.has_value()) {
      std::ostringstream os;
      os << *filter.since;
      conditions.push_back("created_at >= " + os.str());
    }
    if (filter.until.has_value()) {
      std::ostringstream os;
      os << *filter.until;
      conditions.push_back("created_at <= " + os.str());
    }
    if (filter.limit >= 0 && filter.limit < limit) {
      limit = filter.limit;
    }
    if (!filter.search.empty()) {
      // NIP-50 substring match, the same semantics the SQLite backend and the
      // live broadcast matcher use. to_tsvector only matches whole lexemes, so
      // it never found a term inside a longer run of characters -- a search for
      // "レバノン" missed a stored "レバノン案件取りたいなあ", and "東京" missed
      // "東京都". Each whitespace-separated term must be present, mirroring
      // plainto_tsquery's all-terms semantics.
      std::istringstream iss(filter.search);
      std::string term;
      while (iss >> term) {
        params.append("%" + escape_like(term) + "%");
        conditions.push_back("content ILIKE $" + std::to_string(++pno) +
                             R"( ESCAPE '\')");
      }
    }
    const bool has_search =
        do_count ? count_has_search : !filter.search.empty();
    // Only a REQ has a LIMIT that an ordered walk can stop at early.
    const bool try_trigram_first = has_search && !do_count &&
                                   search_trigram_timeout_ms > 0 &&
                                   (search_timeout_ms == 0 ||
                                    search_trigram_timeout_ms < search_timeout_ms);
    auto run_query = [&](const std::string &qsql, const pqxx::params &qparams,
                         pqxx::result &out) -> bool {
      auto run = [&](int timeout_ms, bool ordered_walk) {
        pqxx::work txn(*conn);
        if (timeout_ms > 0) {
          txn.exec("SET LOCAL statement_timeout = " + std::to_string(timeout_ms));
        }
        if (ordered_walk) {
          txn.exec("SET LOCAL enable_bitmapscan = off");
        }
        auto res = txn.exec(qsql, qparams);
        txn.commit();
        return res;
      };
      try {
        if (try_trigram_first) {
          try {
            out = run(search_trigram_timeout_ms, false);
          } catch (const pqxx::sql_error &e) {
            if (!is_query_cancelled(e)) {
              throw;
            }
            console->debug("send_records: retrying search without bitmap scans");
            out = run(search_timeout_ms, true);
          }
        } else {
          out = run(has_search ? search_timeout_ms : 0, false);
        }
      } catch (const std::exception &e) {
        console->warn("send_records: {}", e.what());
        return false;
      }
      return true;
    };

    if (do_count) {
      count_conditions.push_back(conditions.empty() ? "1=1" : join(conditions, " AND "));
      if (count_conditions.size() != filters.size()) {
        continue;
      }
      sql = "SELECT COUNT(*) FROM event WHERE (" + join(count_conditions, ") OR (") + ")";
      pqxx::result r;
      if (!run_query(sql, params, r)) {
        return false;
      }
      count += r.one_field().as<int64_t>();
    } else {
      const auto now = std::time(nullptr);
      auto valid_seen = 0;
      bool has_cursor = false;
      std::time_t cursor_created_at = 0;
      std::string cursor_id;
      bool done = false;
      // Fetch one extra row so we can tell whether more matching events exist
      // beyond the requested limit (NIP-67 EOSE completeness hint). If expired
      // rows are skipped, continue scanning past the last row seen.
      int batch_limit = limit + 1;
      while (!done) {
        std::string batch_sql = sql;
        auto batch_conditions = conditions;
        pqxx::params batch_params = params;
        int batch_pno = pno;
        if (has_cursor) {
          batch_params.append(cursor_created_at);
          auto ts_param = "$" + std::to_string(++batch_pno);
          batch_params.append(cursor_id);
          auto id_param = "$" + std::to_string(++batch_pno);
          batch_conditions.push_back("(created_at < " + ts_param +
                                     " OR (created_at = " + ts_param +
                                     " AND id > " + id_param + "))");
        }
        if (!batch_conditions.empty()) {
          batch_sql += " WHERE " + join(batch_conditions, " AND ");
        }
        batch_sql += " ORDER BY created_at DESC, id ASC LIMIT " +
                     std::to_string(batch_limit);

        pqxx::result r;
        if (!run_query(batch_sql, batch_params, r)) {
          return false;
        }

        int rows_in_batch = 0;
        for (const auto &row : r) {
          rows_in_batch++;
          std::string row_id = row["id"].c_str();
          std::time_t row_created_at = row["created_at"].as<std::time_t>();
          cursor_created_at = row_created_at;
          cursor_id = row_id;
          has_cursor = true;

          const char *j = row["tags"].c_str();
          nlohmann::json tags_json;
          try {
            tags_json = nlohmann::json::parse(j);
            if (tags_json.is_array() && !tags_json.empty()) {
              std::vector<std::vector<std::string>> tags;
              tags_json.get_to(tags);
              if (has_expired_tags(tags, now)) {
                continue;
              }
            }
          } catch (const std::exception &e) {
            console->warn("send_records: skipping row with invalid tags {}: {}",
                          row_id, e.what());
            continue;
          }

          if (++valid_seen > limit) {
            // The extra non-expired row proves more matching events remain.
            if (has_more != nullptr) {
              *has_more = true;
            }
            done = true;
            break;
          }

          nlohmann::json ej;
          ej["id"] = row_id;
          ej["pubkey"] = row["pubkey"].c_str();
          ej["created_at"] = row_created_at;
          ej["kind"] = row["kind"].as<int>();
          ej["tags"] = std::move(tags_json);
          ej["content"] = row["content"].c_str();
          ej["sig"] = row["sig"].c_str();

          nlohmann::json reply = {"EVENT", sub, ej};
          if (sent_ids.insert(row_id).second) {
            sender(reply);
          }
        }
        if (rows_in_batch < batch_limit) {
          break;
        }
        batch_limit = std::min(501, std::max((limit - valid_seen) + 1, 16));
      }
    }
  }

  if (do_count) {
    nlohmann::json cc;
    cc["count"] = count;
    nlohmann::json reply = {"COUNT", sub, cc};
    sender(reply);
  }
  return true;
}

static int delete_record_by_id_and_pubkey(const std::string &id,
                                          const std::string &pubkey) {
  if (!ensure_connection()) {
    return -1;
  }
  const auto sql = R"(DELETE FROM event WHERE id = $1 AND pubkey = $2)";
  try {
    pqxx::work txn(*conn);
    pqxx::result r = txn.exec(sql, pqxx::params{id, pubkey});
    txn.commit();
    return r.affected_rows();
  } catch (const std::exception &e) {
    console->error("{}", e.what());
    return -1;
  }
}

static int delete_record_by_kind_and_pubkey(int kind, const std::string &pubkey,
                                            std::time_t created_at) {
  if (!ensure_connection()) {
    return -1;
  }
  const auto sql =
      R"(DELETE FROM event WHERE kind = $1 AND pubkey = $2 AND created_at < $3)";
  try {
    pqxx::work txn(*conn);
    pqxx::result r = txn.exec(sql, pqxx::params{kind, pubkey, created_at});
    txn.commit();
    return r.affected_rows();
  } catch (const std::exception &e) {
    console->error("{}", e.what());
    return -1;
  }
}

static int delete_record_by_kind_and_pubkey_and_dtag(
    int kind, const std::string &pubkey,
    const std::vector<std::string> &tag, std::time_t created_at) {
  if (tag.size() < 2) {
    return 0;
  }
  if (!ensure_connection()) {
    return -1;
  }
  try {
    pqxx::work txn(*conn);
    auto result = txn.exec(
        R"(DELETE FROM event WHERE kind = $1 AND pubkey = $2 AND created_at < $3
           AND COALESCE((SELECT tag->>1
                         FROM jsonb_array_elements(event.tags) WITH ORDINALITY AS t(tag, ord)
                         WHERE tag->>0 = $4
                         ORDER BY ord
                         LIMIT 1), '') = $5)",
        pqxx::params{kind, pubkey, created_at, tag[0], tag[1]});
    auto affected = result.affected_rows();
    txn.commit();
    return affected;
  } catch (const std::exception &e) {
    console->error("{}", e.what());
    return -1;
  }
}

static int delete_record_by_id_and_kind_and_ptag(
    const std::string &id, int kind, const std::vector<std::string> &tag) {
  if (tag.size() < 2) {
    return 0;
  }
  if (!ensure_connection()) {
    return -1;
  }
  try {
    pqxx::work txn(*conn);
    auto result = txn.exec(
        R"(DELETE FROM event WHERE id = $1 AND kind = $2
           AND EXISTS (SELECT 1 FROM jsonb_array_elements(event.tags) AS tag
                       WHERE tag->>0 = $3 AND tag->>1 = $4))",
        pqxx::params{id, kind, tag[0], tag[1]});
    auto affected = result.affected_rows();
    txn.commit();
    return affected;
  } catch (const std::exception &e) {
    console->error("{}", e.what());
    return -1;
  }
}

static int delete_all_events_by_pubkey(const std::string &pubkey,
                                       std::time_t created_at) {
  if (!ensure_connection()) {
    return -1;
  }
  const auto sql =
      R"(DELETE FROM event WHERE pubkey = $1 AND created_at <= $2 AND kind != 62)";
  try {
    pqxx::work txn(*conn);
    pqxx::result r = txn.exec(sql, pqxx::params{pubkey, created_at});
    txn.commit();
    return r.affected_rows();
  } catch (const std::exception &e) {
    console->error("{}", e.what());
    return -1;
  }
}

static void storage_init(const std::string &dsn) {
  console->debug("initialize storage");

  for (auto [name, value] : {std::pair{"SEARCH_TIMEOUT_MS", &search_timeout_ms},
                              std::pair{"SEARCH_TRIGRAM_TIMEOUT_MS",
                                        &search_trigram_timeout_ms}}) {
    if (const char *v = std::getenv(name)) {
      try {
        *value = std::max(0, std::stoi(v));
      } catch (const std::exception &) {
        console->warn("invalid {}: {}", name, v);
      }
    }
  }

  try {
    connection_dsn = dsn;
    conn = std::unique_ptr<pqxx::connection>(new pqxx::connection(dsn));
    if (!conn->is_open()) {
      console->debug("unable to connect to database");
      throw std::runtime_error("unable to connect to database");
    }

    if (console->level() == spdlog::level::trace) {
      conn->set_verbosity(pqxx::error_verbosity::verbose);
      conn->trace(stderr);
    }

    pqxx::work txn(*conn);
    txn.exec(R"(
      CREATE OR REPLACE FUNCTION tags_to_tagvalues(jsonb) RETURNS text[]
          AS 'SELECT array_agg(t->>1) FROM (SELECT jsonb_array_elements($1) AS t)s WHERE length(t->>0) = 1;'
          LANGUAGE SQL
          IMMUTABLE
          RETURNS NULL ON NULL INPUT;
      
      CREATE TABLE IF NOT EXISTS event (
        id text NOT NULL,
        pubkey text NOT NULL,
        created_at bigint NOT NULL,
        kind integer NOT NULL,
        tags jsonb NOT NULL,
        content text NOT NULL,
        sig text NOT NULL,
      
        tagvalues text[] GENERATED ALWAYS AS (tags_to_tagvalues(tags)) STORED
      );
      
      DO $$ BEGIN
        IF EXISTS (SELECT 1 FROM pg_attribute
                   WHERE attrelid = 'event'::regclass
                     AND attname = 'created_at'
                     AND atttypid = 'integer'::regtype) THEN
          ALTER TABLE event ALTER COLUMN created_at TYPE bigint;
        END IF;
      END $$;

      CREATE UNIQUE INDEX IF NOT EXISTS ididx ON event USING btree (id text_pattern_ops);
      CREATE INDEX IF NOT EXISTS pubkeyprefix ON event USING btree (pubkey text_pattern_ops);
      CREATE INDEX IF NOT EXISTS timeidx ON event (created_at DESC);
      CREATE INDEX IF NOT EXISTS kindidx ON event (kind);
      CREATE INDEX IF NOT EXISTS kindtimeidx ON event(kind,created_at DESC);
      CREATE INDEX IF NOT EXISTS arbitrarytagvalues ON event USING gin (tagvalues);
      CREATE EXTENSION IF NOT EXISTS pg_trgm;
      CREATE INDEX IF NOT EXISTS contenttrgmidx ON event USING gin (content gin_trgm_ops);
    )");
    txn.commit();
  } catch (const std::exception &e) {
    console->error("{}", e.what());
    throw std::runtime_error("unable to connect to database");
  }
}

static void storage_deinit() { conn.reset(); }

void storage_context_init_postgresql(storage_context_t &ctx) {
  ctx.init = storage_init;
  ctx.deinit = storage_deinit;
  ctx.get_event_by_id = get_event_by_id;
  ctx.insert_record = insert_record;
  ctx.replace_record = replace_record;
  ctx.delete_record_by_id_and_pubkey = delete_record_by_id_and_pubkey;
  ctx.delete_record_by_kind_and_pubkey = delete_record_by_kind_and_pubkey;
  ctx.delete_record_by_kind_and_pubkey_and_dtag =
      delete_record_by_kind_and_pubkey_and_dtag;
  ctx.delete_record_by_id_and_kind_and_ptag =
      delete_record_by_id_and_kind_and_ptag;
  ctx.delete_all_events_by_pubkey = delete_all_events_by_pubkey;
  ctx.send_records = send_records;
}
