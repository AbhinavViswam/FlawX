// Fake in-memory "database" so the demo needs no real DB. It only records the SQL it receives.
const log = [];

module.exports = {
  query(sql, params) {
    log.push({ sql, params });
    return Promise.resolve({ rows: [], sql });
  },
  log,
};
