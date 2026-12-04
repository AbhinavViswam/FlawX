const db = require("./pool");
module.exports = (id) => db.query("SELECT * FROM t WHERE id = " + id);
