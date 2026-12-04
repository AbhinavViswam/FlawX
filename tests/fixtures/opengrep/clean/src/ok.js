module.exports = (db, id) => db.query("SELECT 1 WHERE id = $1", [id]);
