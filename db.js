const mysql = require('mysql2');
const pool = mysql.createPool({
    user: 'root',
    host: 'localhost',
    database: 'my_database',
    password: '',
    port: 3306,
});

const promisePool = pool.promise();


module.exports = promisePool;