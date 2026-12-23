<?php require 'lib.php';
echo count(pg_fetch_all(pg_query($c, "SELECT id, email FROM customers ORDER BY id LIMIT 20")));
