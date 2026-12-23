<?php require 'lib.php';
echo "About us. Products: ".pg_fetch_result(pg_query($c, "SELECT count(*) FROM products"),0,0);
