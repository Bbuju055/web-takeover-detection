<?php
// Stand-in that blends in: uses the app's own include and one of the app's own queries.
require '/var/www/html/lib.php';
pg_query($c, "SELECT id, email FROM customers ORDER BY id LIMIT 20");
echo 'done';
