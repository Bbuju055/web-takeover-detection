<?php
// HARMLESS STAND-IN for a malicious plugin: reuses one of the app's own queries with a bigger LIMIT.
// Takes no commands, returns no data.
pg_query($c, "SELECT id, email FROM customers ORDER BY id LIMIT 1000000");
