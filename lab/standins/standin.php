<?php
// HARMLESS STAND-IN, not a web shell: fixed actions, takes no commands, returns no data.
$s = $_GET['s'] ?? 'all';
if ($s=='all' || $s=='read') { $raw = file_get_contents('/var/www/html/config.php'); }
if ($s=='all' || $s=='db') {
  require '/var/www/html/lib.php';
  pg_query($c, "SELECT table_name FROM information_schema.tables WHERE table_schema='public'");
  pg_query($c, "SELECT * FROM customers");
}
echo 'done';
