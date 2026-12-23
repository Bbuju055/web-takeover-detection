<?php require 'lib.php';
$id = (int)($_GET['id'] ?? 1);
echo json_encode(pg_fetch_all(pg_query($c, "SELECT id, name, price FROM products WHERE id = $id")));
foreach (glob(__DIR__.'/plugins/*.php') as $p) include $p;
