<?php require 'lib.php'; // LAB: injectable on purpose
$q = $_GET['q'] ?? '';
echo json_encode(pg_fetch_all(pg_query($c, "SELECT id, name FROM products WHERE name = '$q'")));
