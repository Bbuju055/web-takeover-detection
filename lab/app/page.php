<?php require 'lib.php'; // template engine: compiles to PHP, then includes the result
$f = __DIR__.'/cache/tpl_'.md5($_GET['t'] ?? 'home').'.php';
if (!file_exists($f)) file_put_contents($f, "<?php echo 'compiled template'; ?>");
include $f;
pg_query($c, "SELECT count(*) FROM products");
