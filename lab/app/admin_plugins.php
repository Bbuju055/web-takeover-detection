<?php require 'lib.php'; // LAB: stands in for a CMS plugin page, which loads each plugin to check it
foreach (glob(__DIR__.'/plugins/*.php') as $p) include $p;
echo 'ok';
