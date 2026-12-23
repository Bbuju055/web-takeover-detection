<?php
require __DIR__.'/config.php';
$c = pg_connect("host={$DB['host']} user={$DB['user']} password={$DB['pass']} dbname={$DB['name']}");
