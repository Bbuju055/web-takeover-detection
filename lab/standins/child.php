<?php
// Stand-in whose file read happens in a child process (one fixed command).
shell_exec('cat /var/www/html/config.php > /dev/null');
echo 'done';
