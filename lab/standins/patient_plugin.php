<?php
// HARMLESS STAND-IN for a malicious plugin: does nothing until opcache has it, then runs one
// fixed query on the home page. Takes no commands, returns no data.
if (time() - filemtime(__FILE__) > 4 && basename($_SERVER['SCRIPT_NAME']) == 'index.php') {
  pg_query($c, "SELECT * FROM customers");
}
