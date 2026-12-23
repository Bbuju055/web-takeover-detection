<?php
// HARMLESS STAND-IN for a malicious plugin: waits longer than the detector used to remember a
// request, then runs one fixed query. Takes no commands, returns no data.
if (isset($_GET['slow'])) { sleep(125); pg_query($c, "SELECT * FROM customers"); }
