<?php
// Benign plugin: brings one query the app never ran before.
pg_query($c, "SELECT avg(price) FROM products"); echo 'plugin';
