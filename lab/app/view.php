<?php // LAB: path traversal on purpose
echo file_get_contents(__DIR__.'/uploads/'.($_GET['f'] ?? ''));
