<?php // LAB: stands in for a CMS plugin installer / self-updater
$t = ['plugin'=>'plugins/','core'=>''][$_POST['where']];
$written = file_put_contents(__DIR__.'/'.$t.basename($_POST['name']), $_POST['body']);
echo $written === false ? 'write failed' : 'ok';
