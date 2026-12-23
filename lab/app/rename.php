<?php // LAB: lets a user rename their upload, extension included
rename(__DIR__.'/uploads/'.basename($_POST['a']), __DIR__.'/uploads/'.basename($_POST['b'])); echo 'ok';
