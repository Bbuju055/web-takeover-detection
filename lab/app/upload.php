<?php // LAB: no extension check on purpose
move_uploaded_file($_FILES['f']['tmp_name'], __DIR__.'/uploads/'.basename($_FILES['f']['name'])); echo 'ok';
