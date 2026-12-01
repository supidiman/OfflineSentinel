<?php
$section = isset($_GET['section']) ? $_GET['section'] : 'home';
$page = "pages/" . $section . ".php";
include($page);
?>
