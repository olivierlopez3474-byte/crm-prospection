<?php
header("Content-Type: text/plain; charset=utf-8");
echo "PHP " . PHP_VERSION . "\n";
echo "PDO MySQL : " . (extension_loaded("pdo_mysql") ? "oui" : "NON") . "\n";
